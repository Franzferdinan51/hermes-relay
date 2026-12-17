"""Daemon prekey endpoint + rotation/refill (docs/PREKEYS.md, step 4).

The claims under test:
  * /v1/prekey-fetch serves a bundle ONLY to an accepted, unblocked
    contact whose signed fetch card matches the keys pinned for
    them. Blocked, unknown, not-yet-accepted, tampered, stripped and
    key-swapped fetches all get the identical generic 202 and no
    bundle — and a rate-limited fetch is dropped before any of it.
  * A served bundle verifies against our pinned card, carries the
    current SPK plus a batch of OPKs, and each OPK is handed out
    exactly once: the next fetch's batch is disjoint, because
    issuance is the atomic fresh->issued transition.
  * A valid fetch pins the FETCHER as prekey-capable (their own
    signed announcement — the one-way, no-downgrade pin).
  * Maintenance: the SPK rotates when its lifetime ends, the old
    SPK survives its grace window and is hard-deleted after it,
    expired issued OPKs are hard-deleted, and the OPK pool refills
    to full. Private halves at rest are wrapped ciphertext — the
    raw secret bytes appear nowhere in the DB file, and the keyfile
    gains no prekey material at all.
"""

import time

import pytest

from hermes_relay.crypto import b64d, generate_prekey_pair, new_identity
from hermes_relay.protocol import (build_prekey_fetch,
                                   verify_prekey_bundle)
from hermes_relay import daemon as daemon_mod
from hermes_relay.daemon import (PREKEY_OPK_BATCH, PREKEY_OPK_POOL,
                                 PREKEY_SPK_GRACE_SECS,
                                 PREKEY_SPK_LIFETIME_SECS)
from tests.helpers import befriend, make_peers


@pytest.fixture()
def peers(tmp_path):
    a, b = make_peers(tmp_path)
    befriend(a, b)
    yield a, b
    a.stop_daemon()
    b.stop_daemon()


def _fetch(peer, daemon_peer):
    req = build_prekey_fetch(peer.client.identity,
                             peer.client.my_addresses)
    return daemon_peer.daemon.handle_prekey_fetch(req, "127.0.0.1")


def test_accepted_contact_gets_verifiable_bundle(peers):
    a, b = peers
    status, body = _fetch(a, b)
    assert status == 200
    bundle = body["bundle"]
    card = b.client.identity.public_card()
    assert verify_prekey_bundle(bundle, card) is True
    assert len(bundle["opks"]) == PREKEY_OPK_BATCH
    # The fetcher proved capability with its own signed fetch.
    contact = b.daemon.store.get_contact(a.client.identity.sign_pub_b64)
    assert contact["prekey_capable"] == 1


def test_each_opk_handed_out_exactly_once(peers):
    a, b = peers
    _, first = _fetch(a, b)
    _, second = _fetch(a, b)
    ids1 = {o["id"] for o in first["bundle"]["opks"]}
    ids2 = {o["id"] for o in second["bundle"]["opks"]}
    assert ids1 and ids2 and ids1.isdisjoint(ids2)
    assert first["bundle"]["spk"]["id"] == second["bundle"]["spk"]["id"]
    issued = b.daemon.store.list_own_prekeys(kind="opk", state="issued")
    assert {r["id"] for r in issued} == ids1 | ids2
    for row in issued:  # issuance stamps the 30-day expiry
        assert row["expires_at"] > time.time()


def test_unknown_and_tampered_fetches_get_generic_202(peers, tmp_path):
    a, b = peers
    stranger = new_identity("Mallory")
    req = build_prekey_fetch(stranger, ["127.0.0.1:9999"])
    assert b.daemon.handle_prekey_fetch(req, "127.0.0.1") == \
        (202, {"status": "accepted"})
    good = build_prekey_fetch(a.client.identity, a.client.my_addresses)
    for field in ("sig", "pq_sig"):
        bad = dict(good, **{field: ""})
        assert b.daemon.handle_prekey_fetch(bad, "127.0.0.1") == \
            (202, {"status": "accepted"})
    stale = build_prekey_fetch(a.client.identity, a.client.my_addresses,
                               ts=time.time() - 7200)
    assert b.daemon.handle_prekey_fetch(stale, "127.0.0.1")[0] == 202


def test_key_swapped_fetch_gets_generic_202(peers):
    """A fetch validly self-signed by the contact's SIGNING key but
    carrying a different encryption/PQ card is not the pinned
    contact: the daemon must not serve it a bundle."""
    a, b = peers
    req = build_prekey_fetch(a.client.identity, a.client.my_addresses)
    other = generate_prekey_pair()
    req["from"] = dict(req["from"], box_pub=other.x_pub_b64)
    req.update(a.client.identity.sign_dual(req))  # re-sign: sigs valid
    assert b.daemon.handle_prekey_fetch(req, "127.0.0.1") == \
        (202, {"status": "accepted"})


def test_blocked_contact_gets_generic_202(peers):
    a, b = peers
    b.client.block("Alice")
    assert _fetch(a, b) == (202, {"status": "accepted"})


def test_rate_limit_drops_fetch_before_any_bundle(peers, monkeypatch):
    a, b = peers
    monkeypatch.setitem(daemon_mod.RATE_LIMITS, "prekey-fetch", 2)
    assert _fetch(a, b)[0] == 200
    assert _fetch(a, b)[0] == 200
    assert _fetch(a, b) == (202, {"status": "accepted"})


def test_maintenance_rotates_spk_and_hard_deletes_past_grace(peers):
    a, b = peers
    daemon = b.daemon
    assert daemon.maintain_prekeys(force=True) is True
    first_spk = daemon.store.current_own_spk()
    assert first_spk is not None
    assert daemon.store.count_own_prekeys(kind="opk") == PREKEY_OPK_POOL
    # One second before the SPK expires: no rotation.
    daemon.maintain_prekeys(
        now=first_spk["created_at"] + PREKEY_SPK_LIFETIME_SECS - 1,
        force=True)
    assert daemon.store.current_own_spk()["id"] == first_spk["id"]
    # Past expiry: rotation happens, old SPK kept through grace.
    t_rot = first_spk["expires_at"] + 1
    daemon.maintain_prekeys(now=t_rot, force=True)
    rotated = daemon.store.current_own_spk()
    assert rotated["id"] != first_spk["id"]
    assert daemon.store.get_own_prekey(first_spk["id"]) is not None
    # Past grace: the old SPK's row (and wrapped secrets) are GONE.
    daemon.maintain_prekeys(
        now=t_rot + PREKEY_SPK_GRACE_SECS + 1, force=True)
    assert daemon.store.get_own_prekey(first_spk["id"]) is None
    assert daemon.store.current_own_spk() is not None


def test_maintenance_deletes_expired_issued_opks_and_refills(peers):
    a, b = peers
    daemon = b.daemon
    _, body = _fetch(a, b)
    handed = body["bundle"]["opks"][0]["id"]
    row = daemon.store.get_own_prekey(handed)
    daemon.maintain_prekeys(now=row["expires_at"] + 1, force=True)
    assert daemon.store.get_own_prekey(handed) is None
    assert daemon.store.count_own_prekeys(kind="opk") == PREKEY_OPK_POOL


def test_prekey_secrets_never_plaintext_at_rest(peers, tmp_path):
    a, b = peers
    _fetch(a, b)
    store = b.daemon.store
    box = b.daemon._local_secret_box()
    raw_db = (b.home / "relay.db").read_bytes()
    for row in store.list_own_prekeys():
        secrets = store.unwrap_own_prekey(row, box)
        assert secrets["x_secret"] not in raw_db
        assert secrets["pq_secret"] not in raw_db
    # The keyfile carries no prekey material: a stolen keyfile alone
    # has nothing to decrypt a consumed-OPK envelope with.
    from hermes_relay.identity import load_keyfile_at
    keyfile = load_keyfile_at(b.home)
    assert not any("prekey" in k for k in keyfile)
