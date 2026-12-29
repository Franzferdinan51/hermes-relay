"""Two-daemon prekey drills (docs/PREKEYS.md, step 6).

Step 5's client tests called the deferred-delivery entry point by
hand and asserted v1 interop by wire shape. These drills close the
remaining roadmap gaps. Delivery legs run over real HTTP between
two live daemons; the one replay probe in the rotation drill calls
the daemon's message handler in-process (the handler IS the HTTP
endpoint's body — the generic-202 discipline is what's asserted).

  * Deferred delivery driven by the DAEMON FLUSH LOOP itself: a
    message queued with wire_ct=None (rule 4 — never v1) is fetched,
    rebuilt as v2 and delivered by Alice's restarted daemon, with no
    client delivery call in between, and Bob's daemon consumes the
    OPK at ingress.
  * Stale-envelope rebuild: a queued v2 envelope naming a prekey the
    peer has since rotated away (SPK past grace, hard-deleted) can
    never open again — proven against a positive control that opens
    the SAME reconstructed envelope before rotation — and
    deliver_prekey_queued re-encrypts it against the peer's NEW
    bundle (fresh OPK spend) and delivers that instead.
  * Old-build interop asserted end to end: two daemons whose
    clients never touch prekeys exchange v1 messages in both
    directions, readable on both sides, and neither side gains a
    capability pin or a peer prekey bundle as a side effect. (The
    daemons' own housekeeping still creates their OWN prekey pool —
    that is local state, asserted nowhere here; what interop must
    not do is pin or bundle the PEER.)
"""

import json
import time

import pytest

from hermes_relay.daemon import PREKEY_SPK_GRACE_SECS
from hermes_relay.protocol import open_message_envelope
from tests.helpers import befriend, make_peers


@pytest.fixture()
def peers(tmp_path):
    a, b = make_peers(tmp_path)
    befriend(a, b)
    yield a, b
    a.stop_daemon()
    b.stop_daemon()


def _bob_pub(peer_b):
    return peer_b.client.identity.sign_pub_b64


def _wire(peer, msg_id):
    row = peer.client.store.get_message(msg_id)
    assert row is not None
    return json.loads(row["wire_ct"]) if row["wire_ct"] else None


def _thread_bodies(peer, other_name):
    thread = peer.client.thread(other_name)
    return [m["body"] for m in thread["messages"]]


def _wait_for(predicate, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return predicate()


# ----------------------------------------------------------------------
# 1: deferred delivery driven by the daemon flush loop over HTTP
# ----------------------------------------------------------------------

def test_daemon_flush_delivers_prekey_queued(peers):
    a, b = peers
    bob = _bob_pub(b)
    # No flush loop racing us while we set the trap.
    a.stop_daemon()
    # Capable pin, no bundle held, Bob pinned to a dead address:
    # send() must queue with NO envelope (never a v1 downgrade).
    a.client.store.set_prekey_capable(bob)
    a.client.store.set_preferred_address(bob, "127.0.0.1:9", strict=True)
    result = a.client.send("Bob", "flush will carry this")
    assert result["status"] == "queued"
    assert result["prekey_pending"] is True
    row = a.client.store.get_message(result["id"])
    assert row["wire_ct"] is None

    # Bob reachable again; Alice's DAEMON (not a client delivery
    # call) must fetch the bundle, rebuild as v2 and deliver over
    # HTTP. start_daemon only re-advertises Alice's address.
    a.client.store.set_preferred_address(
        bob, f"127.0.0.1:{b.port}", strict=True)
    bob_before = b.daemon.store.count_messages()
    a.start_daemon()
    assert _wait_for(
        lambda: a.client.store.get_message(result["id"])["status"]
        == "delivered")
    blob = _wire(a, result["id"])
    assert blob.get("eph_pub") and blob.get("opk_id")
    # The envelope names Bob's actual current SPK, exactly one copy
    # of the message landed on Bob's side, and ingress over HTTP
    # consumed (hard-deleted) the OPK there.
    assert blob["spk_id"] == b.daemon.store.current_own_spk()["id"]
    assert b.daemon.store.count_messages() == bob_before + 1
    assert "flush will carry this" in _thread_bodies(b, "Alice")
    assert b.daemon.store.get_own_prekey(blob["opk_id"]) is None


# ----------------------------------------------------------------------
# 2: stale-envelope rebuild after the peer rotates past grace
# ----------------------------------------------------------------------

def test_stale_envelope_rebuilt_after_spk_rotation(peers):
    a, b = peers
    bob = _bob_pub(b)
    a.client.fetch_prekeys("Bob")
    spk1 = a.client.store.get_peer_spk(bob)
    assert spk1 is not None

    # Build a v2 envelope while Bob is unreachable: it stays queued,
    # naming SPK1 and one spent OPK from the first bundle.
    a.stop_daemon()
    a.client.store.set_preferred_address(bob, "127.0.0.1:9", strict=True)
    result = a.client.send("Bob", "rebuild me against new keys")
    assert result["status"] == "queued"
    old_blob = _wire(a, result["id"])
    assert old_blob["spk_id"] == spk1["spk_id"]
    old_opk = old_blob["opk_id"]
    old_envelope = {
        "v": 1, "type": "message",
        "from": a.client.identity.sign_pub_b64, "to": bob,
        "kem_ct": old_blob["kem_ct"], "ct": old_blob["ct"],
        "eph_pub": old_blob["eph_pub"], "spk_id": old_blob["spk_id"],
        "opk_id": old_opk}

    # Positive control: BEFORE any rotation, the reconstructed
    # envelope opens against Bob's own prekey rows (lookup mirrors
    # the daemon's, minus the consumption callback — this probe must
    # not burn the OPK). So the post-rotation rejection below is
    # isolated to the deleted keys, not a malformed reconstruction.
    bob_daemon = b.daemon

    def bob_lookup(spk_id, opk_id):
        box = bob_daemon._local_secret_box()
        spk_row = bob_daemon.store.get_own_prekey(spk_id)
        if spk_row is None or spk_row.get("kind") != "spk":
            return None
        spk_secrets = bob_daemon.store.unwrap_own_prekey(spk_row, box)
        out = {"spk_x_secret": spk_secrets["x_secret"],
               "spk_pq_secret": spk_secrets["pq_secret"]}
        if opk_id:
            opk_row = bob_daemon.store.get_own_prekey(opk_id)
            if opk_row is None or opk_row.get("kind") != "opk":
                return None
            opk_secrets = bob_daemon.store.unwrap_own_prekey(
                opk_row, box)
            out["opk_x_secret"] = opk_secrets["x_secret"]
            out["opk_pq_secret"] = opk_secrets["pq_secret"]
        return out

    opened = open_message_envelope(
        b.client.identity, old_envelope,
        a.client.identity.public_card(), prekey_lookup=bob_lookup)
    assert opened is not None
    assert opened["body"] == "rebuild me against new keys"
    assert bob_daemon.store.get_own_prekey(old_opk) is not None

    # Bob rotates: at the SPK's expiry a new SPK takes over and the
    # old one survives its grace window; past grace it — and the
    # by-then-expired issued OPK the envelope names — is
    # hard-deleted.
    bob_daemon.maintain_prekeys(force=True)
    current = bob_daemon.store.current_own_spk()
    assert current["id"] == spk1["spk_id"]
    t_rot = current["expires_at"] + 1
    bob_daemon.maintain_prekeys(now=t_rot, force=True)
    assert bob_daemon.store.current_own_spk()["id"] != spk1["spk_id"]
    assert bob_daemon.store.get_own_prekey(spk1["spk_id"]) is not None
    bob_daemon.maintain_prekeys(
        now=t_rot + PREKEY_SPK_GRACE_SECS + 1, force=True)
    assert bob_daemon.store.get_own_prekey(spk1["spk_id"]) is None
    assert bob_daemon.store.get_own_prekey(old_opk) is None
    spk2 = bob_daemon.store.current_own_spk()
    assert spk2 is not None and spk2["id"] != spk1["spk_id"]

    # The captured old envelope can never open now: generic 202,
    # nothing stored — a verbatim resend would lose the message.
    before = bob_daemon.store.count_messages()
    status, body = bob_daemon.handle_message(old_envelope, "127.0.0.1")
    assert status == 202 and body == {"status": "accepted"}
    assert bob_daemon.store.count_messages() == before

    # Alice refreshes her bundle view (SPK2 replaces SPK1, the stale
    # OPK set is discarded), which makes the stored envelope stale
    # by her own bookkeeping too.
    a.client.store.set_preferred_address(
        bob, f"127.0.0.1:{b.port}", strict=True)
    fetched = a.client.fetch_prekeys("Bob")
    assert fetched["fetched"] is True
    assert a.client.store.get_peer_spk(bob)["spk_id"] == spk2["id"]
    known = {r["opk_id"] for r in a.client.store.list_peer_prekeys(bob)
             if r.get("opk_id")}
    assert old_opk not in known

    # The deferred path rebuilds against the NEW bundle — fresh OPK
    # spend, new SPK — and delivers; Bob reads it and consumes the
    # new OPK at ingress.
    assert a.client.deliver_prekey_queued("Bob") == 1
    row = a.client.store.get_message(result["id"])
    assert row["status"] == "delivered"
    new_blob = json.loads(row["wire_ct"])
    assert new_blob["spk_id"] == spk2["id"]
    assert new_blob.get("opk_id") and new_blob["opk_id"] != old_opk
    assert "rebuild me against new keys" in _thread_bodies(b, "Alice")
    assert bob_daemon.store.get_own_prekey(new_blob["opk_id"]) is None


# ----------------------------------------------------------------------
# 3: old-build interop, end to end — v1 both directions, no pin
# ----------------------------------------------------------------------

def test_v1_interop_end_to_end_no_prekey_state(peers):
    a, b = peers
    bob = _bob_pub(b)
    alice = a.client.identity.sign_pub_b64

    down = a.client.send("Bob", "hello from the old world")
    assert down["status"] == "delivered"
    up = b.client.send("Alice", "and back again")
    assert up["status"] == "delivered"

    assert "hello from the old world" in _thread_bodies(b, "Alice")
    assert "and back again" in _thread_bodies(a, "Bob")
    for blob in (_wire(a, down["id"]), _wire(b, up["id"])):
        assert set(blob) == {"kem_ct", "ct"}  # pure v1 wire shape

    # The exchange created no PEER prekey state on either side: no
    # capability pin, no peer bundle held for the other party.
    for peer, other in ((a, bob), (b, alice)):
        contact = peer.client.store.get_contact(other)
        assert contact["prekey_capable"] == 0
        assert peer.client.store.get_peer_spk(other) is None
        assert peer.client.store.count_peer_opks(other) == 0
