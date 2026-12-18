"""Client prekey send path + daemon v2 ingress (docs/PREKEYS.md, step 5).

The claims under test:
  * fetch_prekeys stores a VERIFIED bundle, pins the contact
    prekey-capable (one-way), and discards a tampered bundle entire —
    no keys saved, no pin.
  * A capable contact is sent v2: one OPK spent per message at build
    time, a different OPK for the next message; the recipient's
    daemon consumes (hard-deletes) the OPK at ingress, the message
    stays readable through the client's local_ct read path, and a
    verbatim replay of the captured envelope is rejected.
  * Downgrade refusal: a capable contact with no SPK held and no
    reachable bundle is QUEUED with wire_ct=None — never sent v1 —
    and deliver_prekey_queued delivers it as v2 later.
  * SPK-only mode works when the OPK pool is drained and does not
    consume the recipient's SPK.
  * A non-capable contact still gets plain v1 (interop regression).
  * Stolen-keyfile simulation (the ROADMAP done-when): a captured
    OPK-mode envelope cannot be opened with keyfile-derived material
    alone once its OPK is consumed — a lookup holding only the SPK
    halves fails.
"""

import copy
import json

import pytest

from hermes_relay import client as client_mod
from hermes_relay.daemon import PREKEY_OPK_BATCH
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


def _captured_envelope(sender_peer, recipient_peer, msg_id):
    """Rebuild the exact wire envelope from the sender's stored blob
    — what a network capture of the delivery would contain."""
    blob = _wire(sender_peer, msg_id)
    env = {"v": 1, "type": "message",
           "from": sender_peer.client.identity.sign_pub_b64,
           "to": recipient_peer.client.identity.sign_pub_b64,
           "kem_ct": blob["kem_ct"], "ct": blob["ct"]}
    for field in ("eph_pub", "spk_id", "opk_id"):
        if blob.get(field):
            env[field] = blob[field]
    return env


# ----------------------------------------------------------------------
# 1 + 2: fetch_prekeys — success, and tampered bundle discarded entire
# ----------------------------------------------------------------------

def test_fetch_prekeys_saves_bundle_and_pins_capable(peers):
    a, b = peers
    result = a.client.fetch_prekeys("Bob")
    assert result["fetched"] is True
    assert result["opks"] == PREKEY_OPK_BATCH
    assert result["spk_id"]
    bob = _bob_pub(b)
    assert a.client.store.count_peer_opks(bob) == PREKEY_OPK_BATCH
    assert a.client.store.get_peer_spk(bob)["spk_id"] == result["spk_id"]
    contact = a.client.store.get_contact(bob)
    assert contact["prekey_capable"] == 1


def test_fetch_prekeys_tampered_bundle_discarded(peers, monkeypatch):
    a, b = peers
    real_send_first = client_mod.send_first

    def tampering_send_first(addresses, path, payload, **kw):
        code, resp = real_send_first(addresses, path, payload, **kw)
        if path == "/v1/prekey-fetch" and code == 200 and resp:
            resp = copy.deepcopy(resp)
            spk = resp["bundle"]["spk"]
            first = spk["x_pub"][0]
            spk["x_pub"] = ("A" if first != "A" else "B") + spk["x_pub"][1:]
        return code, resp

    monkeypatch.setattr(client_mod, "send_first", tampering_send_first)
    result = a.client.fetch_prekeys("Bob")
    assert result["fetched"] is False
    bob = _bob_pub(b)
    assert a.client.store.get_peer_spk(bob) is None
    assert a.client.store.count_peer_opks(bob) == 0
    # A discarded bundle must NOT set the one-way capability pin.
    assert a.client.store.get_contact(bob)["prekey_capable"] == 0


# ----------------------------------------------------------------------
# 3 + 4: OPK-mode send, per-message spend, consumption + replay rejection
# ----------------------------------------------------------------------

def test_opk_send_consumption_and_replay(peers):
    a, b = peers
    a.client.fetch_prekeys("Bob")
    bob = _bob_pub(b)

    first = a.client.send("Bob", "first v2 message")
    assert first["status"] == "delivered"
    blob1 = _wire(a, first["id"])
    assert blob1.get("eph_pub") and blob1.get("opk_id")
    opk1 = blob1["opk_id"]
    # The spent OPK is marked used in Alice's store at build time.
    rows = {r["opk_id"]: r for r in a.client.store.list_peer_prekeys(bob)
            if r.get("opk_id")}
    assert rows[opk1]["used"] == 1
    # Bob reads the body through his client (the local_ct read path —
    # the wire copy is unopenable now by design).
    assert "first v2 message" in _thread_bodies(b, "Alice")
    # Consumption: Bob's daemon hard-deleted that OPK at ingress.
    assert b.daemon.store.get_own_prekey(opk1) is None
    assert b.daemon.store.get_own_prekey(blob1["spk_id"]) is not None

    # A second send spends a DIFFERENT one-time prekey.
    second = a.client.send("Bob", "second v2 message")
    assert second["status"] == "delivered"
    blob2 = _wire(a, second["id"])
    assert blob2.get("opk_id") and blob2["opk_id"] != opk1
    assert "second v2 message" in _thread_bodies(b, "Alice")

    # Verbatim replay of the captured first envelope: its OPK is
    # gone, so Bob's daemon rejects it — generic 202, nothing stored.
    envelope = _captured_envelope(a, b, first["id"])
    before = b.daemon.store.count_messages()
    status, body = b.daemon.handle_message(envelope, "127.0.0.1")
    assert status == 202 and body == {"status": "accepted"}
    assert b.daemon.store.count_messages() == before


# ----------------------------------------------------------------------
# 5: downgrade refusal — capable, no SPK, unreachable → queued, never v1
# ----------------------------------------------------------------------

def test_downgrade_refusal_then_deferred_delivery(peers):
    a, b = peers
    bob = _bob_pub(b)
    # Alice's own daemon flush would race the manual deferred
    # delivery below; the client path under test does not need it.
    a.stop_daemon()
    # Pin Bob capable WITHOUT any bundle, and make him unreachable
    # for Alice: pin delivery to a dead address only.
    a.client.store.set_prekey_capable(bob)
    a.client.store.set_preferred_address(bob, "127.0.0.1:9", strict=True)

    result = a.client.send("Bob", "never v1")
    assert result["status"] == "queued"
    assert result["prekey_pending"] is True
    row = a.client.store.get_message(result["id"])
    assert row["wire_ct"] is None  # no envelope was ever built
    assert row["status"] == "queued"
    assert _thread_bodies(b, "Alice") == []

    # Bob reachable again: the deferred path fetches, builds v2 and
    # delivers — still never v1.
    a.client.store.set_preferred_address(
        bob, f"127.0.0.1:{b.port}", strict=True)
    assert a.client.deliver_prekey_queued("Bob") == 1
    row = a.client.store.get_message(result["id"])
    assert row["status"] == "delivered"
    blob = json.loads(row["wire_ct"])
    assert blob.get("eph_pub") and blob.get("spk_id")
    assert "never v1" in _thread_bodies(b, "Alice")


# ----------------------------------------------------------------------
# 6: SPK-only mode — drained OPK pool, SPK survives on the recipient
# ----------------------------------------------------------------------

def test_spk_only_send_when_opks_drained(peers):
    a, b = peers
    a.client.fetch_prekeys("Bob")
    bob = _bob_pub(b)
    spk = a.client.store.get_peer_spk(bob)
    # Drain the pool: re-save the same SPK with zero OPKs.
    a.client.store.save_peer_prekeys(
        bob, spk_id=spk["spk_id"], spk_x_pub=spk["spk_x_pub"],
        spk_pq_pub=spk["spk_pq_pub"],
        spk_expires_at=spk["spk_expires_at"], opks=[])
    assert a.client.store.count_peer_opks(bob, unused_only=True) == 0

    result = a.client.send("Bob", "spk only please")
    assert result["status"] == "delivered"
    blob = _wire(a, result["id"])
    assert blob.get("eph_pub") and blob.get("spk_id")
    assert "opk_id" not in blob
    assert "spk only please" in _thread_bodies(b, "Alice")
    # SPK-only consumes nothing one-time: Bob's SPK row survives.
    assert b.daemon.store.get_own_prekey(blob["spk_id"]) is not None


# ----------------------------------------------------------------------
# 7: v1 interop regression — non-capable contact, no v2 fields
# ----------------------------------------------------------------------

def test_v1_for_non_capable_contact(peers):
    a, b = peers
    assert a.client.store.get_contact(_bob_pub(b))["prekey_capable"] == 0
    result = a.client.send("Bob", "plain v1 hello")
    assert result["status"] == "delivered"
    blob = _wire(a, result["id"])
    assert set(blob) == {"kem_ct", "ct"}  # no eph_pub / spk_id / opk_id
    assert "plain v1 hello" in _thread_bodies(b, "Alice")


# ----------------------------------------------------------------------
# 8: stolen-keyfile simulation — consumed OPK envelope stays sealed
# ----------------------------------------------------------------------

def test_stolen_keyfile_cannot_open_consumed_opk_envelope(peers):
    a, b = peers
    a.client.fetch_prekeys("Bob")
    result = a.client.send("Bob", "forward secret")
    assert result["status"] == "delivered"
    blob = _wire(a, result["id"])
    assert blob.get("opk_id")
    # Ingress consumed (hard-deleted) the OPK on Bob's side.
    assert b.daemon.store.get_own_prekey(blob["opk_id"]) is None

    envelope = _captured_envelope(a, b, result["id"])
    bob_store = b.daemon.store
    box = b.daemon._local_secret_box()
    assert box is not None

    def keyfile_only_lookup(spk_id, opk_id):
        """Everything a stolen keyfile could still derive: the SPK
        halves (from the DB a thief would also need — and even then
        the OPK row no longer exists anywhere to unwrap)."""
        row = bob_store.get_own_prekey(spk_id)
        if row is None:
            return None
        secrets = bob_store.unwrap_own_prekey(row, box)
        return {"spk_x_secret": secrets["x_secret"],
                "spk_pq_secret": secrets["pq_secret"]}

    opened = open_message_envelope(
        b.client.identity, envelope, a.client.identity.public_card(),
        prekey_lookup=keyfile_only_lookup)
    assert opened is None
