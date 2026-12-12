"""Rich messages: attachments end to end (PROTOCOL.md §5.5).

Pins the properties the feature promises:

- binary round-trip through encrypt → push → store → decrypt, with
  the envelope's signed SHA-256 verified after decryption;
- tamper-evidence: a flipped ciphertext byte fails loudly, leaves
  no output file, and is never silently accepted;
- caps enforced BEFORE transfer on the sender and DURING transfer
  on the receiver (an over-cap stream is aborted and discarded);
- only accepted contacts can push blobs, and only with a valid
  dual-signed ticket;
- orphan blobs (pushed, never referenced by an envelope) are
  garbage-collected after the grace period; referenced ones are not;
- an attachment-less read path (an old peer) still gets the text;
- a message whose blob never arrived still shows its text, with the
  attachment marked missing.
"""

import hashlib
import io
import os
import threading
import time

import nacl.utils
import pytest

from helpers import Peer, befriend, make_peers
from hermes_relay import blobs as blobmod
from hermes_relay.blobs import BlobStore, BlobTooLarge, BlobCorrupt
from hermes_relay.client import RelayClient, RelayError
from hermes_relay.daemon import RelayDaemon
from hermes_relay.discovery import FakeDHT
from hermes_relay.identity import update_keyfile_at
from hermes_relay.protocol import (build_blob_ticket,
                                   build_message_envelope,
                                   open_message_envelope)
from hermes_relay.transport import deliver_blob, send_blob


def _wait_for(fn, timeout=10.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(interval)
    return fn()


# ---------------------------------------------------------------------------
# blob stream crypto (unit)
# ---------------------------------------------------------------------------

def test_blob_stream_roundtrip_multichunk():
    key = nacl.utils.random(32)
    data = os.urandom(blobmod.CHUNK * 2 + 12345)
    ct_buf = io.BytesIO()
    size, sha = blobmod.encrypt_stream(io.BytesIO(data), ct_buf, key)
    assert size == len(data)
    assert sha == hashlib.sha256(data).hexdigest()
    out = io.BytesIO()
    size2, sha2 = blobmod.decrypt_stream(io.BytesIO(ct_buf.getvalue()),
                                         out, key)
    assert (size2, sha2) == (size, sha)
    assert out.getvalue() == data


def test_blob_stream_tamper_fails():
    key = nacl.utils.random(32)
    data = os.urandom(100_000)
    ct_buf = io.BytesIO()
    blobmod.encrypt_stream(io.BytesIO(data), ct_buf, key)
    raw = bytearray(ct_buf.getvalue())
    raw[len(raw) // 2] ^= 0xFF
    with pytest.raises(BlobCorrupt):
        blobmod.decrypt_stream(io.BytesIO(bytes(raw)), io.BytesIO(), key)


def test_put_stream_enforces_cap_mid_stream(tmp_path):
    store = BlobStore(tmp_path)
    payload = os.urandom(300_000)
    with pytest.raises(BlobTooLarge):
        store.put_stream(io.BytesIO(payload), limit=100_000)
    # The partial file was discarded — nothing is left behind.
    assert list(store.dir.iterdir()) == []


def test_put_stream_content_addressed(tmp_path):
    store = BlobStore(tmp_path)
    payload = os.urandom(50_000)
    blob_id, size = store.put_stream(io.BytesIO(payload), limit=1_000_000)
    assert blob_id == hashlib.sha256(payload).hexdigest()
    assert size == len(payload)
    assert store.has(blob_id)
    # Idempotent: the same bytes again are a no-op success.
    again, _ = store.put_stream(io.BytesIO(payload), limit=1_000_000)
    assert again == blob_id


# ---------------------------------------------------------------------------
# caps + settings
# ---------------------------------------------------------------------------

def test_attachment_caps_settings_roundtrip(tmp_path):
    RelayClient.create(tmp_path / "a", name="A")
    client = RelayClient(tmp_path / "a")
    assert client.get_settings()["max_attachment_mb"] == 500
    assert client.get_settings()["max_message_attachments_mb"] == 1024
    client.update_settings(max_attachment_mb=2,
                           max_message_attachments_mb=3)
    fresh = RelayClient(tmp_path / "a")
    assert fresh.max_attachment_bytes() == 2 * 1024 * 1024
    assert fresh.max_message_attachments_bytes() == 3 * 1024 * 1024


def test_sender_refuses_oversize_before_transfer(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    alice.client.update_settings(max_attachment_mb=1)
    big = tmp_path / "big.bin"
    big.write_bytes(os.urandom(2 * 1024 * 1024))
    with pytest.raises(RelayError, match="per-file cap"):
        alice.client.send("Bob", "too big", attachments=[str(big)])
    # Nothing was stored or queued on either side.
    assert alice.client.history("Bob") == []
    assert bob.client.inbox() == []


def test_sender_refuses_over_total_cap(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    alice.client.update_settings(max_attachment_mb=10,
                                 max_message_attachments_mb=1)
    f1 = tmp_path / "a.bin"
    f2 = tmp_path / "b.bin"
    f1.write_bytes(os.urandom(700_000))
    f2.write_bytes(os.urandom(700_000))
    with pytest.raises(RelayError, match="per-message cap"):
        alice.client.send("Bob", "too much",
                          attachments=[str(f1), str(f2)])


# ---------------------------------------------------------------------------
# live drills (two identities, real loopback daemons)
# ---------------------------------------------------------------------------

PNG = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
MP4 = (b"\x00\x00\x00\x18ftypmp42" + os.urandom(4096))


def test_live_rich_message_drill(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    png = tmp_path / "pic.png"
    png.write_bytes(PNG)
    mp4 = tmp_path / "clip.mp4"
    mp4.write_bytes(MP4)
    blob = tmp_path / "notes.bin"
    blob.write_bytes(os.urandom(2048))
    result = alice.client.send(
        "Bob", "rich **hello** — see https://example.com/spec",
        attachments=[str(png), str(mp4), str(blob)])
    assert result["status"] == "delivered"
    inbox = bob.client.inbox()
    assert len(inbox) == 1
    msg = inbox[0]
    assert msg["body"].startswith("rich **hello**")
    atts = {a["name"]: a for a in msg["attachments"]}
    assert set(atts) == {"pic.png", "clip.mp4", "notes.bin"}
    assert atts["pic.png"]["mime"] == "image/png"
    assert atts["clip.mp4"]["mime"] == "video/mp4"
    assert all(a["state"] == "ready" for a in atts.values())
    for name, original in (("pic.png", PNG), ("clip.mp4", MP4)):
        got_name, _mime, data = bob.client.get_attachment(
            msg["id"], atts[name]["id"])
        assert got_name == name
        assert data == original
        assert atts[name]["sha256"] == hashlib.sha256(original).hexdigest()
    # The sender's own thread view can open them too (self-wrapped key).
    mine = alice.client.history("Bob")[0]
    _n, _m, data = alice.client.get_attachment(
        mine["id"], mine["attachments"][0]["id"])
    assert data == PNG


def test_live_big_file_over_25mb(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    big = tmp_path / "movie.bin"
    payload = os.urandom(60 * 1024 * 1024 + 777)
    big.write_bytes(payload)
    expect = hashlib.sha256(payload).hexdigest()
    result = alice.client.send("Bob", "the big one",
                               attachments=[str(big)])
    assert result["status"] == "delivered"
    msg = bob.client.inbox()[0]
    att = msg["attachments"][0]
    assert att["size"] == len(payload)
    assert att["sha256"] == expect
    out = tmp_path / "movie.out"
    info = bob.client.decrypt_attachment_to(msg["id"], att["id"], out)
    assert info["sha256"] == expect
    assert hashlib.sha256(out.read_bytes()).hexdigest() == expect


def test_queued_message_pushes_blobs_on_flush(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    bob.stop_daemon()
    f = tmp_path / "later.txt"
    f.write_bytes(b"store and forward me")
    result = alice.client.send("Bob", "offline?", attachments=[str(f)])
    assert result["status"] == "queued"
    bob.start_daemon(port=bob.port)  # production binds a fixed port
    assert _wait_for(lambda: bob.client.inbox(mark_read=False),
                     timeout=15)
    msg = bob.client.inbox()[0]
    _n, _m, data = bob.client.get_attachment(
        msg["id"], msg["attachments"][0]["id"])
    assert data == b"store and forward me"


def test_tampered_blob_is_refused(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    f = tmp_path / "doc.bin"
    f.write_bytes(os.urandom(5000))
    alice.client.send("Bob", "fragile", attachments=[str(f)])
    msg = bob.client.inbox()[0]
    att = msg["attachments"][0]
    # Flip a byte in the stored ciphertext on Bob's side.
    blob_id = bob.client._manifest(
        bob.client.store.get_message(msg["id"]))[0]["blob"]
    path = bob.client.blobs.path(blob_id)
    raw = bytearray(path.read_bytes())
    raw[100] ^= 0xFF
    path.write_bytes(bytes(raw))
    out = tmp_path / "should-not-exist.bin"
    with pytest.raises(RelayError):
        bob.client.decrypt_attachment_to(msg["id"], att["id"], out)
    assert not out.exists()


def test_missing_blob_state_text_survives(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    f = tmp_path / "gone.png"
    f.write_bytes(PNG)
    alice.client.send("Bob", "text outlives the blob",
                      attachments=[str(f)])
    msg = bob.client.inbox()[0]
    blob_id = bob.client._manifest(
        bob.client.store.get_message(msg["id"]))[0]["blob"]
    bob.client.blobs.delete(blob_id)
    view = bob.client.inbox_view()[0]
    assert view["body"] == "text outlives the blob"
    assert view["attachments"][0]["state"] == "missing"
    with pytest.raises(RelayError, match="has not arrived"):
        bob.client.get_attachment(msg["id"],
                                  view["attachments"][0]["id"])


# ---------------------------------------------------------------------------
# daemon-side enforcement
# ---------------------------------------------------------------------------

def _bob_with_cap(tmp_path, cap_mb):
    """A Bob whose daemon enforces a small per-file cap."""
    dht = FakeDHT()
    alice = Peer(tmp_path / "alice", "Alice", dht=dht)
    home = tmp_path / "bob"
    RelayClient.create(home, name="Bob", addresses=["127.0.0.1:9"])
    update_keyfile_at(home, max_attachment_mb=cap_mb)
    daemon = RelayDaemon(home, host="127.0.0.1", port=0,
                         flush_interval=0.2, discovery=dht)
    server = daemon.start()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    bob_client = RelayClient(home, discovery=dht)
    bob_client.set_invite_addresses([f"127.0.0.1:{daemon.port}"])
    alice.client.add_contact(bob_client.invite_token())
    reqs = bob_client.list_requests()
    bob_client.accept_request(reqs[0]["id"])
    assert alice.client.list_contacts()[0]["status"] == "accepted"
    return alice, bob_client, daemon


def test_receiver_refuses_oversize_blob_before_reading(tmp_path):
    alice, bob_client, daemon = _bob_with_cap(tmp_path, cap_mb=1)
    big = tmp_path / "big.bin"
    big.write_bytes(os.urandom(2 * 1024 * 1024))
    key = nacl.utils.random(32)
    blob_id, _size, _sha, ct_size = \
        alice.client.blobs.put_encrypted_file(big, key)
    ticket = build_blob_ticket(alice.client.identity, blob_id, ct_size)
    status, _body = send_blob(f"127.0.0.1:{daemon.port}", ticket,
                              alice.client.blobs.path(blob_id), ct_size)
    assert status == 202
    assert not daemon.blobs.has(blob_id)
    assert daemon.store.get_blob(blob_id) is None
    daemon.stop()


def test_blob_push_rejects_strangers_and_bad_signatures(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    mallory = Peer(tmp_path / "mallory", "Mallory")
    f = tmp_path / "x.bin"
    f.write_bytes(os.urandom(1000))
    key = nacl.utils.random(32)
    blob_id, _s, _h, ct_size = \
        mallory.client.blobs.put_encrypted_file(f, key)
    ticket = build_blob_ticket(mallory.client.identity, blob_id, ct_size)
    addr = f"127.0.0.1:{bob.daemon.port}"
    # Stranger (not a contact at all): the check refuses, no upload.
    assert deliver_blob([addr], ticket,
                        mallory.client.blobs.path(blob_id),
                        ct_size) == "retry"
    assert not bob.client.blobs.has(blob_id)
    # Forged ticket from a real contact's key id but wrong signature.
    good = build_blob_ticket(alice.client.identity, blob_id, ct_size)
    forged = dict(good, sig=good["sig"][:-4] + "AAAA")
    status, _ = send_blob(addr, forged,
                          mallory.client.blobs.path(blob_id), ct_size)
    assert status == 202
    assert not bob.client.blobs.has(blob_id)


def test_orphan_blob_gc_and_referenced_survival(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    # A referenced blob: arrives with a real message.
    f = tmp_path / "keep.bin"
    f.write_bytes(os.urandom(3000))
    alice.client.send("Bob", "keep me", attachments=[str(f)])
    msg = bob.client.inbox()[0]
    keep_id = bob.client._manifest(
        bob.client.store.get_message(msg["id"]))[0]["blob"]
    # An orphan: pushed with a valid ticket, never referenced.
    orphan = tmp_path / "orphan.bin"
    orphan.write_bytes(os.urandom(3000))
    key = nacl.utils.random(32)
    orphan_id, _s, _h, ct_size = \
        alice.client.blobs.put_encrypted_file(orphan, key)
    ticket = build_blob_ticket(alice.client.identity, orphan_id, ct_size)
    assert deliver_blob([f"127.0.0.1:{bob.daemon.port}"], ticket,
                        alice.client.blobs.path(orphan_id),
                        ct_size) == "ok"
    assert bob.client.blobs.has(orphan_id)
    # Age both rows past the grace period, then collect. (A fresh
    # connection: poking the daemon's shared connection from the test
    # thread is exactly the interleaving Store's lock exists to stop.)
    import sqlite3 as _sq
    _c = _sq.connect(str(bob.daemon.store.db_path), timeout=30.0)
    _c.execute("UPDATE blobs SET created_at=?",
               (time.time() - 48 * 3600,))
    _c.commit()
    _c.close()
    bob.daemon._last_gc = 0
    bob.daemon._gc_blobs()
    assert not bob.client.blobs.has(orphan_id)
    assert bob.daemon.store.get_blob(orphan_id) is None
    assert bob.client.blobs.has(keep_id)  # referenced: untouchable


# ---------------------------------------------------------------------------
# compatibility
# ---------------------------------------------------------------------------

def test_envelope_with_attachments_opens_as_text_for_old_readers(tmp_path):
    """The pre-attachment read path: a peer that only knows `body`
    decrypts the same envelope and gets the text — the attachments
    field is an unknown payload field, ignored per PROTOCOL §10."""
    alice, bob = make_peers(tmp_path, names=("Alice", "Bob"))
    befriend(alice, bob)
    contact = alice.client.resolve("Bob")
    meta = {"id": "a1", "name": "pic.png", "mime": "image/png",
            "size": 3, "sha256": "ab" * 32, "blob": "cd" * 32,
            "ct_size": 99, "key": {"kem_ct": "x", "ct": "y"}}
    envelope, _inner = build_message_envelope(
        alice.client.identity, contact, "plain text survives",
        attachments=[meta])
    bob_contact = bob.client.resolve("Alice")
    inner = open_message_envelope(bob.client.identity, envelope,
                                  bob_contact)
    assert inner is not None
    assert inner["body"] == "plain text survives"


def test_notify_text_mentions_attachments():
    from hermes_plugin.notify import format_message_notification
    text = format_message_notification({
        "peer_name": "Stephano", "body": "see these",
        "attachments": [{"name": "a.png"}, {"name": "b.mp4"}]})
    assert "📎 2 attachments: a.png, b.mp4" in text
    plain = format_message_notification(
        {"peer_name": "Stephano", "body": "just words"})
    assert "📎" not in plain
