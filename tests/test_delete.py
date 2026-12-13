"""Local message deletion — store + client (docs/GROUPS.md for the
group side).

Deletion is LOCAL ONLY: rows leave this device's store and
attachment ciphertext dies with its last local reference. Nothing
is retracted — the peer keeps their copies, which several tests
assert outright.
"""

import time

import pytest

from helpers import befriend, make_peers


@pytest.fixture()
def pair(tmp_path):
    peers = make_peers(tmp_path, names=("Alice", "Bob"))
    befriend(peers[0], peers[1])
    yield peers
    for p in peers:
        p.stop_daemon()


@pytest.fixture()
def trio(tmp_path):
    peers = make_peers(tmp_path, names=("Alice", "Bob", "Carol"))
    alice, bob, carol = peers
    befriend(alice, bob)
    befriend(alice, carol)
    befriend(bob, carol)
    yield peers
    for p in peers:
        p.stop_daemon()


def _wait_body(client, peer_name, body, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        msgs = client.thread(peer_name)["messages"]
        if any(m["body"] == body for m in msgs):
            return msgs
        time.sleep(0.2)
    raise AssertionError(f"{body!r} never arrived")


def _wait_attachment(client, peer_name, timeout=10):
    """Wait for a message with an attachment in the thread; return
    (message_id, blob_id) from the receiver's local manifest."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for msg in client.thread(peer_name)["messages"]:
            metas = client._manifest(
                client.store.get_message(msg["id"]))
            if metas:
                return msg["id"], metas[0]["blob"]
        time.sleep(0.2)
    raise AssertionError("attachment never arrived")


def test_delete_single_message(pair):
    alice, bob = pair
    alice.client.send("Bob", "keep me")
    sent = alice.client.send("Bob", "delete me")
    _wait_body(bob.client, "Alice", "delete me")

    result = bob.client.delete_messages([sent["id"]])
    assert result["deleted"] == 1
    bodies = [m["body"] for m in bob.client.thread("Alice")["messages"]]
    assert bodies == ["keep me"]
    # Already-gone and unknown ids are a no-op, not an error.
    assert bob.client.delete_messages([sent["id"]])["deleted"] == 0
    assert bob.client.delete_messages(["no-such-id"])["deleted"] == 0
    # Alice's copy is untouched — deletion never retracts.
    bodies = [m["body"] for m in alice.client.thread("Bob")["messages"]]
    assert "delete me" in bodies


def test_delete_conversation_removes_only_that_peer(trio):
    alice, bob, carol = trio
    alice.client.send("Bob", "for bob")
    alice.client.send("Carol", "for carol")
    bob.client.send("Alice", "from bob")
    _wait_body(alice.client, "Bob", "from bob")
    _wait_body(alice.client, "Carol", "for carol")

    result = alice.client.delete_conversation("Bob")
    assert result["deleted"] == 2  # one out, one in
    assert alice.client.thread("Bob")["messages"] == []
    bodies = [m["body"] for m in alice.client.thread("Carol")["messages"]]
    assert bodies == ["for carol"]
    # Bob's side is untouched.
    bodies = [m["body"] for m in bob.client.thread("Alice")["messages"]]
    assert "for bob" in bodies and "from bob" in bodies


def test_delete_group_messages(trio):
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    alice.client.send_group(group["id"], "group one")
    alice.client.send("Bob", "just bob")  # plain 1:1 — must survive
    _wait_body(bob.client, "Alice", "group one")

    # Alice's side holds one fan-out copy per member.
    result = alice.client.delete_group_messages("Weekend")
    assert result["deleted"] == 2
    # The group record stays; its history is gone.
    thread = alice.client.group_thread("Weekend")
    assert thread["messages"] == []
    bodies = [m["body"] for m in alice.client.thread("Bob")["messages"]]
    assert bodies == ["just bob"]

    # Bob's side: his single incoming copy goes too.
    result = bob.client.delete_group_messages(group["id"])
    assert result["deleted"] == 1
    assert bob.client.group_thread(group["id"])["messages"] == []


def test_attachment_blob_removed_with_last_reference(pair, tmp_path):
    alice, bob = pair
    src = tmp_path / "note.txt"
    src.write_bytes(b"secret contents " * 8)
    alice.client.send("Bob", "with file", attachments=[str(src)])
    msg_id, blob_id = _wait_attachment(bob.client, "Alice")
    assert bob.client.blobs.has(blob_id)
    assert bob.client.store.get_blob(blob_id) is not None

    assert bob.client.delete_messages([msg_id])["deleted"] == 1
    assert not bob.client.blobs.has(blob_id)
    assert bob.client.store.get_blob(blob_id) is None


def test_attachment_blob_kept_while_row_references_it(pair, tmp_path):
    alice, bob = pair
    src = tmp_path / "note.txt"
    src.write_bytes(b"shared ciphertext " * 8)
    alice.client.send("Bob", "with file", attachments=[str(src)])
    first_id, blob_id = _wait_attachment(bob.client, "Alice")

    # A second envelope names the same ciphertext (content-addressed
    # store): the blob row re-points at the newer message, exactly
    # as store.reference_blob does when a delivery lands.
    alice.client.send("Bob", "second message")
    msgs = _wait_body(bob.client, "Alice", "second message")
    second_id = [m["id"] for m in msgs
                 if m["body"] == "second message"][0]
    bob.client.store.reference_blob(blob_id, second_id)

    # Deleting the first message must keep the file — still
    # referenced by the second.
    assert bob.client.delete_messages([first_id])["deleted"] == 1
    assert bob.client.blobs.has(blob_id)
    # Deleting the last referencing message removes it.
    assert bob.client.delete_messages([second_id])["deleted"] == 1
    assert not bob.client.blobs.has(blob_id)
    assert bob.client.store.get_blob(blob_id) is None


def test_outgoing_blob_kept_while_manifest_references_it(pair, tmp_path):
    alice, bob = pair
    src = tmp_path / "data.bin"
    src.write_bytes(b"\x07" * 64)
    sent = alice.client.send("Bob", "file out", attachments=[str(src)])
    row = alice.client.store.get_message(sent["id"])
    blob_id = alice.client._manifest(row)[0]["blob"]
    assert alice.client.blobs.has(blob_id)

    # A second outgoing row whose stored manifest names the same
    # blob (the manifest is the sender-side reference of record).
    alice.client.store.add_message(
        msg_id="second-ref", peer=bob.client.identity.sign_pub_b64,
        direction="out", ts=time.time(), status="delivered",
        local_ct=row["local_ct"],
        attachments=[{"blob": blob_id, "name": "data.bin"}])

    assert alice.client.delete_messages([sent["id"]])["deleted"] == 1
    assert alice.client.blobs.has(blob_id)
    # The blob row re-pointed at the surviving referencing message.
    blob_row = alice.client.store.get_blob(blob_id)
    assert blob_row is not None and blob_row["msg_id"] == "second-ref"

    assert alice.client.delete_messages(["second-ref"])["deleted"] == 1
    assert not alice.client.blobs.has(blob_id)
    assert alice.client.store.get_blob(blob_id) is None
