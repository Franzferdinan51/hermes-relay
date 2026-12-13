"""Conversations view — the desktop Chats list (client.conversations_view).

Regression coverage for the bug Duckets hit 2026-12-12: the Chats
list was derived from the incoming-only inbox view, so after he
cleared the Stephano conversation and sent a new message, no chat
row appeared — the outgoing message never enters the inbox view.
A conversation whose latest or only messages are OUTGOING must
still be listed.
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


def _wait_body(client, peer_name, body, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        msgs = client.thread(peer_name)["messages"]
        if any(m["body"] == body for m in msgs):
            return msgs
        time.sleep(0.2)
    raise AssertionError(f"{body!r} never arrived")


def _conv(client, peer_name):
    for entry in client.conversations_view():
        if entry["peer_name"] == peer_name:
            return entry
    return None


def test_outgoing_only_conversation_is_listed(pair):
    alice, bob = pair
    alice.client.send("Bob", "first word")
    entry = _conv(alice.client, "Bob")
    assert entry is not None, "outgoing-only conversation missing"
    assert entry["latest"]["body"] == "first word"
    assert entry["latest"]["direction"] == "out"
    assert entry["unread"] == 0


def test_cleared_conversation_reappears_on_new_send(pair):
    alice, bob = pair
    bob.client.send("Alice", "hello alice")
    _wait_body(alice.client, "Bob", "hello alice")
    assert _conv(alice.client, "Bob") is not None

    alice.client.delete_conversation("Bob")
    assert _conv(alice.client, "Bob") is None

    alice.client.send("Bob", "starting over")
    entry = _conv(alice.client, "Bob")
    assert entry is not None, "re-started conversation missing"
    assert entry["latest"]["body"] == "starting over"
    assert entry["latest"]["direction"] == "out"


def test_incoming_latest_and_unread_count(pair):
    alice, bob = pair
    bob.client.send("Alice", "one")
    bob.client.send("Alice", "two")
    _wait_body(alice.client, "Bob", "two")
    entry = _conv(alice.client, "Bob")
    assert entry is not None
    assert entry["latest"]["direction"] == "in"
    assert entry["latest"]["body"] == "two"
    assert entry["unread"] == 2
    # inbox_view stays incoming-only (it backs the unread surfaces)
    assert all(m["direction"] == "in"
               for m in alice.client.inbox_view())
