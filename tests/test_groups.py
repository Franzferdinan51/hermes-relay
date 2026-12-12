"""Multi-send + fan-out groups (docs/GROUPS.md).

Three peers who all know each other: Alice creates a group with Bob
and Carol, sends to it, and both members file the message under the
same group id with the roster attached. Multi-send stays plain 1:1:
same text to several contacts, no group block, failures isolated.
"""

import time

import pytest

from hermes_relay.client import RelayError
from helpers import make_peers


def _befriend(a, b):
    a.client.add_contact(b.invite())
    deadline = time.time() + 10
    while time.time() < deadline:
        reqs = b.client.list_requests()
        if reqs:
            b.client.accept_request(reqs[0]["id"])
            return
        time.sleep(0.1)
    raise AssertionError("contact request never arrived")


@pytest.fixture()
def trio(tmp_path):
    peers = make_peers(tmp_path, names=("Alice", "Bob", "Carol"))
    alice, bob, carol = peers
    _befriend(alice, bob)
    _befriend(alice, carol)
    _befriend(bob, carol)
    yield peers
    for p in peers:
        p.stop_daemon()


def _wait_group_msg(client, group_id, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            thread = client.group_thread(group_id)
        except RelayError:
            thread = None  # the group exists locally only once a
            # group message has actually arrived and been filed
        if thread and thread["messages"]:
            return thread
        time.sleep(0.2)
    raise AssertionError("group message never arrived")


def test_group_fanout_roundtrip(trio):
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    assert len(group["members"]) == 3

    result = alice.client.send_group(group["id"], "trail on saturday?")
    assert len(result["sent"]) == 2
    assert result["failed"] == []

    for member in (bob, carol):
        thread = _wait_group_msg(member.client, group["id"])
        assert thread["group"]["name"] == "Weekend"
        bodies = [m["body"] for m in thread["messages"]]
        assert bodies == ["trail on saturday?"]
        assert thread["messages"][0]["peer_name"] == "Alice"
        assert thread["messages"][0]["group"]["id"] == group["id"]
        # The member learned the group from the message itself.
        known = member.client.list_groups()
        assert [g["id"] for g in known] == [group["id"]]
        assert len(known[0]["members"]) == 3

    # Alice's own copy of the thread shows her outgoing message once
    # per member copy, all filed under the group.
    mine = alice.client.group_thread("Weekend")
    assert {m["body"] for m in mine["messages"]} == {"trail on saturday?"}
    assert all(m["direction"] == "out" for m in mine["messages"])


def test_group_reply_stays_in_group(trio):
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    alice.client.send_group(group["id"], "first")
    _wait_group_msg(bob.client, group["id"])
    _wait_group_msg(carol.client, group["id"])

    bob.client.send_group(group["id"], "second — bob replies")
    thread = _wait_group_msg(carol.client, group["id"])
    bodies = [m["body"] for m in thread["messages"]]
    assert bodies == ["first", "second — bob replies"]
    senders = [m["peer_name"] for m in thread["messages"]]
    assert senders == ["Alice", "Bob"]


def test_group_needs_two_members(trio):
    alice, _, _ = trio
    with pytest.raises(RelayError):
        alice.client.create_group("Duo", ["Bob"])


def test_multi_send_is_plain_1to1(trio):
    alice, bob, carol = trio
    result = alice.client.send_multi(["Bob", "Carol", "Nobody"],
                                     "same text, no group")
    assert len(result["sent"]) == 2
    assert len(result["failed"]) == 1
    assert result["failed"][0]["to"] == "Nobody"

    deadline = time.time() + 10
    seen = {}
    while time.time() < deadline and len(seen) < 2:
        for name, peer in (("Bob", bob), ("Carol", carol)):
            msgs = peer.client.thread("Alice")["messages"]
            if msgs:
                seen[name] = msgs
        time.sleep(0.2)
    assert set(seen) == {"Bob", "Carol"}
    for msgs in seen.values():
        assert msgs[-1]["body"] == "same text, no group"
        assert msgs[-1]["group"] is None
    assert alice.client.list_groups() == []
