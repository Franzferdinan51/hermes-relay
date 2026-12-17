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


def test_roster_is_first_seen_wins(trio):
    """A member's later block carrying a DIFFERENT roster files its
    message but never rewrites the local roster — otherwise any
    member could inject a new recipient into everyone else's
    fan-out (Codex review, 630358f)."""
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    alice.client.send_group(group["id"], "original roster")
    _wait_group_msg(carol.client, group["id"])

    dave_pub = "D" * 43  # a key Carol has never seen in this group
    roster = [m["sign_pub"] for m in group["members"]]
    forged = {"id": group["id"], "name": "Weekend",
              "members": roster + [dave_pub]}
    bob.client.send(carol.client.identity.sign_pub_b64, "forged roster",
                    group=forged)
    deadline = time.time() + 10
    while time.time() < deadline:
        thread = carol.client.group_thread(group["id"])
        if any(m["body"] == "forged roster" for m in thread["messages"]):
            break
        time.sleep(0.2)
    known = carol.client.list_groups()
    assert len(known) == 1
    member_pubs = [m["sign_pub"] for m in known[0]["members"]]
    assert dave_pub not in member_pubs
    assert len(member_pubs) == 3


def test_malformed_group_block_degrades_to_plain_message(trio):
    """A signed payload can still carry garbage group metadata
    (wrong types). Views must show the text as a plain 1:1 message
    instead of raising (Codex review, 630358f)."""
    alice, bob, _ = trio
    alice.client.send(bob.client.identity.sign_pub_b64, "bogus group",
                      group={"id": 12345, "name": ["x"],
                             "members": "nope"})
    deadline = time.time() + 10
    seen = None
    while time.time() < deadline:
        view = bob.client.inbox_view()
        seen = next((m for m in view if m["body"] == "bogus group"),
                    None)
        if seen:
            break
        time.sleep(0.2)
    assert seen is not None
    assert seen["group"] is None
    assert bob.client.list_groups() == []


def test_multi_send_dedupes_aliases(trio):
    alice, bob, _ = trio
    result = alice.client.send_multi(["Bob", "Bob"], "only once")
    assert len(result["sent"]) == 1
    assert len(result["skipped"]) == 1
    deadline = time.time() + 10
    count = 0
    while time.time() < deadline:
        msgs = bob.client.thread("Alice")["messages"]
        count = sum(1 for m in msgs if m["body"] == "only once")
        if count:
            break
        time.sleep(0.2)
    time.sleep(0.5)
    msgs = bob.client.thread("Alice")["messages"]
    assert sum(1 for m in msgs if m["body"] == "only once") == 1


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


def test_group_thread_collapses_own_fanout_copies(trio):
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    alice.client.send_group(group["id"], "one bubble please")
    thread = alice.client.group_thread(group["id"])
    own = [m for m in thread["messages"] if m["direction"] == "out"]
    assert len(own) == 1
    assert own[0]["body"] == "one bubble please"
    assert own[0]["fanout_count"] == 2
    # A second, distinct send is its own bubble.
    alice.client.send_group(group["id"], "second bubble")
    thread = alice.client.group_thread(group["id"])
    own = [m for m in thread["messages"] if m["direction"] == "out"]
    assert [m["body"] for m in own] == ["one bubble please",
                                        "second bubble"]


def _wait_group_body(client, group_id, body, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            thread = client.group_thread(group_id)
        except RelayError:
            thread = None
        if thread and any(m["body"] == body for m in thread["messages"]):
            return thread
        time.sleep(0.2)
    raise AssertionError(f"group message {body!r} never arrived")


def test_leave_group_announces_then_marks_left(trio):
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    alice.client.send_group(group["id"], "trail on saturday?")
    _wait_group_msg(bob.client, group["id"])
    _wait_group_msg(carol.client, group["id"])

    result = bob.client.leave_group("Weekend")
    assert result["left"] is True
    assert result["announced"] is True

    # Gone from Bob's list; the store row stays, flagged left.
    assert bob.client.list_groups() == []
    row = bob.client.store.get_group(group["id"])
    assert row is not None and row["left"]

    # The farewell reached the remaining members, filed in the group.
    for member in (alice, carol):
        thread = _wait_group_body(member.client, group["id"],
                                  "🚪 Bob left the group")
        farewell = [m for m in thread["messages"]
                    if m["body"] == "🚪 Bob left the group"]
        assert farewell[0]["peer_name"] == "Bob"
        assert farewell[0]["direction"] == "in"


def test_send_to_left_group_errors(trio):
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    alice.client.send_group(group["id"], "hi")
    _wait_group_msg(bob.client, group["id"])
    bob.client.leave_group(group["id"])
    with pytest.raises(RelayError):
        bob.client.send_group(group["id"], "still here?")
    with pytest.raises(RelayError):
        bob.client.send_group("Weekend", "still here?")
    with pytest.raises(RelayError):
        bob.client.group_thread(group["id"])


def test_incoming_copy_for_left_group_files_as_plain_1to1(trio):
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    alice.client.send_group(group["id"], "first")
    _wait_group_msg(bob.client, group["id"])
    bob.client.leave_group(group["id"])

    # Alice's roster still includes Bob, so her next group message
    # fans a copy out to him — on Bob's side it must land as a
    # plain 1:1 message and never resurrect the group.
    alice.client.send_group(group["id"], "second — after bob left")
    deadline = time.time() + 10
    seen = None
    while time.time() < deadline:
        view = bob.client.inbox_view()
        seen = next((m for m in view
                     if m["body"] == "second — after bob left"), None)
        if seen:
            break
        time.sleep(0.2)
    assert seen is not None
    assert seen["group"] is None
    assert bob.client.list_groups() == []
    row = bob.client.store.get_message(seen["id"])
    assert row["group_id"] is None
    with pytest.raises(RelayError):
        bob.client.group_thread(group["id"])


def test_list_groups_skips_rescan_until_new_message(trio):
    """Repeat list_groups() must not rescan the ungrouped window
    (group_scanned), and a newly arrived group copy must invalidate
    the flag so the next call files it. Regression test for the
    ~108ms/list_groups re-decrypt of up to 300 incoming messages."""
    alice, bob, carol = trio
    group = alice.client.create_group("Weekend", ["Bob", "Carol"])
    alice.client.send_group(group["id"], "first")

    # First list files the group copy (full backfill scan).
    deadline = time.time() + 10
    while time.time() < deadline:
        known = bob.client.list_groups()
        if known:
            break
        time.sleep(0.2)
    assert [g["id"] for g in known] == [group["id"]]

    calls = []
    orig = bob.client._present

    def spy(msg):
        calls.append(msg["id"])
        return orig(msg)

    bob.client._present = spy
    try:
        # Unchanged store: no rescan, no re-decrypt.
        assert [g["id"] for g in bob.client.list_groups()] == [group["id"]]
        assert calls == []

        # New group copy arrives (daemon ingress clears the flags):
        # the next list must rescan and file it.
        alice.client.send_group(group["id"], "second")
        deadline = time.time() + 10
        while time.time() < deadline:
            n = bob.client.store.conn.execute(
                "SELECT COUNT(*) FROM messages WHERE direction='in'"
                " AND group_id IS NULL").fetchone()[0]
            if n >= 1:
                break
            time.sleep(0.2)
        assert n >= 1
        calls.clear()
        assert [g["id"] for g in bob.client.list_groups()] == [group["id"]]
        assert calls  # the invalidated scan ran again
    finally:
        del bob.client._present

    thread = bob.client.group_thread(group["id"])
    bodies = [m["body"] for m in thread["messages"]]
    assert "first" in bodies and "second" in bodies
