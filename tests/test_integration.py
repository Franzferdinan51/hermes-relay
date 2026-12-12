"""Two-daemon localhost integration test.

Proves the whole product end to end: invite -> contact request -> accept ->
encrypted send -> delivered with signed receipt -> inbox -> reply ->
export -> block (silence) -> delete account.
"""

import time

import pytest

from helpers import Peer, befriend, make_peers
from hermes_relay.client import RelayClient


def _wait_for(fn, timeout=10.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(interval)
    return False


@pytest.fixture()
def peers(tmp_path):
    alice, bob = make_peers(tmp_path)
    yield alice, bob
    alice.stop_daemon()
    bob.stop_daemon()


def test_full_flow(peers):
    alice, bob = peers
    befriend(alice, bob)

    # Bob -> Alice, delivered immediately with a signed receipt.
    result = bob.client.send("Alice", "this AI news was awesome!")
    assert result["status"] == "delivered"
    stored = bob.client.store.get_message(result["id"])
    assert stored["status"] == "delivered"
    assert stored["receipt_sig"]  # signed delivery receipt on file

    inbox = alice.client.inbox()
    assert len(inbox) == 1
    assert inbox[0]["body"] == "this AI news was awesome!"
    assert inbox[0]["peer_name"] == "Bob"
    assert alice.client.inbox() == []  # marked read

    # Alice replies; history on both sides is complete and decrypted.
    alice.client.send("Bob", "saw it — wild week for open models")
    assert _wait_for(lambda: len(bob.client.inbox()) == 1)
    history = alice.client.history("Bob")
    assert [m["body"] for m in history] == [
        "this AI news was awesome!",
        "saw it — wild week for open models",
    ]
    # At rest, neither side's DB contains the plaintext.
    for peer in (alice, bob):
        raw = (peer.home / "relay.db").read_bytes()
        assert b"this AI news was awesome" not in raw
        assert b"wild week for open models" not in raw

    # Export contains the conversation (owner-requested decryption).
    export = alice.client.export(fmt="text", query="Bob")
    assert "this AI news was awesome!" in export
    export_json = alice.client.export(fmt="json")
    assert "saw it" in export_json


def test_cli_accept_rename_prefer_do_not_crash(peers, capsys):
    """Regression (docs-run 2026-12-12): the CLI printed
    contact['display'] from store.get_contact(), which returned a bare
    row — requests accept / contacts rename / contacts prefer all
    succeeded in the DB, then crashed with KeyError: 'display'.
    Also: `requests list` shows an 8-char id prefix, and accept must
    take exactly that prefix."""
    from hermes_relay.cli import main

    alice, bob = peers
    bob.client.add_contact(alice.invite(), intro="hi")
    capsys.readouterr()
    short_id = alice.client.list_requests()[0]["id"][:8]
    assert main(["--home", str(alice.home), "requests", "accept",
                 short_id]) == 0
    assert "accepted: Bob" in capsys.readouterr().out
    assert main(["--home", str(alice.home), "contacts", "rename",
                 "Bob", "Bobby"]) == 0
    assert "renamed: Bobby" in capsys.readouterr().out
    addr = f"127.0.0.1:{bob.port}"
    assert main(["--home", str(alice.home), "contacts", "prefer",
                 "Bobby", addr]) == 0
    assert "is now first" in capsys.readouterr().out


def test_store_and_forward(peers):
    alice, bob = peers
    befriend(alice, bob)
    bob_port = bob.port
    bob.stop_daemon()

    result = alice.client.send("Bob", "you were offline — read this later")
    assert result["status"] == "queued"

    # Bob comes back (same port); Alice's daemon flush delivers it.
    bob.start_daemon(port=bob_port)
    try:
        assert _wait_for(
            lambda: alice.client.store.get_message(
                result["id"])["status"] == "delivered")
        inbox = bob.client.inbox()
        assert [m["body"] for m in inbox] == [
            "you were offline — read this later"]
    finally:
        bob.stop_daemon()


def test_multi_address_fallback(tmp_path):
    alice = Peer(tmp_path / "alice", "Alice")
    bob = Peer(tmp_path / "bob", "Bob")
    try:
        # Give Bob a second, dead address FIRST and his real one second.
        bob.client.set_invite_addresses(
            ["127.0.0.1:1", f"127.0.0.1:{bob.port}"])
        alice.client.add_contact(bob.invite())
        requests = bob.client.list_requests()
        assert len(requests) == 1  # reached him via the fallback address
        bob.client.accept_request(requests[0]["id"])
        contact = alice.client.store.get_contact(bob.client.identity.sign_pub_b64)
        assert contact["addresses"][0] == "127.0.0.1:1"
        result = alice.client.send("Bob", "fallback works")
        assert result["status"] == "delivered"
        assert _wait_for(lambda: len(bob.client.inbox()) == 1)
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_address_selection_and_strict_pin(peers):
    alice, bob = peers
    befriend(alice, bob)
    bob_pub = bob.client.identity.sign_pub_b64
    # Add a dead address and prefer it (fallback still on): delivery works.
    contact = alice.client.store.get_contact(bob_pub)
    alice.client.store.upsert_contact(
        sign_pub=bob_pub, box_pub=contact["box_pub"], name="Bob",
        addresses=["127.0.0.1:1"] + contact["addresses"], status="accepted")
    alice.client.set_preferred_address("Bob", "127.0.0.1:1")
    result = alice.client.send("Bob", "preferred dead, fallback saves us")
    assert result["status"] == "delivered"
    # Pin it strict: now the dead address is the ONLY one tried.
    alice.client.set_preferred_address("Bob", "127.0.0.1:1", strict=True)
    result = alice.client.send("Bob", "pinned to a dead address")
    assert result["status"] == "queued"
    # Unpin by preferring the real address: queued mail flushes through.
    alice.client.set_preferred_address(
        "Bob", f"127.0.0.1:{bob.port}", strict=False)
    alice.daemon.flush_outbox_once()
    assert alice.client.store.get_message(result["id"])["status"] == \
        "delivered"


def test_blocking_is_silent_and_total(peers, tmp_path):
    alice, bob = peers
    befriend(alice, bob)
    bob_pub = bob.client.identity.sign_pub_b64

    alice.client.block("Bob")
    assert alice.client.list_contacts() == []
    assert len(alice.client.list_blocked()) == 1

    # Bob's message is dropped: no receipt for Bob, nothing in Alice's
    # inbox or store, even after Alice's daemon flush cycles run.
    result = bob.client.send("Alice", "can you hear me?")
    assert result["status"] == "queued"  # Bob learns nothing — looks offline
    alice.daemon.flush_outbox_once()
    assert alice.client.inbox() == []
    assert alice.client.store.list_messages(peer=bob_pub) == []

    # Unblock does NOT restore the contact.
    alice.client.unblock(bob_pub)
    assert alice.client.list_contacts() == []
    result = bob.client.send("Alice", "how about now?")
    assert result["status"] == "queued"
    assert alice.client.inbox() == []

    # A blocked *requester* never even appears in the pending inbox.
    carol = Peer(tmp_path / "carol", "Carol")
    try:
        carol.client.add_contact(alice.invite())
        requests = alice.client.list_requests()
        assert len(requests) == 1
        alice.client.block(requests[0]["id"])  # block from the request
        assert alice.client.list_requests() == []
        # Carol re-sends (her client still shows pending_out): dropped.
        carol.client.resend_request("Alice")
        carol.daemon.flush_outbox_once()
        assert alice.client.list_requests() == []
        assert alice.client.list_contacts() == []
    finally:
        carol.stop_daemon()


def test_delete_account_wipes_everything(peers):
    alice, bob = peers
    befriend(alice, bob)
    bob.client.send("Alice", "for the export")
    assert (alice.home / "identity.json").exists()
    alice.client.delete_account()
    assert not alice.home.exists()
    # Bob's side is untouched (deletion is local-only).
    assert bob.client.list_contacts()


def test_unknown_senders_are_dropped(peers):
    alice, bob = peers
    # Bob never added Alice; Alice's daemon must drop Bob's message and
    # Bob's contact request from a total stranger gets no special surface.
    result = bob.client.add_contact(alice.invite())  # request only
    assert result["status"] == "pending_out"
    assert len(alice.client.list_requests()) == 1
    # Decline is silent and final for that request.
    alice.client.decline_request(alice.client.list_requests()[0]["id"])
    assert alice.client.list_requests() == []
    with pytest.raises(Exception):
        bob.client.send("Alice", "we are not contacts")


def test_contact_request_responses_are_indistinguishable(peers, tmp_path):
    """Codex review fix: stored, invalid, and blocked contact requests
    must all return the IDENTICAL response — admission is not leaked."""
    from hermes_relay.protocol import build_contact_request, post_json

    alice, bob = peers
    carol = Peer(tmp_path / "carol", "Carol")
    try:
        addr = f"127.0.0.1:{alice.port}"
        # (a) a valid request that WILL be stored
        req = build_contact_request(carol.client.identity,
                                    carol.client.my_addresses,
                                    alice.client.identity.public_card(), None)
        status_a, body_a = post_json(addr, "/v1/contact-request", req)
        assert len(alice.client.list_requests()) == 1
        # (b) a garbage request (bad signature)
        bad = dict(req, sig="AAAA", pq_sig="AAAA")
        status_b, body_b = post_json(addr, "/v1/contact-request", bad)
        # (c) after blocking Carol, her valid request is dropped — same answer
        alice.client.block(carol.invite())
        status_c, body_c = post_json(addr, "/v1/contact-request", req)
        assert (status_a, body_a) == (status_b, body_b) == (status_c, body_c)
        assert body_a == {"status": "accepted"}
        assert alice.client.list_requests() == []
    finally:
        carol.stop_daemon()


def test_owner_api_requires_csrf_header(peers):
    """The loopback owner API must refuse requests without the
    X-Relay-Owner header (a cross-origin page cannot set it)."""
    import urllib.request
    import urllib.error

    alice, _ = peers
    url = f"http://127.0.0.1:{alice.port}/api/state"
    try:
        urllib.request.urlopen(url, timeout=5)
        raise AssertionError("owner API answered without the CSRF header")
    except urllib.error.HTTPError as exc:
        assert exc.code == 404
    req = urllib.request.Request(url, headers={"X-Relay-Owner": "1"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.status == 200
