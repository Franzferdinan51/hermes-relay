"""Retry delivery for contact requests that initially find no peer daemon."""

import socket

from helpers import Peer


def _closed_local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _offline_invite_peer(tmp_path):
    alice = Peer(tmp_path / "alice", "Alice")
    bob = Peer(tmp_path / "bob", "Bob", start_daemon=False,
               dht=alice.dht)
    port = _closed_local_port()
    bob.client.set_invite_addresses([f"127.0.0.1:{port}"])
    return alice, bob, port


def test_unreachable_invite_queues_request(tmp_path):
    alice, bob, _ = _offline_invite_peer(tmp_path)
    try:
        result = alice.client.add_contact(bob.invite(), intro="hello")

        assert result["request_sent"] is False
        assert result["request_queued"] is True
        assert result["status"] == "pending_out"
        pending = alice.client.store.list_pending_requests()
        assert len(pending) == 1
        assert pending[0]["sign_pub"] == bob.client.identity.sign_pub_b64
        assert pending[0]["request"]["intro"]
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_daemon_flushes_queued_request_when_peer_comes_online(tmp_path):
    alice, bob, port = _offline_invite_peer(tmp_path)
    try:
        result = alice.client.add_contact(bob.invite(), intro="hello")
        assert result["request_queued"] is True
        bob.start_daemon(port=port)

        alice.daemon.flush_outbox_once()

        requests = bob.client.list_requests()
        assert len(requests) == 1
        assert requests[0]["sign_pub"] == alice.client.identity.sign_pub_b64
        assert alice.client.store.list_pending_requests() == []
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_flush_drops_queued_request_after_contact_is_removed(tmp_path):
    alice, bob, _ = _offline_invite_peer(tmp_path)
    try:
        result = alice.client.add_contact(bob.invite())
        assert result["request_queued"] is True
        alice.client.remove_contact("Bob")

        alice.daemon.flush_outbox_once()

        assert alice.client.store.list_pending_requests() == []
        assert bob.client.list_requests() == []
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_resend_request_queues_when_peer_is_unreachable(tmp_path):
    alice, bob, _ = _offline_invite_peer(tmp_path)
    try:
        alice.client.add_contact(bob.invite())

        result = alice.client.resend_request("Bob")

        assert result["request_sent"] is False
        assert result["request_queued"] is True
        assert len(alice.client.store.list_pending_requests()) == 1
    finally:
        alice.stop_daemon()
        bob.stop_daemon()
