"""Interop test: the independent client in examples/interop_client.py —
written ONLY from docs/PROTOCOL.md, importing nothing from hermes_relay —
against a real RelayDaemon.

Proves the spec is sufficient for an independent implementation:
invite parsing, contact request (+ encrypted intro), accept, and a
hybrid-encrypted message exchange in both directions with a verified
signed receipt. If this test breaks after a protocol change, either
the spec or the implementation drifted — see docs/PROTOCOL.md.
"""

import importlib.util
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from helpers import Peer as RealPeer

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "interop_client.py"


def _load_interop():
    spec = importlib.util.spec_from_file_location("interop_client", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _wait_for(fn, timeout=10.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(interval)
    return False


@pytest.fixture()
def interop(tmp_path):
    ic = _load_interop()
    peer = ic.Peer(str(tmp_path / "spec-alice"))
    peer.ident = ic.Identity.generate("SpecAlice", ["127.0.0.1:0"])
    server = ThreadingHTTPServer(("127.0.0.1", 0), ic.make_handler(peer))
    port = server.server_address[1]
    peer.ident.addresses = [f"127.0.0.1:{port}"]
    peer.save()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield ic, peer
    server.shutdown()


def test_spec_client_against_real_daemon(tmp_path, interop):
    ic, spec_peer = interop
    bob = RealPeer(tmp_path / "bob", "Bob")
    try:
        # Identity derivations (§1) agree with the real implementation.
        bob_card = spec_peer.parse_invite(bob.invite())

        # §5.1: spec client -> real daemon contact request, with intro.
        status, _ = spec_peer.send_contact_request(
            bob_card, intro_text="hi from the spec")
        assert status == 202
        requests = bob.client.list_requests()
        assert len(requests) == 1
        assert requests[0]["intro"] == "hi from the spec"
        # §1 cross-check: the daemon derived the same fingerprint and
        # Relay ID for the spec identity as the spec client did.
        assert requests[0]["fingerprint"] == spec_peer.ident.fingerprint()
        assert requests[0]["relay_id"] == spec_peer.ident.relay_id()

        # §5.2: real daemon accepts; spec client honors the accept.
        bob.client.accept_request(requests[0]["id"])
        bob_pub = bob_card["sign_pub"]
        assert _wait_for(lambda: spec_peer.contacts.get(bob_pub, {})
                         .get("status") == "accepted")

        # §5.3: spec -> real, delivered with a dual-verified receipt.
        result = spec_peer.send_message(bob_pub, "hello from spec alice")
        assert result["delivered"] is True
        inbox = bob.client.inbox()
        assert [m["body"] for m in inbox] == ["hello from spec alice"]

        # §5.3: real -> spec; the spec client decrypts and its receipt
        # satisfies the real sender.
        sent = bob.client.send("SpecAlice", "hello from real bob")
        assert sent["status"] == "delivered"
        assert _wait_for(lambda: len(spec_peer.messages) == 1)
        assert spec_peer.messages[0]["body"] == "hello from real bob"
        assert spec_peer.messages[0]["from_name"] == "Bob"
    finally:
        bob.stop_daemon()
