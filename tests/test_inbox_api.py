"""Desktop-page inbox: owner-API endpoints behind the Relay page's
Inbox tab (list / thread / reply / read) and the requests section
(accept / decline), on BOTH owner surfaces — the daemon's loopback
API (which the fallback web page uses) and the desktop plugin_api
(which the Hermes desktop page uses). Decryption happens in
RelayClient on this machine in both cases; the store at rest stays
ciphertext-only.
"""

import json
import urllib.request

import pytest

from hermes_relay.discovery import FakeDHT
from helpers import Peer


def make_contacts(tmp_path, dht=None):
    """Alice and Bob as accepted contacts with running daemons
    (same arrangement as tests/test_discovery.py)."""
    alice = Peer(tmp_path / "alice", "Alice", dht=dht)
    bob = Peer(tmp_path / "bob", "Bob", dht=dht)
    alice.client.add_contact(bob.invite())
    reqs = bob.client.list_requests()
    bob.client.accept_request(reqs[0]["id"])
    return alice, bob


def api(peer, method, path, obj=None):
    url = f"http://127.0.0.1:{peer.port}{path}"
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"X-Relay-Owner": "1", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read())


def test_daemon_inbox_thread_reply_and_read(tmp_path):
    dht = FakeDHT()
    alice, bob = make_contacts(tmp_path, dht=dht)
    try:
        alice.client.send("Bob", "hello inbox")
        # Inbox list: newest first, enriched, unread.
        status, data = api(bob, "GET", "/api/inbox")
        assert status == 200
        msgs = data["messages"]
        assert len(msgs) == 1
        m = msgs[0]
        assert m["peer_name"] == "Alice"
        assert m["preview"] == "hello inbox"
        assert m["unread"] is True
        assert m["peer_relay_id"] == alice.relay_id()
        assert m["peer_fingerprint"]
        # Thread view shows the same message, chronological.
        status, thread = api(
            bob, "GET", f"/api/thread/{alice.client.identity.sign_pub_b64}")
        assert status == 200
        assert thread["contact"]["relay_id"] == alice.relay_id()
        assert [x["body"] for x in thread["messages"]] == ["hello inbox"]
        # Opening marks read (explicit endpoint, as the pages call it).
        status, _ = api(bob, "POST", "/api/thread/read",
                        {"peer": alice.client.identity.sign_pub_b64})
        assert status == 200
        _s, data = api(bob, "GET", "/api/inbox")
        assert data["messages"][0]["unread"] is False
        # Reply from inside the thread via the existing send path.
        status, sent = api(bob, "POST", "/api/send", {
            "contact": alice.client.identity.sign_pub_b64,
            "message": "reply from the thread"})
        assert status == 200 and sent["status"] in ("sent", "delivered")
        inbox = alice.client.inbox()
        assert [x["body"] for x in inbox] == ["reply from the thread"]
        # Bob's own thread now shows both directions in order.
        _s, thread = api(
            bob, "GET", f"/api/thread/{alice.client.identity.sign_pub_b64}")
        assert [(x["direction"], x["body"]) for x in thread["messages"]] == [
            ("in", "hello inbox"), ("out", "reply from the thread")]
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_daemon_requests_accept_and_decline(tmp_path):
    dht = FakeDHT()
    bob = Peer(tmp_path / "bob", "Bob", dht=dht)
    carol = Peer(tmp_path / "carol", "Carol", dht=dht, start_daemon=False)
    dave = Peer(tmp_path / "dave", "Dave", dht=dht, start_daemon=False)
    try:
        carol.client.add_contact(bob.invite())
        dave.client.add_contact(bob.invite())
        status, state = api(bob, "GET", "/api/state")
        assert status == 200
        reqs = state["requests"]
        assert len(reqs) == 2
        assert all(r["relay_id"] for r in reqs)
        by_name = {r["name"]: r for r in reqs}
        # Decline is silent: Carol is simply never accepted.
        status, _ = api(bob, "POST", "/api/decline",
                        {"id": by_name["Carol"]["id"]})
        assert status == 200
        # Accept Dave: he becomes an accepted contact.
        status, _ = api(bob, "POST", "/api/accept",
                        {"id": by_name["Dave"]["id"]})
        assert status == 200
        contacts = {c["name"]: c for c in bob.client.list_contacts()}
        assert "Carol" not in contacts
        assert contacts["Dave"]["status"] == "accepted"
        _s, state = api(bob, "GET", "/api/state")
        assert state["requests"] == []
    finally:
        bob.stop_daemon()
        carol.stop_daemon()
        dave.stop_daemon()


def test_plugin_api_inbox_and_thread(tmp_path):
    """The desktop page's backend (plugin_api) exposes the same inbox
    over the same local client — seeded from a real delivered message,
    read back through the FastAPI routes."""
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    import importlib.util
    from pathlib import Path
    from fastapi.testclient import TestClient

    spec = importlib.util.spec_from_file_location(
        "relay_plugin_api",
        Path(__file__).resolve().parent.parent
        / "hermes_plugin" / "dashboard" / "plugin_api.py")
    plugin_api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(plugin_api)
    from hermes_relay.client import RelayClient

    dht = FakeDHT()
    alice, bob = make_contacts(tmp_path, dht=dht)
    try:
        alice.client.send("Bob", "desktop inbox hello")
        bob.stop_daemon()  # the plugin drives the account in-process
        plugin_api._CLIENT = RelayClient(bob.home)
        try:
            from fastapi import FastAPI
            app = FastAPI()
            app.include_router(plugin_api.router)
            tc = TestClient(app, raise_server_exceptions=True)
            r = tc.get("/inbox")
            assert r.status_code == 200
            msgs = r.json()["messages"]
            assert len(msgs) == 1
            assert msgs[0]["preview"] == "desktop inbox hello"
            assert msgs[0]["unread"] is True
            assert msgs[0]["peer_relay_id"] == alice.relay_id()
            peer = alice.client.identity.sign_pub_b64
            r = tc.get(f"/thread/{peer}")
            assert r.status_code == 200
            assert [m["body"] for m in r.json()["messages"]] == [
                "desktop inbox hello"]
            r = tc.post("/thread/read", json={"target": peer})
            assert r.status_code == 200
            r = tc.get("/inbox")
            assert r.json()["messages"][0]["unread"] is False
            r = tc.post("/send", json={"contact": peer,
                                       "message": "reply via plugin api"})
            assert r.status_code == 200
        finally:
            plugin_api._CLIENT = None
    finally:
        alice.stop_daemon()
        bob.stop_daemon()
