"""Desktop plugin API extras: daemon health in /state, mark-all-read,
pending-lookup cancellation, discovery settings, request resend, and
the identity keyfile's atomic write helper."""

import importlib.util
import os
from pathlib import Path

import pytest

from hermes_relay.discovery import FakeDHT
from hermes_relay.identity import update_keyfile_at
from helpers import Peer


def _load_plugin_api():
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    spec = importlib.util.spec_from_file_location(
        "relay_plugin_api_extras",
        Path(__file__).resolve().parent.parent
        / "hermes_plugin" / "dashboard" / "plugin_api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _client_for(mod, peer):
    from hermes_relay.client import RelayClient
    mod._CLIENT = RelayClient(peer.home)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    app = FastAPI()
    app.include_router(mod.router)
    return TestClient(app, raise_server_exceptions=True)


def test_daemon_status_helper_pid_alive(tmp_path):
    mod = _load_plugin_api()
    assert mod._pid_alive(os.getpid()) is True
    assert mod._pid_alive(0) is False
    assert mod._pid_alive(2 ** 31 - 1) is False


def test_state_reports_daemon_and_read_all(tmp_path):
    mod = _load_plugin_api()
    dht = FakeDHT()
    alice = Peer(tmp_path / "alice", "Alice", dht=dht)
    bob = Peer(tmp_path / "bob", "Bob", dht=dht)
    try:
        alice.client.add_contact(bob.invite())
        bob.client.accept_request(bob.client.list_requests()[0]["id"])
        alice.client.send("Bob", "one")
        alice.client.send("Bob", "two")
        port = bob.port
        bob.stop_daemon()
        update_keyfile_at(bob.home, port=port)
        tc = _client_for(mod, bob)
        try:
            r = tc.get("/state")
            assert r.status_code == 200
            state = r.json()
            # bob's daemon is stopped → health surfaced, never an error.
            assert state["daemon"]["health"] == "unreachable"
            assert state["daemon"]["running"] is False
            assert state["daemon"]["port"] == port
            assert state["account"]["unread"] == 2
            r = tc.post("/inbox/read-all")
            assert r.status_code == 200
            assert r.json()["marked"] == 2
            assert tc.get("/state").json()["account"]["unread"] == 0
        finally:
            mod._CLIENT = None
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_cancel_pending_lookup_and_discovery_settings(tmp_path):
    mod = _load_plugin_api()
    peer = Peer(tmp_path / "carol", "Carol", start_daemon=False)
    phantom = Peer(tmp_path / "phantom", "Phantom", start_daemon=False)
    from hermes_relay.client import RelayClient
    client = RelayClient(peer.home)
    # queue an unresolvable (but well-formed) Relay ID lookup
    target = phantom.relay_id()
    client.store.add_pending_lookup("relay_id", target, None)
    mod._CLIENT = client
    try:
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        app = FastAPI()
        app.include_router(mod.router)
        tc = TestClient(app, raise_server_exceptions=True)
        state = tc.get("/state").json()
        assert len(state["pending_lookups"]) == 1
        r = tc.post("/lookups/cancel", json={"target": target})
        assert r.status_code == 200 and r.json()["cancelled"] is True
        assert tc.get("/state").json()["pending_lookups"] == []
        r = tc.post("/settings", json={"discovery": "off",
                                       "discovery_interval_secs": 300})
        assert r.status_code == 200
        assert r.json()["discovery"] == "off"
        assert r.json()["discovery_interval_secs"] == 300
    finally:
        mod._CLIENT = None


def test_resend_pending_request(tmp_path):
    mod = _load_plugin_api()
    dht = FakeDHT()
    bob = Peer(tmp_path / "bob", "Bob", dht=dht)
    dave = Peer(tmp_path / "dave", "Dave", dht=dht, start_daemon=False)
    try:
        # bob sends an outgoing request to dave (no daemon → request pending)
        bob.client.add_contact(dave.invite())
        bob.stop_daemon()
        tc = _client_for(mod, bob)
        try:
            contact = next(c for c in bob.client.list_contacts()
                           if c["name"] == "Dave")
            assert contact["status"] == "pending_out"
            r = tc.post("/resend", json={"contact": contact["sign_pub"]})
            assert r.status_code == 200
            assert "request_sent" in r.json()
        finally:
            mod._CLIENT = None
    finally:
        bob.stop_daemon()
        dave.stop_daemon()


def test_keyfile_write_is_atomic_and_complete(tmp_path):
    from hermes_relay import identity
    from hermes_relay.crypto import new_identity
    home = tmp_path / "home"
    home.mkdir()
    ident = new_identity("Alice")
    identity.save_identity_at(home, ident, addresses=["127.0.0.1:8799"])
    path = home / identity.KEYFILE
    assert path.exists()
    assert not (home / "identity.tmp").exists()
    mode = os.stat(path).st_mode & 0o777
    assert mode == 0o600
    # A partial os.write must loop until the whole payload lands.
    calls = {"n": 0}
    real_write = os.write
    def short_write(fd, data):
        calls["n"] += 1
        chunk = bytes(data)[:17]
        return real_write(fd, chunk)
    identity.os.write = short_write
    try:
        identity.update_keyfile_at(home, name="Alice Updated")
    finally:
        identity.os.write = real_write
    assert calls["n"] > 1
    assert identity.load_keyfile_at(home)["name"] == "Alice Updated"
