"""Signed media URLs for the desktop/phone Relay page.

The Hermes host authenticates plugin-API requests with a session
header that only its authenticated JSON channel (ctx.rest) can
attach. Browser-native loads (<img>/<video>/<audio>, a download
click) cannot send it, so plain /attachment/<msg>/<att> URLs 401'd
in the apps while every JSON call worked — broken images, unsavable
files. The fix is the presigned-URL pattern: /state and /thread
payloads carry a short-lived HMAC-signed media_url per ready
attachment, and the /attachment route accepts that signature in
place of the host auth. The composer staging upload rides the other
sanctioned door: ctx.rest's multipart ``upload`` channel.

These tests drive the real plugin_api behind a fake host middleware
that enforces header-auth the way the real host gate does: a request
needs the session header, except media URLs presenting a signature
(whose validity the route itself decides).
"""

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
pytest.importorskip("multipart")

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from starlette.middleware.base import BaseHTTPMiddleware

from helpers import befriend, make_peers
from hermes_relay.client import RelayClient

PNG = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
AUTH = {"x-test-auth": "1"}
PREFIX = "/api/plugins/hermes-relay"


class HeaderAuthMiddleware(BaseHTTPMiddleware):
    """The real host gate, in miniature: /api traffic needs the
    session header. A media request presenting a signature passes
    the gate on presence alone — the route is its verifier."""

    async def dispatch(self, request, call_next):
        if request.headers.get("x-test-auth") == "1":
            return await call_next(request)
        if request.url.path.startswith("/attachment/") \
                and "sig" in request.query_params:
            return await call_next(request)
        return JSONResponse({"detail": "Unauthorized"}, status_code=401)


def load_plugin_api():
    spec = importlib.util.spec_from_file_location(
        "relay_plugin_api_media",
        Path(__file__).resolve().parent.parent
        / "hermes_plugin" / "dashboard" / "plugin_api.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def served(tmp_path):
    """Alice sends Bob a PNG attachment; Bob's account is then served
    through the plugin API behind the fake host gate."""
    plugin_api = load_plugin_api()
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    png = tmp_path / "pic.png"
    png.write_bytes(PNG)
    result = alice.client.send("Bob", "a picture for you",
                               attachments=[str(png)])
    assert result["status"] == "delivered"
    bob.stop_daemon()  # the plugin drives the account in-process
    client = RelayClient(bob.home)
    plugin_api._CLIENT = client
    app = FastAPI()
    app.add_middleware(HeaderAuthMiddleware)
    app.include_router(plugin_api.router)
    tc = TestClient(app, raise_server_exceptions=True)
    try:
        yield plugin_api, client, tc, bob
    finally:
        plugin_api._CLIENT = None
        alice.stop_daemon()
        bob.stop_daemon()


def state_attachment(tc):
    r = tc.get("/state", headers=AUTH)
    assert r.status_code == 200
    inbox = r.json()["inbox"]
    assert len(inbox) == 1
    atts = inbox[0]["attachments"]
    assert len(atts) == 1
    return inbox[0], atts[0]


def unsigned_path(media_url):
    assert media_url.startswith(PREFIX + "/attachment/")
    return media_url[len(PREFIX):]


def test_state_and_thread_payloads_carry_signed_media_url(served):
    _api, _client, tc, _bob = served
    msg, att = state_attachment(tc)
    assert att["state"] == "ready"
    url = att["media_url"]
    assert url.startswith(f"{PREFIX}/attachment/{msg['id']}/{att['id']}?")
    assert "exp=" in url and "sig=" in url
    # The signing key itself never appears in a payload.
    r = tc.get("/state", headers=AUTH)
    assert _client.media_signing_key().hex() not in r.text
    # Thread payloads are decorated the same way.
    peer = msg["peer"]
    r = tc.get(f"/thread/{peer}", headers=AUTH)
    assert r.status_code == 200
    tatts = r.json()["messages"][0]["attachments"]
    assert tatts[0]["media_url"].startswith(f"{PREFIX}/attachment/")


def test_signed_url_loads_without_any_auth_header(served):
    _api, _client, tc, _bob = served
    _msg, att = state_attachment(tc)
    r = tc.get(unsigned_path(att["media_url"]))  # no headers at all
    assert r.status_code == 200
    assert r.content == PNG
    assert r.headers["content-type"] == "image/png"


def test_plain_url_without_auth_or_signature_is_401(served):
    _api, _client, tc, _bob = served
    msg, att = state_attachment(tc)
    r = tc.get(f"/attachment/{msg['id']}/{att['id']}")
    assert r.status_code == 401


def test_host_authed_path_still_works(served):
    _api, _client, tc, _bob = served
    msg, att = state_attachment(tc)
    r = tc.get(f"/attachment/{msg['id']}/{att['id']}", headers=AUTH)
    assert r.status_code == 200
    assert r.content == PNG


def test_tampered_signature_is_rejected(served):
    _api, _client, tc, _bob = served
    _msg, att = state_attachment(tc)
    path = unsigned_path(att["media_url"])
    bad = path[:-1] + ("0" if path[-1] != "0" else "1")
    r = tc.get(bad)
    assert r.status_code == 401


def test_signature_is_bound_to_the_exact_pair(tmp_path):
    # One message, two attachments: att A's signature must not open
    # att B — the HMAC covers the exact (msg_id, att_id, exp) triple.
    plugin_api = load_plugin_api()
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    f1 = tmp_path / "one.png"
    f1.write_bytes(PNG)
    f2 = tmp_path / "two.png"
    f2.write_bytes(PNG + b"two")
    result = alice.client.send("Bob", "two files",
                               attachments=[str(f1), str(f2)])
    assert result["status"] == "delivered"
    bob.stop_daemon()
    plugin_api._CLIENT = RelayClient(bob.home)
    app = FastAPI()
    app.add_middleware(HeaderAuthMiddleware)
    app.include_router(plugin_api.router)
    tc = TestClient(app, raise_server_exceptions=True)
    try:
        r = tc.get("/state", headers=AUTH)
        msg = r.json()["inbox"][0]
        att_a, att_b = msg["attachments"]
        sig = att_a["media_url"].split("sig=")[1]
        exp = att_a["media_url"].split("exp=")[1].split("&")[0]
        forged = (f"/attachment/{msg['id']}/{att_b['id']}"
                  f"?exp={exp}&sig={sig}")
        assert tc.get(forged).status_code == 401
        # The genuine URLs both work.
        assert tc.get(unsigned_path(att_a["media_url"])).content == PNG
        assert tc.get(unsigned_path(att_b["media_url"])).content \
            == PNG + b"two"
    finally:
        plugin_api._CLIENT = None
        alice.stop_daemon()
        bob.stop_daemon()


def test_expired_signature_is_rejected(served):
    plugin_api, client, tc, _bob = served
    msg, att = state_attachment(tc)
    stale = plugin_api._signed_media_url(client, msg["id"], att["id"],
                                         ttl=-60)
    r = tc.get(unsigned_path(stale))
    assert r.status_code == 401


def test_missing_blob_gets_no_media_url(served):
    _api, _client, tc, bob = served
    for blob in (Path(bob.home) / "blobs").iterdir():
        blob.unlink()
    _msg, att = state_attachment(tc)
    assert att["state"] == "missing"
    assert "media_url" not in att


def test_stage_accepts_rest_upload_multipart(served):
    _api, _client, tc, bob = served
    # Exactly what ctx.rest's upload channel puts on the wire:
    # multipart form, one field named "file", session header attached.
    r = tc.post("/attachments/stage", headers=AUTH,
                files={"file": ("up.png", PNG, "image/png")})
    assert r.status_code == 200
    info = r.json()
    assert info["name"] == "up.png"
    assert info["size"] == len(PNG)
    assert Path(info["path"]).read_bytes() == PNG
    # No header, no upload — the gate stops it like any JSON route.
    r = tc.post("/attachments/stage",
                files={"file": ("up.png", PNG, "image/png")})
    assert r.status_code == 401
    # The legacy raw-body shape still works for non-bridge callers.
    r = tc.post("/attachments/stage", headers={
        **AUTH, "x-relay-filename": "raw.png"}, content=PNG)
    assert r.status_code == 200
    assert Path(r.json()["path"]).read_bytes() == PNG


def test_plugin_js_prefers_signed_url_and_rest_upload():
    js = (Path(__file__).resolve().parent.parent
          / "hermes_plugin" / "desktop" / "plugin.js").read_text()
    assert "att.media_url" in js
    assert "upload:" in js and "/attachments/stage" in js
    # The unauthenticated raw fetch for staging is gone.
    assert "fetch(apiUrl('/attachments/stage')" not in js
