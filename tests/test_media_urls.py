"""Media URLs for the desktop/phone Relay page — host file tickets.

The Hermes host's gate (hermes_cli/web_server.py, auth_middleware)
admits an /api/* request only when it carries the session-token
header or redeems a path-bound file ticket:
_has_valid_query_token consults web_server_file_tickets.redeem()
for every path, before the ?token= allowlist that names only
/api/files/download. Tickets can only be MINTED for the host's own
file routes (ROUTES = {"download": "/api/fs/download", "stream":
"/api/files/stream"}), so a plugin route can never be admitted
headerless. Round 1 shipped HMAC-signed plugin URLs behind a fake
gate that let a presented signature pass — a model the real gate
does not have; the real gate 401'd them before the plugin route
ran, and the images stayed broken.

The fix uses the host's own door: the plugin API runs inside the
host process, decrypts each ready attachment into the account's
media cache, mints a host file ticket for that file in-process,
and returns the host file URL as media_url.

These tests drive the real plugin_api behind a fake host that
reproduces the REAL gate logic — session header OR ticket
redemption (scope = route path + full query minus the ticket,
per-route TTL, download redemption budget), nothing else; in
particular there is no signature pass-through. The fake host file
routes serve only the authority a redeemed ticket carries, with
the stream route's media-extension rule (415 for images).
"""

import importlib.util
import mimetypes
import os
import time
from dataclasses import dataclass
from types import SimpleNamespace
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
pytest.importorskip("multipart")

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from fastapi.testclient import TestClient
from starlette.middleware.base import BaseHTTPMiddleware

from helpers import befriend, make_peers
from hermes_relay.client import RelayClient

PNG = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
MP4 = (b"\x00\x00\x00\x18ftypmp42" + bytes(range(256)))
AUTH = {"x-hermes-session-token": "test-session-token"}
PREFIX = "/api/plugins/hermes-relay"
STREAMABLE = {".avi", ".flac", ".m4a", ".mkv", ".mov", ".mp3",
              ".mp4", ".ogg", ".opus", ".wav", ".webm"}
DOWNLOAD_TTL = 60
DOWNLOAD_USES = 3
STREAM_TTL = 3600


@dataclass(frozen=True)
class FakeFileAuthority:
    """Mirror of hermes_cli.web_server_file_tickets.FileAuthority."""
    target: Path
    homes: tuple
    workspace: object = None

    def check_live(self):
        for home in self.homes:
            if not Path(home).exists():
                raise FileNotFoundError(home)


class FakeFileTickets:
    """Mirror of hermes_cli.web_server_file_tickets: mint() binds a
    ticket to exactly one host route + query; redeem() admits a
    GET/HEAD whose (path, query-minus-ticket) matches the scope,
    spends a download ticket's redemptions, and carries the
    captured authority through to the route on request.state."""

    ROUTES = {"download": "/api/fs/download",
              "stream": "/api/files/stream"}
    FileAuthority = FakeFileAuthority

    def __init__(self):
        self._tickets = {}
        self.mints = []  # (route, query, authority), for assertions
        self._seq = 0

    def mint(self, route, query, *, authority, session_token=None):
        authority.check_live()
        self._seq += 1
        ticket = f"fake-ticket-{self._seq}"
        download = route == "download"
        self._tickets[ticket] = {
            "scope": (self.ROUTES[route],
                      tuple(sorted(query.items()))),
            "expires": time.monotonic()
                       + (DOWNLOAD_TTL if download else STREAM_TTL),
            "uses": DOWNLOAD_USES if download else None,
            "authority": authority,
        }
        self.mints.append((route, dict(query), authority))
        return ticket

    def redeem(self, request):
        ticket = request.query_params.get("ticket", "")
        if not ticket or request.method not in ("GET", "HEAD"):
            return False
        scope = (request.url.path, tuple(sorted(
            (k, v) for k, v in request.query_params.multi_items()
            if k != "ticket")))
        entry = self._tickets.get(ticket)
        if entry is None or entry["scope"] != scope \
                or entry["expires"] <= time.monotonic():
            return False
        if entry["uses"] is not None:
            if entry["uses"] > 1:
                entry["uses"] -= 1
            else:
                del self._tickets[ticket]
        request.state.file_ticket_authority = entry["authority"]
        return True

    def session_token_of(self, request):
        return None


class RealGateMiddleware(BaseHTTPMiddleware):
    """web_server.auth_middleware, faithfully: an /api/* request
    needs the session-token header or a redeemed file ticket.
    No other credential exists — a plugin URL signature is just
    query noise to this gate."""

    def __init__(self, app, tickets):
        super().__init__(app)
        self.tickets = tickets

    async def dispatch(self, request, call_next):
        if request.url.path.startswith("/api/"):
            admitted = request.headers.get(
                "x-hermes-session-token") == "test-session-token" \
                or self.tickets.redeem(request)
            if not admitted:
                return JSONResponse({"detail": "Unauthorized"},
                                    status_code=401)
        return await call_next(request)


def _serve_file(target, request, disposition):
    """The host file routes, in miniature: serve the ticket's
    captured file (or, for a session-authed request without a
    ticket, the path it names), with Range support."""
    data = Path(target).read_bytes()
    media_type = mimetypes.guess_type(str(target))[0] \
        or "application/octet-stream"
    headers = {"Content-Disposition": disposition,
               "Accept-Ranges": "bytes"}
    range_header = request.headers.get("range", "")
    if range_header.startswith("bytes="):
        try:
            start_s, end_s = range_header[6:].split("-", 1)
            start = int(start_s) if start_s else 0
            end = int(end_s) if end_s else len(data) - 1
        except ValueError:
            start, end = 0, len(data) - 1
        end = min(end, len(data) - 1)
        chunk = data[start:end + 1]
        headers["Content-Range"] = \
            f"bytes {start}-{end}/{len(data)}"
        return Response(chunk, status_code=206,
                        media_type=media_type, headers=headers)
    return Response(data, media_type=media_type, headers=headers)


def host_file_routes():
    from fastapi import APIRouter
    router = APIRouter()

    @router.get("/api/files/stream")
    @router.head("/api/files/stream")
    def stream(request: Request, path: str):
        authority = getattr(request.state,
                            "file_ticket_authority", None)
        if authority is not None:
            if Path(authority.target).suffix.lower() \
                    not in STREAMABLE:
                raise HTTPException(
                    status_code=415,
                    detail="Unsupported media type")
            return _serve_file(authority.target, request, "inline")
        return _serve_file(path, request, "inline")

    @router.get("/api/fs/download")
    @router.head("/api/fs/download")
    def download(request: Request, path: str):
        authority = getattr(request.state,
                            "file_ticket_authority", None)
        target = authority.target if authority is not None else path
        return _serve_file(target, request, "attachment")

    return router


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
    """Alice sends Bob a PNG and an MP4; Bob's account is then
    served through the plugin API behind the fake real gate, with
    the fake host ticket module wired into the plugin."""
    plugin_api = load_plugin_api()
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    png = tmp_path / "pic.png"
    png.write_bytes(PNG)
    mp4 = tmp_path / "clip.mp4"
    mp4.write_bytes(MP4)
    result = alice.client.send("Bob", "media for you",
                               attachments=[str(png), str(mp4)])
    assert result["status"] == "delivered"
    bob.stop_daemon()  # the plugin drives the account in-process
    client = RelayClient(bob.home)
    plugin_api._CLIENT = client
    tickets = FakeFileTickets()
    profile_home = tmp_path / "profile-home"
    profile_home.mkdir()
    plugin_api._host_file_tickets = lambda: tickets
    plugin_api._profile_home = lambda: profile_home
    app = FastAPI()
    app.add_middleware(RealGateMiddleware, tickets=tickets)
    app.include_router(plugin_api.router, prefix=PREFIX)
    app.include_router(host_file_routes())
    tc = TestClient(app, raise_server_exceptions=True)
    try:
        yield plugin_api, client, tc, bob, tickets, profile_home
    finally:
        plugin_api._CLIENT = None
        alice.stop_daemon()
        bob.stop_daemon()


def state_attachments(tc):
    r = tc.get(f"{PREFIX}/state", headers=AUTH)
    assert r.status_code == 200
    inbox = r.json()["inbox"]
    assert len(inbox) == 1
    atts = {a["name"]: a for a in inbox[0]["attachments"]}
    return inbox[0], atts


def test_media_urls_are_host_ticket_urls(served):
    _api, _client, tc, _bob, tickets, profile_home = served
    msg, atts = state_attachments(tc)
    pic, clip = atts["pic.png"], atts["clip.mp4"]
    assert pic["state"] == "ready" and clip["state"] == "ready"
    # Images ride the download route; streamable video the stream
    # route. Both carry exactly the minted path query + ticket.
    assert pic["media_url"].startswith(
        "http://testserver/api/fs/download?path=")
    assert "&ticket=" in pic["media_url"]
    assert clip["media_url"].startswith(
        "http://testserver/api/files/stream?path=")
    assert "&ticket=" in clip["media_url"]
    # The authorities were built the way the host's own ticket
    # endpoint builds them: the decrypted media-cache file, owned
    # by the requesting profile's home.
    by_route = {route: (query, auth)
                for route, query, auth in tickets.mints}
    assert set(by_route) == {"download", "stream"}
    for route, (query, authority) in by_route.items():
        assert authority.homes == (profile_home,)
        assert authority.workspace is None
        assert Path(query["path"]) == authority.target
        assert authority.target.parent.name == "media"
    # Thread payloads are decorated the same way.
    r = tc.get(f"{PREFIX}/thread/{msg['peer']}", headers=AUTH)
    assert r.status_code == 200
    tatts = {a["name"]: a
             for a in r.json()["messages"][0]["attachments"]}
    assert tatts["pic.png"]["media_url"].startswith(
        "http://testserver/api/fs/download?path=")


def test_image_loads_headerless_byte_exact(served):
    _api, _client, tc, _bob, _t, _p = served
    _msg, atts = state_attachments(tc)
    r = tc.get(atts["pic.png"]["media_url"])  # no headers at all
    assert r.status_code == 200
    assert r.content == PNG
    assert r.headers["content-type"] == "image/png"


def test_video_loads_headerless_and_ranges(served):
    _api, _client, tc, _bob, _t, _p = served
    _msg, atts = state_attachments(tc)
    url = atts["clip.mp4"]["media_url"]
    r = tc.get(url)
    assert r.status_code == 200
    assert r.content == MP4
    # A media element seeks: Range requests redeem the same stream
    # ticket again (unlimited redemptions until expiry).
    r = tc.get(url, headers={"range": "bytes=0-9"})
    assert r.status_code == 206
    assert r.content == MP4[:10]
    assert r.headers["content-range"] == f"bytes 0-9/{len(MP4)}"
    r = tc.get(url, headers={"range": "bytes=100-199"})
    assert r.status_code == 206
    assert r.content == MP4[100:200]
    for _ in range(3):
        assert tc.get(url).status_code == 200


def test_download_ticket_admits_three_loads_then_401(served):
    _api, _client, tc, _bob, _t, _p = served
    _msg, atts = state_attachments(tc)
    url = atts["pic.png"]["media_url"]
    for _ in range(DOWNLOAD_USES):
        assert tc.get(url).status_code == 200
    assert tc.get(url).status_code == 401


def test_ticket_is_bound_to_route_and_query(served):
    _api, _client, tc, _bob, _t, _p = served
    _msg, atts = state_attachments(tc)
    url = atts["pic.png"]["media_url"]
    # Same ticket, different route: the scope no longer matches.
    swapped = url.replace("/api/fs/download", "/api/files/stream")
    assert tc.get(swapped).status_code == 401
    # Same route, altered path query: also a different scope.
    altered = url.replace("path=", "path=x", 1)
    assert tc.get(altered).status_code == 401
    # A made-up ticket admits nothing.
    forged = url.split("&ticket=")[0] + "&ticket=nope"
    assert tc.get(forged).status_code == 401
    # The genuine URL is untouched by all that probing.
    assert tc.get(url).status_code == 200


def test_ticket_urls_are_cached_across_state_polls(served):
    _api, _client, tc, _bob, tickets, _p = served
    _msg, first = state_attachments(tc)
    mints_after_first = len(tickets.mints)
    _msg, second = state_attachments(tc)
    # No re-mint inside the reuse window, and the URLs are stable.
    assert len(tickets.mints) == mints_after_first
    assert first["pic.png"]["media_url"] \
        == second["pic.png"]["media_url"]
    assert first["clip.mp4"]["media_url"] \
        == second["clip.mp4"]["media_url"]


def test_round1_signed_url_is_401_at_the_real_gate(served):
    plugin_api, client, tc, _bob, _t, _p = served
    msg, atts = state_attachments(tc)
    att = atts["pic.png"]
    signed = plugin_api._signed_media_url(client, msg["id"],
                                          att["id"])
    path = signed.replace("/api/plugins/hermes-relay", PREFIX, 1)
    # The round-1 failure, reproduced: the signature is valid (the
    # route itself would accept it) but the gate never lets the
    # request reach the route without the session header.
    r = tc.get(path)
    assert r.status_code == 401
    # A caller the gate HAS admitted (session header) is still
    # served by the plugin route, signature and all.
    r = tc.get(path, headers=AUTH)
    assert r.status_code == 200
    assert r.content == PNG
    # And the plain plugin URL without any credential is 401 too,
    # while the host-authed path serves it.
    plain = f"{PREFIX}/attachment/{msg['id']}/{att['id']}"
    assert tc.get(plain).status_code == 401
    r = tc.get(plain, headers=AUTH)
    assert r.status_code == 200
    assert r.content == PNG


def test_signed_fallback_when_host_tickets_unavailable(served):
    plugin_api, _client, tc, _bob, _t, _p = served
    plugin_api._host_file_tickets = lambda: None
    _msg, atts = state_attachments(tc)
    url = atts["pic.png"]["media_url"]
    assert url.startswith(f"http://testserver{PREFIX}/attachment/")
    assert "sig=" in url and "exp=" in url


def test_missing_blob_gets_no_media_url(served):
    _api, _client, tc, bob, _t, _p = served
    for blob in (Path(bob.home) / "blobs").iterdir():
        blob.unlink()
    _msg, atts = state_attachments(tc)
    assert atts["pic.png"]["state"] == "missing"
    assert "media_url" not in atts["pic.png"]


def test_media_cache_decrypts_once_and_sweeps(served):
    plugin_api, client, tc, bob, _t, _p = served
    calls = []
    original = client.decrypt_attachment_to

    def counting(msg_id, att_id, dest):
        calls.append(att_id)
        return original(msg_id, att_id, dest)

    client.decrypt_attachment_to = counting
    try:
        _msg, atts = state_attachments(tc)
        pic_id = atts["pic.png"]["id"]
        media_dir = Path(bob.home) / "media"
        cached = [p for p in media_dir.iterdir()
                  if p.name.startswith(pic_id)]
        assert len(cached) == 1
        assert cached[0].read_bytes() == PNG
        assert oct(cached[0].stat().st_mode & 0o777) == "0o600"
        assert calls.count(pic_id) == 1
        # A second poll reuses the cache file — no re-decryption.
        state_attachments(tc)
        assert calls.count(pic_id) == 1
        # A stale file (untouched past the longest ticket TTL) is
        # swept on the next decoration; the live one stays.
        stale = media_dir / "stale-deadbeef.png"
        stale.write_bytes(b"old")
        old = time.time() - plugin_api._MEDIA_CACHE_MAX_AGE_SECS - 10
        os.utime(stale, (old, old))
        plugin_api._last_media_sweep = 0
        state_attachments(tc)
        assert not stale.exists()
        assert cached[0].exists()
    finally:
        client.decrypt_attachment_to = original


def test_media_urls_absolute_with_request_relative_without(served):
    """The desktop renderer is a file:// document: a relative
    media_url would resolve to file:///api/... and never reach
    HTTP. With a request carrying a base_url both the ticket and
    signed paths must be absolute; without a request they stay
    relative."""
    plugin_api, client, _tc, _bob, _t, _p = served
    fake_req = SimpleNamespace(base_url="http://host.test/")
    # Signed path, directly.
    signed_abs = plugin_api._signed_media_url(
        client, "m1", "a1", base_url="http://host.test/")
    assert signed_abs.startswith(
        "http://host.test/api/plugins/hermes-relay/attachment/m1/a1?")
    assert "sig=" in signed_abs
    signed_rel = plugin_api._signed_media_url(client, "m1", "a1")
    assert signed_rel.startswith(
        "/api/plugins/hermes-relay/attachment/m1/a1?")
    # Ticket path, via decoration (host tickets wired by fixture).
    msgs = client.inbox_view(limit=10)
    plugin_api._decorate_media(msgs, client, fake_req)
    atts = {a["name"]: a for a in msgs[0]["attachments"]}
    assert atts["pic.png"]["media_url"].startswith(
        "http://host.test/api/fs/download?path=")
    assert atts["clip.mp4"]["media_url"].startswith(
        "http://host.test/api/files/stream?path=")
    # Same decoration with no request: relative again (served
    # from the ticket cache, still prefixed correctly).
    msgs2 = client.inbox_view(limit=10)
    plugin_api._decorate_media(msgs2, client, None)
    atts2 = {a["name"]: a for a in msgs2[0]["attachments"]}
    assert atts2["pic.png"]["media_url"].startswith(
        "/api/fs/download?path=")
    assert atts2["clip.mp4"]["media_url"].startswith(
        "/api/files/stream?path=")


def test_stage_accepts_rest_upload_multipart(served):
    _api, _client, tc, bob, _t, _p = served
    # Exactly what ctx.rest's upload channel puts on the wire:
    # multipart form, one field named "file", session header attached.
    r = tc.post(f"{PREFIX}/attachments/stage", headers=AUTH,
                files={"file": ("up.png", PNG, "image/png")})
    assert r.status_code == 200
    info = r.json()
    assert info["name"] == "up.png"
    assert info["size"] == len(PNG)
    assert Path(info["path"]).read_bytes() == PNG
    # No header, no upload — the gate stops it like any JSON route.
    r = tc.post(f"{PREFIX}/attachments/stage",
                files={"file": ("up.png", PNG, "image/png")})
    assert r.status_code == 401
    # The legacy raw-body shape still works for non-bridge callers.
    r = tc.post(f"{PREFIX}/attachments/stage", headers={
        **AUTH, "x-relay-filename": "raw.png"}, content=PNG)
    assert r.status_code == 200
    assert Path(r.json()["path"]).read_bytes() == PNG


def test_plugin_js_prefers_media_url_and_rest_upload():
    js = (Path(__file__).resolve().parent.parent
          / "hermes_plugin" / "desktop" / "plugin.js").read_text()
    assert "att.media_url" in js
    assert "upload:" in js and "/attachments/stage" in js
    # The unauthenticated raw fetch for staging is gone.
    assert "fetch(apiUrl('/attachments/stage')" not in js
