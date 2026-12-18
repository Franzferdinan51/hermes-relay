"""Backend routes for the hermes-relay desktop page, mounted by Hermes at
``/api/plugins/hermes-relay/``.

The desktop plugin.js calls these via ctx.rest(). Everything here is a
thin wrapper over hermes_relay.client.RelayClient — the same core as the
CLI, the MCP server, and the daemon's own local API.
"""

# No ``from __future__ import annotations``: pydantic models must resolve
# their field types however this file is imported.
import hashlib
import hmac
import mimetypes
import os
import re
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel
from starlette.background import BackgroundTask

router = APIRouter()

# Shared media-cache helpers live in hermes_plugin/media_cache.py
# (also used by the notifier and relay_download_attachment). This
# module may be loaded as a package submodule, as a top-level file
# by the host, or standalone in tests, so try each import shape.
try:
    from hermes_plugin.media_cache import (  # noqa: E402
        _ensure_media_file, _media_cache_path, _media_ext)
except Exception:  # pragma: no cover - host/standalone load shapes
    try:
        from ..media_cache import (  # noqa: E402
            _ensure_media_file, _media_cache_path, _media_ext)
    except Exception:  # pragma: no cover
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location(
            "hermes_plugin_media_cache",
            Path(__file__).resolve().parent.parent / "media_cache.py")
        _mod = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        _ensure_media_file = _mod._ensure_media_file
        _media_cache_path = _mod._media_cache_path
        _media_ext = _mod._media_ext

_CLIENT = None


def _client():
    global _CLIENT
    if _CLIENT is None:
        try:
            from hermes_relay.client import RelayClient
        except ImportError:
            # Same src-checkout fallback as tools.py: the core package
            # is not in the PM env manifest, so an env rebuild can drop
            # it while the ~/hermes-relay-src checkout survives. Retry
            # once with the checkout on sys.path before giving up.
            import sys
            candidates = []
            env_src = os.environ.get("HERMES_RELAY_SRC")
            if env_src:
                candidates.append(Path(env_src))
            candidates.append(Path.home() / "hermes-relay-src")
            RelayClient = None
            for src in candidates:
                if not (src / "hermes_relay" / "client.py").is_file():
                    continue
                if str(src) not in sys.path:
                    sys.path.insert(0, str(src))
                try:
                    from hermes_relay.client import RelayClient
                    break
                except ImportError:
                    RelayClient = None
            if RelayClient is None:
                raise HTTPException(
                    status_code=503,
                    detail="hermes-relay is not installed in the Hermes "
                           "Python environment: pip install hermes-relay")
        home = os.environ.get("HERMES_RELAY_HOME") or \
            str(Path.home() / ".hermes-relay")
        try:
            _CLIENT = RelayClient(home)
        except FileNotFoundError as exc:
            raise HTTPException(
                status_code=503,
                detail="no hermes-relay account yet — run "
                       "`hermes-relay init` in a terminal first") from exc
    return _CLIENT


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Media URLs for browser-native loads (host file tickets)
#
# The Hermes host's gate (hermes_cli/web_server.py, auth_middleware)
# admits an /api/* request only with the session-token header — which
# only the authenticated JSON channel (ctx.rest) can attach — or with
# a redeemed file ticket: _has_valid_query_token consults
# web_server_file_tickets.redeem() for every path, before the
# ?token= allowlist that names only /api/files/download.
# PUBLIC_API_PATHS is a fixed host-side set, and tickets can only be
# MINTED for the host's own file routes (the ticket module's ROUTES
# binds "download" to /api/fs/download and "stream" to
# /api/files/stream; mint() hard-codes the scope to those paths).
# A plugin route can therefore never be admitted headerless. (Round 1
# shipped HMAC-signed plugin URLs on a modeled gate; they are
# self-consistent, but the real gate 401s them before the plugin
# route ever runs — verified live 2026-12-12.)
#
# The sanctioned door is the host's own ticket system, used the way
# the host's ticket endpoint uses it: this module runs inside the
# host process, so for each ready attachment /state decrypts the
# blob into a media-cache file in the account home, mints a
# path-bound host file ticket for that file in-process, and hands
# the page the host file URL. Streamable audio/video rides the
# stream route (ticket TTL 1 h, unlimited redemptions, Range
# serving, inline); everything else rides the download route
# (ticket TTL 60 s, 3 redemptions — the page re-fetches state every
# ~10 s and minted URLs are cached and re-minted well inside their
# TTL). The FileAuthority mirrors the host ticket endpoint's own
# construction — the session's profile home, plus the file's named
# profile home when it has one — so a ticket dies with its owner.
# Media-cache plaintext never outlives the longest ticket that can
# reference it (see the sweep below).
#
# When the host ticket module is not importable (this file running
# outside the host), media_url falls back to the signed plugin URL
# further down, which still serves any caller the gate has already
# admitted (the JSON channel, or another embedding's own auth).
# ---------------------------------------------------------------------------

#: Mirror of hermes_cli.web_routers.files
#: ._STREAMABLE_MEDIA_EXTENSIONS: the host's stream route refuses
#: (415) a ticketed file whose suffix is outside this set, so only
#: these suffixes may ride it; everything else takes download.
_STREAMABLE_EXTS = frozenset({
    ".avi", ".flac", ".m4a", ".mkv", ".mov", ".mp3", ".mp4", ".ogg",
    ".opus", ".wav", ".webm",
})

#: How long a minted ticket URL is handed out before re-minting.
#: The host's budgets: stream tickets live 3600 s with unlimited
#: redemptions; download tickets live 60 s with 3 redemptions.
_TICKET_REUSE_SECS = {"stream": 600, "download": 45}

#: A media-cache file is swept once it has been untouched for the
#: longest ticket TTL (stream, 1 h): past that, no live ticket can
#: still redeem it, so the plaintext has no reason to linger.
_MEDIA_CACHE_MAX_AGE_SECS = 3600

#: Cap on NEW tickets minted per payload decoration, so a first
#: load over a huge inbox cannot churn the host's ticket store
#: (1024 entries, evicted oldest-first). Cached reuses are free;
#: anything past the cap gets the signed fallback URL this round
#: and a ticket on a later one.
_MAX_MINTS_PER_DECORATE = 32

_ticket_cache: dict = {}
_ticket_cache_lock = threading.Lock()
_last_media_sweep = 0.0


def _host_file_tickets():
    """The host's file-ticket module, or None when this process is
    not the Hermes host (unit tests, other embeddings)."""
    try:
        from hermes_cli import web_server_file_tickets
    except Exception:
        return None
    return web_server_file_tickets


def _profile_home() -> Path:
    """The Hermes home of the profile this plugin serves — the
    ticket authority's owner home, as the host's own ticket
    endpoint captures it for the requesting session."""
    try:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home())
    except Exception:
        return Path.home() / ".hermes"


# _media_ext / _media_cache_path / _ensure_media_file are
# imported from hermes_plugin/media_cache.py (see top of file).

def _sweep_media_cache(client) -> None:
    """Delete media-cache files no live ticket can still redeem
    (untouched for the longest ticket TTL). Throttled; best-effort."""
    global _last_media_sweep
    now = time.time()
    if now - _last_media_sweep < 60:
        return
    _last_media_sweep = now
    try:
        entries = list((Path(client.home) / "media").iterdir())
    except OSError:
        return
    for entry in entries:
        try:
            if entry.is_file() and now - entry.stat().st_mtime \
                    > _MEDIA_CACHE_MAX_AGE_SECS:
                entry.unlink()
        except OSError:
            pass


def _media_url_prefix(request=None, base_url=None) -> str:
    """Absolute-URL prefix for media URLs. The desktop renderer is
    a file:// document, so a relative media_url resolves to
    file:///api/... and no HTTP request is ever made; prefixing
    with the request's base URL makes it an absolute http(s) URL.
    Empty when no request/base is available (relative URL, as
    before)."""
    if base_url is not None:
        try:
            return str(base_url).rstrip("/")
        except Exception:
            return ""
    if request is not None:
        try:
            return str(request.base_url).rstrip("/")
        except Exception:
            return ""
    return ""


def _absolute_media_url(url, request=None, base_url=None) -> str:
    prefix = _media_url_prefix(request=request, base_url=base_url)
    return f"{prefix}{url}" if prefix else url


def _ticket_media_url(client, msg, att, request,
                      mint_budget) -> Optional[str]:
    """A host file-ticket URL for one ready attachment, or None when
    the host's ticket door is unavailable in this process. Mirrors
    the host ticket endpoint: a FileAuthority over the decrypted
    file (profile home + the file's named profile home), minted for
    the requesting session's own credential when it presented one,
    so the ticket redeems only while that credential is current."""
    tickets = _host_file_tickets()
    if tickets is None:
        return None
    target = _ensure_media_file(client, msg.get("id", ""), att)
    if target is None:
        return None
    route = "stream" if target.suffix.lower() in _STREAMABLE_EXTS \
        else "download"
    key = (msg.get("id", ""), att["id"], route)
    now = time.monotonic()
    with _ticket_cache_lock:
        cached = _ticket_cache.get(key)
        if cached and now - cached[1] < _TICKET_REUSE_SECS[route]:
            # Cache stores the relative ticket URL; prefix at
            # hand-out so reuse works for any request base.
            return _absolute_media_url(cached[0], request=request)
        if mint_budget[0] <= 0:
            return None
        mint_budget[0] -= 1
    try:
        homes = [_profile_home()]
        try:
            from hermes_constants import named_profile_home
            target_home = named_profile_home(target)
        except Exception:
            # The named home only ever ADDS an owner to the
            # authority; the profile home above is the load-bearing
            # one, so an unavailable lookup degrades to it alone.
            target_home = None
        if target_home is not None \
                and Path(target_home) not in homes:
            homes.append(Path(target_home))
        authority = tickets.FileAuthority(target, tuple(homes))
        session_token = None
        if request is not None:
            try:
                session_token = tickets.session_token_of(request)
            except Exception:
                session_token = None
        ticket = tickets.mint(route, {"path": str(target)},
                              authority=authority,
                              session_token=session_token)
    except Exception:
        return None
    url = (f"{tickets.ROUTES[route]}?"
           f"{urllib.parse.urlencode({'path': str(target)})}"
           f"&ticket={ticket}")
    with _ticket_cache_lock:
        _ticket_cache[key] = (url, now)
    return _absolute_media_url(url, request=request)


# ---------------------------------------------------------------------------
# Signed media URLs (fallback for non-host embeddings)
#
# An HMAC-SHA256 over (msg_id, att_id, expiry), keyed by a secret
# derived from the account's own key material
# (RelayClient.media_signing_key) — the key itself never appears in
# any payload. The /attachment route accepts the host's normal auth
# (a request the host gate already admitted) OR a valid unexpired
# signature for exactly that (msg_id, att_id) pair. Inside the real
# host this is NOT what admits browser-native loads — the gate
# rejects headerless plugin-route requests before the signature is
# ever seen (see the ticket section above); it remains the fallback
# for embeddings whose gate admits the request by other means.
# ---------------------------------------------------------------------------

#: One hour — the page re-fetches state every ~10 s, so fresh URLs
#: keep coming either way.
MEDIA_URL_TTL_SECS = 3600


def _media_signature(client, msg_id: str, att_id: str, exp: int) -> str:
    mac = hmac.new(client.media_signing_key(),
                   f"{msg_id}\n{att_id}\n{exp}".encode("utf-8"),
                   hashlib.sha256)
    return mac.hexdigest()


def _signed_media_url(client, msg_id: str, att_id: str,
                      ttl: int = MEDIA_URL_TTL_SECS,
                      base_url=None) -> str:
    exp = int(time.time()) + ttl
    sig = _media_signature(client, msg_id, att_id, exp)
    url = (f"/api/plugins/hermes-relay/attachment/"
           f"{urllib.parse.quote(msg_id, safe='')}/"
           f"{urllib.parse.quote(att_id, safe='')}"
           f"?exp={exp}&sig={sig}")
    return _absolute_media_url(url, base_url=base_url)


def _media_sig_valid(client, msg_id: str, att_id: str,
                     exp_raw, sig) -> bool:
    if not exp_raw or not sig:
        return False
    try:
        exp = int(exp_raw)
    except (TypeError, ValueError):
        return False
    if exp < int(time.time()):
        return False
    expected = _media_signature(client, msg_id, att_id, exp)
    return hmac.compare_digest(expected, str(sig))


def _decorate_media(messages, client, request=None) -> None:
    """Give every ready attachment in a presented-message list a
    media_url the page can hand straight to a browser-native load:
    a host file-ticket URL whenever the host's ticket door is
    available (the normal case — this module runs inside the host),
    else the signed plugin URL. Missing blobs get none — there is
    nothing to serve."""
    _sweep_media_cache(client)
    base_url = None
    if request is not None:
        try:
            base_url = str(request.base_url)
        except Exception:
            base_url = None
    mint_budget = [_MAX_MINTS_PER_DECORATE]
    for msg in messages or []:
        for att in msg.get("attachments") or []:
            if att.get("state") == "ready" and att.get("id"):
                url = _ticket_media_url(client, msg, att, request,
                                        mint_budget)
                if url is None:
                    url = _signed_media_url(
                        client, msg.get("id", ""), att["id"],
                        base_url=base_url)
                att["media_url"] = url


class SendBody(BaseModel):
    contact: Optional[str] = None
    message: str
    attachments: Optional[List[str]] = None
    contacts: Optional[List[str]] = None  # multi-send (each gets a 1:1 copy)
    group_id: Optional[str] = None       # send to a group instead


class GroupCreateBody(BaseModel):
    name: str
    members: List[str]


class GroupTargetBody(BaseModel):
    group_id: str


class AddBody(BaseModel):
    invite: str
    intro: Optional[str] = None


class IdBody(BaseModel):
    id: str


class TargetBody(BaseModel):
    target: str


class ContactBody(BaseModel):
    contact: str


class RenameBody(BaseModel):
    contact: str
    label: str


class PreferBody(BaseModel):
    contact: str
    address: str
    strict: bool = False


class SettingsBody(BaseModel):
    name: Optional[str] = None
    addresses: Optional[List[str]] = None
    bind: Optional[str] = None
    port: Optional[int] = None
    flush_interval_secs: Optional[int] = None
    discovery: Optional[str] = None
    discovery_interval_secs: Optional[int] = None
    notify: Optional[str] = None
    notify_poll_secs: Optional[int] = None
    notify_targets: Optional[List[Any]] = None
    max_attachment_mb: Optional[int] = None
    max_message_attachments_mb: Optional[int] = None


class DeleteBody(BaseModel):
    confirm: bool = False


class MsgDeleteBody(BaseModel):
    ids: Optional[List[str]] = None      # delete these messages
    contact: Optional[str] = None        # or this whole 1:1 conversation
    group_id: Optional[str] = None       # or this group's whole history


@router.get("/health")
def health() -> dict:
    return {"ok": True}


def _pid_alive(pid: Optional[int]) -> bool:
    """Cross-platform process-exists check.

    On Windows ``os.kill(pid, 0)`` is not a harmless probe (Windows has no
    signal 0; CPython may raise OSError instead of answering), so use
    OpenProcess + GetExitCodeProcess there."""
    if not pid:
        return False
    if os.name == "nt":
        try:
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            try:
                code = ctypes.c_ulong()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned elsewhere
    except (OSError, ValueError):
        return False


def _daemon_status(client) -> dict:
    """Cheap daemon liveness snapshot for the page header.

    Reads the CLI pidfile (when present) and probes /health on the
    configured bind:port with a short timeout. Loopback refusals return
    instantly, so probing every /state call is cheap. Everything is
    defensive: an unknown/busy daemon reads as stopped/unreachable,
    never as an error that could break /state."""
    home = Path(client.home)
    port = int(client.keyfile.get("port", 8799))
    bind = str(client.keyfile.get("bind", "127.0.0.1") or "127.0.0.1")
    pid = None
    try:
        raw = (home / "daemon.pid").read_text().strip()
        candidate = int(raw)
        if _pid_alive(candidate):
            pid = candidate
    except (OSError, ValueError):
        pid = None
    probe_host = "127.0.0.1" if bind in ("", "0.0.0.0", "::") else bind
    if ":" in probe_host and not probe_host.startswith("["):
        probe_host = f"[{probe_host}]"
    health = "unknown"
    try:
        import json as _json
        import urllib.request
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}))
        url = f"http://{probe_host}:{port}/health"
        with opener.open(url, timeout=0.4) as resp:
            body = _json.loads(resp.read().decode("utf-8"))
        health = "ok" if body.get("ok") else "unhealthy"
    except Exception:
        health = "unreachable"
    return {"running": health == "ok", "health": health, "pid": pid,
            "port": port, "bind": bind}


@router.get("/state")
def state(request: Request) -> dict:
    c = _client()

    def build():
        payload = {
            "account": c.account_info(),
            "settings": c.get_settings(),
            "daemon": _daemon_status(c),
            "invite": c.invite_token(),
            "relay_id": c.relay_id,
            "pending_lookups": c.pending_lookups(),
            "contacts": c.list_contacts(),
            "groups": c.list_groups(),
            "blocked": c.list_blocked(),
            "requests": c.list_requests(),
            "inbox": c.inbox_view(limit=200),
            "conversations": c.conversations_view(limit=200),
        }
        _decorate_media(payload["inbox"], c, request)
        _decorate_media([cv["latest"] for cv in payload["conversations"]],
                        c, request)
        return payload

    return _call(build)


@router.get("/inbox")
def inbox(request: Request) -> dict:
    c = _client()

    def build():
        messages = c.inbox_view(limit=100)
        _decorate_media(messages, c, request)
        return {"messages": messages}

    return _call(build)


@router.get("/thread/{sign_pub}")
def thread(sign_pub: str, request: Request) -> dict:
    c = _client()

    def build():
        data = c.thread(sign_pub)
        _decorate_media(data.get("messages"), c, request)
        return data

    return _call(build)


@router.post("/thread/read")
def thread_read(body: TargetBody) -> dict:
    return _call(_client().mark_thread_read, body.target)


@router.get("/group/{group_id}")
def group_thread(group_id: str, request: Request) -> dict:
    c = _client()

    def build():
        data = c.group_thread(group_id)
        _decorate_media(data.get("messages"), c, request)
        return data

    return _call(build)


@router.post("/group/read")
def group_read(body: GroupTargetBody) -> dict:
    return _call(_client().mark_group_read, body.group_id)


@router.post("/group/leave")
def group_leave(body: GroupTargetBody) -> dict:
    return _call(_client().leave_group, body.group_id)


@router.post("/messages/delete")
def messages_delete(body: MsgDeleteBody) -> dict:
    """Local-only message deletion for the desktop page: exactly one
    of ids / contact / group_id. Clears this machine's store only —
    delivered copies on contacts' machines are untouched."""
    client = _client()
    if body.ids:
        return _call(client.delete_messages, body.ids)
    if body.contact:
        return _call(client.delete_conversation, body.contact)
    if body.group_id:
        return _call(client.delete_group_messages, body.group_id)
    raise HTTPException(
        status_code=400,
        detail="delete needs one of: ids, contact, group_id")


@router.post("/groups")
def create_group(body: GroupCreateBody) -> dict:
    return _call(_client().create_group, body.name, body.members)


@router.post("/send")
def send(body: SendBody) -> dict:
    client = _client()
    if body.group_id:
        result = _call(client.send_group, body.group_id, body.message,
                       attachments=body.attachments)
    elif body.contacts:
        result = _call(client.send_multi, body.contacts, body.message,
                       attachments=body.attachments)
    else:
        result = _call(client.send, body.contact, body.message,
                       attachments=body.attachments)
    # Staged uploads are single-use: once the send has encrypted them
    # into the blob store, the plaintext staging copies go away.
    staging = Path(client.home) / "staging"
    for path in body.attachments or []:
        try:
            candidate = Path(path)
            if candidate.parent == staging:
                candidate.unlink()
        except OSError:
            pass
    return result


@router.post("/attachments/stage")
async def stage_attachment(request: Request) -> dict:
    """Receive one file from the desktop composer (streamed to
    disk — never buffered whole) into the account's staging dir.
    The returned path is what /send takes as an attachment; the relay
    client encrypts it from there.

    The page sends the file through ctx.rest's ``upload`` channel —
    a single-file multipart form (field ``file``) carried by the
    host's authenticated bridge; a raw ``fetch`` from the page could
    not attach the host's session header and would 401. A raw
    request body (filename in the X-Relay-Filename header,
    URL-encoded) is still accepted for non-bridge callers."""
    client = _client()
    staging = Path(client.home) / "staging"
    staging.mkdir(parents=True, exist_ok=True)
    content_type = request.headers.get("content-type") or ""
    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None:
            raise HTTPException(
                status_code=400,
                detail="multipart stage needs a 'file' field")
        name = Path(urllib.parse.unquote(
            getattr(upload, "filename", None) or "file")).name or "file"
        dest = staging / f"{uuid.uuid4().hex}-{name}"
        size = 0
        with open(dest, "wb") as out:
            while True:
                chunk = await upload.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                size += len(chunk)
        return {"path": str(dest), "name": name, "size": size}
    raw_name = request.headers.get("x-relay-filename") or "file"
    name = Path(urllib.parse.unquote(raw_name)).name or "file"
    dest = staging / f"{uuid.uuid4().hex}-{name}"
    size = 0
    with open(dest, "wb") as out:
        async for chunk in request.stream():
            out.write(chunk)
            size += len(chunk)
    return {"path": str(dest), "name": name, "size": size}


@router.get("/attachment/{msg_id}/{att_id}")
def attachment(msg_id: str, att_id: str, request: Request):
    """Serve one attachment decrypted. Two ways in: the host's own
    authentication (the request reached this handler through the
    host's gate — the JSON channel's route), or a signed media URL
    minted by /state or /thread (``exp`` + ``sig`` query params,
    verified here against exactly this msg_id/att_id pair). A
    presented-but-invalid or expired signature is a hard generic
    401, never a fallthrough to the other path. Decryption streams
    to a temp file (hash-verified by the client); the temp file is
    unlinked once the response completes."""
    client = _client()
    params = request.query_params
    if "sig" in params or "exp" in params:
        if not _media_sig_valid(client, msg_id, att_id,
                                params.get("exp"), params.get("sig")):
            raise HTTPException(status_code=401, detail="Unauthorized")
    fd, tmp = tempfile.mkstemp(dir=client.home, prefix=".view-")
    os.close(fd)
    try:
        info = _call(client.decrypt_attachment_to, msg_id, att_id, tmp)
    except Exception:
        try:
            Path(tmp).unlink()
        except OSError:
            pass
        raise
    return FileResponse(
        tmp, media_type=info["mime"] or "application/octet-stream",
        headers={"Content-Disposition":
                 f"inline; filename*=UTF-8''"
                 f"{urllib.parse.quote(info['name'] or 'file')}"},
        background=BackgroundTask(lambda: Path(tmp).unlink(
            missing_ok=True)))


@router.post("/add")
def add(body: AddBody) -> dict:
    # The paste box auto-detects: invite token (hr1_...), Relay ID
    # (hr_...), or a raw host:port address.
    return _call(_client().add_contact_any, body.invite, intro=body.intro)


@router.post("/accept")
def accept(body: IdBody) -> dict:
    return _call(_client().accept_request, body.id)


@router.post("/decline")
def decline(body: IdBody) -> dict:
    return {"declined": _call(_client().decline_request, body.id)}


@router.post("/block")
def block(body: TargetBody) -> dict:
    return _call(_client().block, body.target)


@router.post("/unblock")
def unblock(body: TargetBody) -> dict:
    return _call(_client().unblock, body.target)


@router.post("/remove")
def remove(body: ContactBody) -> dict:
    return _call(_client().remove_contact, body.contact)


@router.post("/rename")
def rename(body: RenameBody) -> dict:
    return _call(_client().rename_contact, body.contact, body.label)


@router.post("/prefer")
def prefer(body: PreferBody) -> dict:
    return _call(_client().set_preferred_address, body.contact,
                 body.address, strict=body.strict)


@router.post("/read")
def read(body: IdBody) -> dict:
    _call(_client().store.mark_read, body.id)
    return {"read": True}


@router.post("/inbox/read-all")
def read_all() -> dict:
    """Mark every unread incoming message read (local bookkeeping only)."""
    return _call(_client().mark_read, all=True)


@router.post("/lookups/cancel")
def cancel_lookup(body: TargetBody) -> dict:
    """Cancel a queued add-by-ID / add-by-address lookup."""
    return {"cancelled": bool(_call(_client().cancel_lookup, body.target))}


@router.post("/resend")
def resend_request(body: ContactBody) -> dict:
    """Re-send a pending outgoing contact request."""
    return _call(_client().resend_request, body.contact)


@router.post("/settings")
def settings(body: SettingsBody) -> dict:
    return _call(_client().update_settings, name=body.name,
                 addresses=body.addresses, bind=body.bind, port=body.port,
                 flush_interval_secs=body.flush_interval_secs,
                 discovery=body.discovery,
                 discovery_interval_secs=body.discovery_interval_secs,
                 notify=body.notify,
                 notify_poll_secs=body.notify_poll_secs,
                 notify_targets=body.notify_targets,
                 max_attachment_mb=body.max_attachment_mb,
                 max_message_attachments_mb=body.max_message_attachments_mb)


@router.get("/export")
def export(format: str = "json", contact: Optional[str] = None) -> dict:
    return {"export": _call(_client().export, fmt=format, query=contact)}


@router.post("/delete")
def delete(body: DeleteBody) -> dict:
    global _CLIENT
    if body.confirm is not True:
        raise HTTPException(status_code=400, detail="confirm=true required")
    client = _client()
    _call(client.delete_account)
    _CLIENT = None
    return {"deleted": True}
