"""Backend routes for the hermes-relay desktop page, mounted by Hermes at
``/api/plugins/hermes-relay/``.

The desktop plugin.js calls these via ctx.rest(). Everything here is a
thin wrapper over hermes_relay.client.RelayClient — the same core as the
CLI, the MCP server, and the daemon's own local API.
"""

# No ``from __future__ import annotations``: pydantic models must resolve
# their field types however this file is imported.
import os
import tempfile
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel
from starlette.background import BackgroundTask

router = APIRouter()

_CLIENT = None


def _client():
    global _CLIENT
    if _CLIENT is None:
        try:
            from hermes_relay.client import RelayClient
        except ImportError as exc:
            raise HTTPException(
                status_code=503,
                detail="hermes-relay is not installed in the Hermes "
                       "Python environment: pip install hermes-relay") from exc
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


class SendBody(BaseModel):
    contact: str
    message: str
    attachments: Optional[List[str]] = None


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
    notify: Optional[str] = None
    notify_poll_secs: Optional[int] = None
    notify_targets: Optional[List[Any]] = None
    max_attachment_mb: Optional[int] = None
    max_message_attachments_mb: Optional[int] = None


class DeleteBody(BaseModel):
    confirm: bool = False


@router.get("/health")
def health() -> dict:
    return {"ok": True}


@router.get("/state")
def state() -> dict:
    c = _client()
    return _call(lambda: {
        "account": c.account_info(),
        "settings": c.get_settings(),
        "invite": c.invite_token(),
        "relay_id": c.relay_id,
        "pending_lookups": c.pending_lookups(),
        "contacts": c.list_contacts(),
        "blocked": c.list_blocked(),
        "requests": c.list_requests(),
        "inbox": c.inbox_view(limit=200),
    })


@router.get("/inbox")
def inbox() -> dict:
    return {"messages": _call(_client().inbox_view, limit=100)}


@router.get("/thread/{sign_pub}")
def thread(sign_pub: str) -> dict:
    return _call(_client().thread, sign_pub)


@router.post("/thread/read")
def thread_read(body: TargetBody) -> dict:
    return _call(_client().mark_thread_read, body.target)


@router.post("/send")
def send(body: SendBody) -> dict:
    client = _client()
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
    """Receive one file from the desktop composer (raw body, streamed
    to disk — never buffered whole) into the account's staging dir.
    The returned path is what /send takes as an attachment; the relay
    client encrypts it from there. The filename arrives in the
    X-Relay-Filename header (URL-encoded)."""
    client = _client()
    raw_name = request.headers.get("x-relay-filename") or "file"
    name = Path(urllib.parse.unquote(raw_name)).name or "file"
    staging = Path(client.home) / "staging"
    staging.mkdir(parents=True, exist_ok=True)
    dest = staging / f"{uuid.uuid4().hex}-{name}"
    size = 0
    with open(dest, "wb") as out:
        async for chunk in request.stream():
            out.write(chunk)
            size += len(chunk)
    return {"path": str(dest), "name": name, "size": size}


@router.get("/attachment/{msg_id}/{att_id}")
def attachment(msg_id: str, att_id: str):
    """Serve one attachment decrypted, through this gateway-
    authenticated route — the same trust path as message bodies.
    Decryption streams to a temp file (hash-verified by the client);
    the temp file is unlinked once the response completes."""
    client = _client()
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


@router.post("/settings")
def settings(body: SettingsBody) -> dict:
    return _call(_client().update_settings, name=body.name,
                 addresses=body.addresses, bind=body.bind, port=body.port,
                 flush_interval_secs=body.flush_interval_secs,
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
