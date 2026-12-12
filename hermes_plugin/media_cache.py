"""Shared media-cache helpers for hermes-relay attachments.

Extracted from dashboard/plugin_api.py so the desktop page, the
inbox notifier, and the relay_download_attachment tool all decrypt
into (and reuse) the same content-addressed cache files under
``<relay home>/media/``. No behaviour change for plugin_api: the
helpers keep their original names and semantics there via import.
"""

from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import tempfile
from pathlib import Path
from typing import Optional


def _media_ext(att) -> str:
    ext = Path(att.get("name") or "").suffix.lower()
    if re.fullmatch(r"\.[a-z0-9]{1,10}", ext):
        return ext
    guessed = mimetypes.guess_extension(att.get("mime") or "") or ""
    return guessed if re.fullmatch(r"\.[a-z0-9]{1,10}", guessed) \
        else ""


def _media_cache_path(client, att) -> Path:
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "-", str(att["id"]))
    digest = str(att.get("sha256") or att.get("id") or "file")[:16]
    return Path(client.home) / "media" / \
        f"{safe_id}-{digest}{_media_ext(att)}"


def _ensure_media_file(client, msg_id: str, att) -> Optional[Path]:
    """The attachment decrypted into the media cache, or None when
    it cannot be produced. The name is content-addressed and the
    size is checked, so a ready file is decrypted exactly once;
    reuse refreshes its mtime, which is the sweep's liveness
    signal. Written owner-only via a temp file + atomic replace."""
    dest = _media_cache_path(client, att)
    try:
        if dest.is_file() and (not att.get("size")
                               or dest.stat().st_size == att["size"]):
            os.utime(dest, None)
            return dest.resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".dec-")
        os.close(fd)
        try:
            client.decrypt_attachment_to(msg_id, att["id"], tmp)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dest)
        except Exception:
            Path(tmp).unlink(missing_ok=True)
            return None
        return dest.resolve()
    except OSError:
        return None


def find_attachment(client, message_id: str, attachment_id: str) -> dict:
    """Public attachment metadata for one attachment of one message.

    Looks the message up in the store first (covering read and
    outgoing messages), then falls back to the presented inbox /
    history views. Raises LookupError when either id is unknown.
    """
    if not message_id or not attachment_id:
        raise LookupError(
            "message_id and attachment_id are both required")

    def _match(atts):
        for att in atts or []:
            if isinstance(att, dict) and (
                    att.get("id") == attachment_id
                    or att.get("blob") == attachment_id
                    or att.get("name") == attachment_id):
                return att
        return None

    store = getattr(client, "store", None)
    get_message = getattr(store, "get_message", None) \
        if store is not None else None
    public = getattr(client, "_public_attachments", None)
    if callable(get_message) and callable(public):
        try:
            row = get_message(message_id)
        except Exception:
            row = None
        if row:
            att = _match(public(row))
            if att:
                return dict(att)

    for view_name in ("inbox_view", "history", "inbox"):
        view = getattr(client, view_name, None)
        if not callable(view):
            continue
        try:
            if view_name == "inbox":
                rows = view(limit=200, mark_read=False)
            else:
                rows = view(limit=200)
        except TypeError:
            try:
                rows = view()
            except Exception:
                continue
        except Exception:
            continue
        for row in rows or []:
            if isinstance(row, dict) and row.get("id") == message_id:
                att = _match(row.get("attachments"))
                if att:
                    return dict(att)
    raise LookupError(
        f"no attachment {attachment_id!r} on message {message_id!r}")


def download_attachment(client, message_id: str,
                        attachment_id: str) -> dict:
    """Materialize one attachment into the shared media cache
    (idempotent: a ready cache file is reused and refreshed) and
    return {path, name, size, sha256, mime} describing it."""
    att = find_attachment(client, message_id, attachment_id)
    if not att.get("id"):
        att = dict(att, id=attachment_id)
    path = _ensure_media_file(client, message_id, att)
    if path is None:
        raise RuntimeError(
            f"could not decrypt attachment {attachment_id!r} of "
            f"message {message_id!r} (blob missing or corrupt)")
    digest = att.get("sha256") or ""
    if not digest:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        digest = h.hexdigest()
    return {
        "path": str(path),
        "name": att.get("name") or "file",
        "size": path.stat().st_size,
        "sha256": digest,
        "mime": att.get("mime") or "application/octet-stream",
    }
