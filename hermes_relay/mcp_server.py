"""MCP server (stdio) for hermes-relay — shell #2 over RelayClient.

Implements the Model Context Protocol's stdio transport directly
(newline-delimited JSON-RPC 2.0) so the only runtime dependency of the
whole project stays PyNaCl. Any MCP-capable agent — Hermes included —
can spawn this and message with it.

Tools mirror the CLI: account_info, my_invite, list_contacts,
search_contacts, contact_info, set_preferred_address,
set_invite_addresses, rename_contact, remove_contact, block_contact,
unblock_contact, list_blocked, add_contact, add_contact_by_id,
contact_requests, accept_request, decline_request, send_message,
inbox, history, export_chat, get_settings, update_settings,
delete_account.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from .client import RelayClient, RelayError

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "hermes-relay", "version": "0.1.0"}


def _tool(name, description, properties, required=()):
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": list(required),
        },
    }


TOOLS = [
    _tool("account_info",
          "Show this user's hermes-relay account: name, fingerprint, "
          "advertised address, contact/request/unread counts.",
          {}),
    _tool("my_invite",
          "Return this user's invite token AND Relay ID. The Relay ID is "
          "the forward-facing way to be added: share it (outside "
          "hermes-relay) and people can add this user by ID, without any "
          "IP address changing hands. The invite remains the fallback.",
          {}),
    _tool("list_contacts",
          "List contacts with their status (accepted / pending_out). "
          "Optionally filter by status or a search string.",
          {"status": {"type": "string"},
           "search": {"type": "string"}}),
    _tool("search_contacts",
          "Search contacts by name, local label, or fingerprint.",
          {"query": {"type": "string"}}, ["query"]),
    _tool("contact_info",
          "Full detail for one contact: status, fingerprint, ALL known "
          "addresses in try-order, and whether delivery is pinned strict "
          "to the preferred address.",
          {"contact": {"type": "string"}}, ["contact"]),
    _tool("set_preferred_address",
          "Choose which of a contact's addresses is tried first. With "
          "strict=true the address is pinned: sends use only it, no "
          "fallback. Otherwise the remaining addresses are fallbacks.",
          {"contact": {"type": "string"},
           "address": {"type": "string"},
           "strict": {"type": "boolean"}}, ["contact", "address"]),
    _tool("set_invite_addresses",
          "Set exactly which of MY addresses my invite advertises, in "
          "order (e.g. LAN first, then public). Nothing is advertised "
          "that the user didn't choose.",
          {"addresses": {"type": "array",
                         "items": {"type": "string"}}}, ["addresses"]),
    _tool("rename_contact",
          "Set a local display label for a contact (only changes what this "
          "user sees).",
          {"contact": {"type": "string"},
           "label": {"type": "string"}}, ["contact", "label"]),
    _tool("remove_contact",
          "Remove a contact. Their messages will no longer be accepted "
          "(they are not notified).",
          {"contact": {"type": "string"}}, ["contact"]),
    _tool("block_contact",
          "Block a contact, a pending requester, or an invite token. "
          "Severs the relationship; their messages AND future contact "
          "requests are silently dropped. Local-only, never notified.",
          {"target": {"type": "string"}}, ["target"]),
    _tool("unblock_contact",
          "Remove a block. Does NOT restore the contact — a fresh "
          "invite/accept round is required to message again.",
          {"target": {"type": "string"}}, ["target"]),
    _tool("list_blocked", "List blocked keys.", {}),
    _tool("add_contact",
          "Add a contact from a pasted value: an invite token (hr1_...), "
          "a Relay ID (hr_...), or a raw host:port address — auto-detected. "
          "Creates a pending_out contact; messaging unlocks when they "
          "accept. If a Relay ID can't be resolved yet, the add is queued "
          "and retried by the daemon.",
          {"invite": {"type": "string"},
           "intro": {"type": "string"}}, ["invite"]),
    _tool("add_contact_by_id",
          "Add a contact by Relay ID only (hr_...) — no IP address is "
          "needed or exchanged. The ID is resolved through decentralized "
          "DHT discovery to a dual-signed endpoint record, which is "
          "verified against the ID before any request is sent. If it "
          "can't be resolved yet, the add is queued (pending_resolution) "
          "and the daemon retries.",
          {"relay_id": {"type": "string"},
           "intro": {"type": "string"}}, ["relay_id"]),
    _tool("contact_requests",
          "List pending incoming contact requests (with decrypted intros).",
          {}),
    _tool("accept_request",
          "Accept a pending contact request by id. Both sides can then "
          "message each other.",
          {"request_id": {"type": "string"}}, ["request_id"]),
    _tool("decline_request",
          "Decline a pending contact request by id. Silent — the requester "
          "is not notified.",
          {"request_id": {"type": "string"}}, ["request_id"]),
    _tool("send_message",
          "Send an end-to-end encrypted message to an accepted contact "
          "(by name, label, or fingerprint). Queued automatically if the "
          "peer is offline; delivered when their daemon is reachable. "
          "attachments are local file paths on this machine — images, "
          "videos, any files; they are streamed and encrypted like the "
          "text (caps: max_attachment_mb per file, "
          "max_message_attachments_mb per message).",
          {"contact": {"type": "string"},
           "message": {"type": "string"},
           "attachments": {"type": "array",
                           "items": {"type": "string"}}},
          ["contact", "message"]),
    _tool("send_message_multi",
          "Send the SAME message to several accepted contacts at once "
          "(each gets their own 1:1 copy — this is not a group chat). "
          "One recipient failing never blocks the others; the result "
          "lists sent and failed separately.",
          {"contacts": {"type": "array", "items": {"type": "string"}},
           "message": {"type": "string"},
           "attachments": {"type": "array",
                           "items": {"type": "string"}}},
          ["contacts", "message"]),
    _tool("create_group",
          "Create a group chat with at least two accepted contacts. "
          "Group messages fan out as ordinary encrypted copies to "
          "every member, filed under one shared group thread on each "
          "side. The roster is fixed at creation in v1.",
          {"name": {"type": "string"},
           "members": {"type": "array", "items": {"type": "string"}}},
          ["name", "members"]),
    _tool("list_groups",
          "List the user's group chats with their members.",
          {}),
    _tool("send_group",
          "Send a message to a group chat (by group name or id). "
          "Every member receives their own encrypted copy.",
          {"group": {"type": "string"},
           "message": {"type": "string"},
           "attachments": {"type": "array",
                           "items": {"type": "string"}}},
          ["group", "message"]),
    _tool("group_history",
          "Read a group chat's history (by group name or id), "
          "chronological, with sender names.",
          {"group": {"type": "string"},
           "limit": {"type": "integer"}},
          ["group"]),
    _tool("leave_group",
          "Leave a group chat (by group name or id). Posts a final "
          "'🚪 <name> left the group' message to the other members, "
          "then removes the group from this side: it leaves the "
          "group list, sends/history to it fail, and later copies "
          "addressed to it arrive as plain 1:1 messages. Leaving is "
          "local — the other members' copies of the history are "
          "untouched.",
          {"group": {"type": "string"}},
          ["group"]),
    _tool("relay_delete_messages",
          "Delete messages from THIS device only — deletion is "
          "local and cannot retract copies on contacts' machines. "
          "Give exactly one selector: ids (specific message ids), "
          "contact (that contact's whole conversation, both "
          "directions), or group (every message filed under a "
          "group). Returns how many messages were deleted.",
          {"ids": {"type": "array", "items": {"type": "string"}},
           "contact": {"type": "string"},
           "group": {"type": "string"}}),
    _tool("inbox",
          "Read unread incoming messages (marks them read).",
          {"limit": {"type": "integer"}}),
    _tool("relay_download_attachment",
          "Fetch one attachment of one relay message as a readable "
          "local file: decrypts it into the media cache "
          "(idempotent) and returns path, name, size, sha256, and "
          "mime. Read the returned path to see the attachment.",
          {"message_id": {"type": "string"},
           "attachment_id": {"type": "string"}},
          ["message_id", "attachment_id"]),
    _tool("relay_mark_read",
          "Mark incoming messages as read WITHOUT telling the sender "
          "— read state is local-only bookkeeping (hermes-relay has "
          "no read receipts). Give exactly one selector: ids "
          "(specific message ids), contact (that contact's whole "
          "thread), or all=true (every unread message). Returns how "
          "many messages were marked. Use after handling messages "
          "read elsewhere, so unread counts and arrival "
          "notifications stay accurate.",
          {"ids": {"type": "array", "items": {"type": "string"}},
           "contact": {"type": "string"},
           "all": {"type": "boolean"}}),
    _tool("history",
          "Message history — with one contact, or all contacts if omitted.",
          {"contact": {"type": "string"},
           "limit": {"type": "integer"}}),
    _tool("export_chat",
          "Export chats and account info as JSON or readable text. "
          "Optionally restrict to one contact.",
          {"format": {"type": "string", "enum": ["json", "text"]},
           "contact": {"type": "string"}}),
    _tool("get_settings",
          "Read the relay settings: display name, advertised addresses "
          "(invite selection, in order), daemon bind/port, and the "
          "store-and-forward retry interval.",
          {}),
    _tool("update_settings",
          "Update relay settings (only provided fields change). bind/port "
          "changes take effect on daemon restart; name/addresses/retry "
          "apply immediately. notify_targets picks where inbox arrival "
          "notifications are delivered (local Hermes session and/or "
          "messaging chats — every target fires).",
          {"name": {"type": "string"},
           "addresses": {"type": "array", "items": {"type": "string"}},
           "bind": {"type": "string"},
           "port": {"type": "integer"},
           "flush_interval_secs": {"type": "integer"},
           "discovery": {"type": "string", "enum": ["on", "off"]},
           "discovery_interval_secs": {"type": "integer"},
           "notify": {"type": "string", "enum": ["on", "off"]},
           "notify_poll_secs": {"type": "integer"},
           "notify_targets": {
               "type": "array",
               "description": "where arrival notifications go; every "
                              "target fires. Each item is "
                              "{\"type\": \"local\"} (the open Hermes "
                              "app session) or {\"type\": \"chat\", "
                              "\"platform\": ..., \"chat_id\": ... "
                              "(optional — omitted means the "
                              "platform's Hermes home channel), "
                              "\"user_id\": ... (optional)}. An empty "
                              "list resets to the local session only.",
               "items": {"type": "object",
                         "properties": {
                             "type": {"type": "string",
                                      "enum": ["local", "chat"]},
                             "platform": {"type": "string"},
                             "chat_id": {"type": "string"},
                             "user_id": {"type": "string"}},
                         "required": ["type"]}},
           "notify_platform": {"type": "string"},
           "notify_chat_id": {"type": "string"},
           "notify_user_id": {"type": "string"},
           "max_attachment_mb": {"type": "integer"},
           "max_message_attachments_mb": {"type": "integer"}}),
    _tool("delete_account",
          "Permanently delete the hermes-relay account: keys, contacts "
          "and all messages are wiped. Requires confirm=true.",
          {"confirm": {"type": "boolean"}}, ["confirm"]),
]


def _download_attachment_fallback(client, message_id, attachment_id):
    """Self-contained equivalent of hermes_plugin.media_cache.
    download_attachment, for MCP embeddings where the Hermes
    plugin package is not installed alongside hermes_relay."""
    # Lookup mirrors hermes_plugin.media_cache.find_attachment:
    # guarded store lookup first (a failing store must not kill the
    # download when a view can still provide the metadata), then the
    # presented views in order, matching by id, blob or name.
    def _match(atts):
        for att in atts or []:
            if isinstance(att, dict) and (
                    att.get("id") == attachment_id
                    or att.get("blob") == attachment_id
                    or att.get("name") == attachment_id):
                return att
        return None

    found = None
    store = getattr(client, "store", None)
    get_message = getattr(store, "get_message", None) \
        if store is not None else None
    public = getattr(client, "_public_attachments", None)
    if callable(get_message) and callable(public):
        try:
            row = get_message(message_id) if message_id else None
        except Exception:
            row = None
        if row:
            try:
                found = _match(public(row))
            except Exception:
                found = None
    if not found:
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
                    found = _match(row.get("attachments"))
                    if found:
                        break
            if found:
                break
    if not found:
        raise RelayError(
            f"no attachment {attachment_id!r} on message {message_id!r}")
    att = dict(found)
    if not att.get("id"):
        att["id"] = attachment_id
    ext = Path(att.get("name") or "").suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,10}", ext or ""):
        ext = ""
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "-", str(att["id"]))
    digest = str(att.get("sha256") or att.get("id") or "file")[:16]
    dest = Path(client.home) / "media" / f"{safe_id}-{digest}{ext}"
    if not (dest.is_file()
            and (not att.get("size")
                 or dest.stat().st_size == att["size"])):
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".dec-")
        os.close(fd)
        try:
            client.decrypt_attachment_to(message_id, att["id"], tmp)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dest)
        except Exception:
            Path(tmp).unlink(missing_ok=True)
            raise
    else:
        os.utime(dest, None)
    dest = dest.resolve()
    sha = att.get("sha256") or ""
    if not sha:
        h = hashlib.sha256()
        with dest.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        sha = h.hexdigest()
    return {"path": str(dest), "name": att.get("name") or "file",
            "size": dest.stat().st_size, "sha256": sha,
            "mime": att.get("mime") or "application/octet-stream"}


def _download_attachment(client, message_id, attachment_id):
    try:
        from hermes_plugin.media_cache import \
            download_attachment as _dl
    except Exception:
        return _download_attachment_fallback(
            client, message_id, attachment_id)
    return _dl(client, message_id, attachment_id)


class RelayMCPServer:
    def __init__(self, home=None, discovery=None):
        self.home = home or os.environ.get("HERMES_RELAY_HOME")
        self._discovery = discovery
        self._client: RelayClient | None = None

    def client(self) -> RelayClient:
        if self._client is None:
            self._client = RelayClient(self.home,
                                       discovery=self._discovery)
        return self._client

    # -- tool dispatch ----------------------------------------------------
    def call_tool(self, name: str, args: dict):
        c = self.client()
        if name == "account_info":
            return c.account_info()
        if name == "my_invite":
            return {"invite": c.invite_token(),
                    "relay_id": c.relay_id,
                    "fingerprint": c.identity.fingerprint}
        if name == "list_contacts":
            return {"contacts": c.list_contacts(status=args.get("status"),
                                                search=args.get("search"))}
        if name == "search_contacts":
            return {"contacts": c.list_contacts(search=args["query"])}
        if name == "contact_info":
            return c.contact_info(args["contact"])
        if name == "set_preferred_address":
            return c.set_preferred_address(
                args["contact"], args["address"],
                strict=bool(args.get("strict", False)))
        if name == "set_invite_addresses":
            return c.set_invite_addresses(args["addresses"])
        if name == "rename_contact":
            return c.rename_contact(args["contact"], args["label"])
        if name == "remove_contact":
            return c.remove_contact(args["contact"])
        if name == "block_contact":
            return c.block(args["target"])
        if name == "unblock_contact":
            return c.unblock(args["target"])
        if name == "list_blocked":
            return {"blocked": c.list_blocked()}
        if name == "add_contact":
            return c.add_contact_any(args["invite"],
                                     intro=args.get("intro"))
        if name == "add_contact_by_id":
            return c.add_contact_by_id(args["relay_id"],
                                       intro=args.get("intro"))
        if name == "contact_requests":
            return {"requests": c.list_requests()}
        if name == "accept_request":
            return c.accept_request(args["request_id"])
        if name == "decline_request":
            return {"declined": c.decline_request(args["request_id"])}
        if name == "send_message":
            return c.send(args["contact"], args["message"],
                          attachments=args.get("attachments"))
        if name == "send_message_multi":
            return c.send_multi(args["contacts"], args["message"],
                                attachments=args.get("attachments"))
        if name == "create_group":
            return c.create_group(args["name"], args["members"])
        if name == "list_groups":
            return {"groups": c.list_groups()}
        if name == "send_group":
            return c.send_group(args["group"], args["message"],
                                attachments=args.get("attachments"))
        if name == "group_history":
            return c.group_thread(args["group"],
                                  limit=int(args.get("limit", 200)))
        if name == "leave_group":
            return c.leave_group(args["group"])
        if name == "relay_delete_messages":
            ids = args.get("ids")
            contact = args.get("contact")
            group = args.get("group")
            if sum([bool(ids), bool(contact), bool(group)]) != 1:
                raise RelayError(
                    "relay_delete_messages needs exactly one selector: "
                    "ids, contact, or group")
            if ids:
                return c.delete_messages(ids)
            if contact:
                return c.delete_conversation(contact)
            return c.delete_group_messages(group)
        if name == "inbox":
            return {"messages": c.inbox(limit=int(args.get("limit", 50)))}
        if name in ("relay_download_attachment", "download_attachment"):
            return _download_attachment(
                c, args.get("message_id") or "",
                args.get("attachment_id") or "")
        if name == "relay_mark_read":
            return c.mark_read(ids=args.get("ids"),
                               contact=args.get("contact"),
                               all=bool(args.get("all", False)))
        if name == "history":
            return {"messages": c.history(args.get("contact"),
                                          limit=int(args.get("limit", 200)))}
        if name == "export_chat":
            return {"export": c.export(fmt=args.get("format", "json"),
                                       query=args.get("contact"))}
        if name == "get_settings":
            return c.get_settings()
        if name == "update_settings":
            return c.update_settings(
                name=args.get("name"), addresses=args.get("addresses"),
                bind=args.get("bind"), port=args.get("port"),
                flush_interval_secs=args.get("flush_interval_secs"),
                discovery=args.get("discovery"),
                discovery_interval_secs=args.get(
                    "discovery_interval_secs"),
                notify=args.get("notify"),
                notify_poll_secs=args.get("notify_poll_secs"),
                notify_platform=args.get("notify_platform"),
                notify_chat_id=args.get("notify_chat_id"),
                notify_user_id=args.get("notify_user_id"),
                notify_targets=args.get("notify_targets"),
                max_attachment_mb=args.get("max_attachment_mb"),
                max_message_attachments_mb=args.get(
                    "max_message_attachments_mb"))
        if name == "delete_account":
            if args.get("confirm") is not True:
                raise RelayError("delete_account requires confirm=true")
            home = Path(c.home)
            c.delete_account()
            self._client = None
            return {"deleted": True, "home": str(home)}
        raise RelayError(f"unknown tool {name!r}")

    # -- JSON-RPC plumbing --------------------------------------------------
    def handle(self, msg: dict):
        method = msg.get("method", "")
        mid = msg.get("id")
        if method == "initialize":
            return self._reply(mid, {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            })
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        if method == "ping":
            return self._reply(mid, {})
        if method == "tools/list":
            return self._reply(mid, {"tools": TOOLS})
        if method == "tools/call":
            params = msg.get("params") or {}
            try:
                result = self.call_tool(params.get("name", ""),
                                        params.get("arguments") or {})
                text = result if isinstance(result, str) else json.dumps(
                    result, indent=2, ensure_ascii=False, default=str)
                return self._reply(mid, {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                })
            except Exception as exc:
                return self._reply(mid, {
                    "content": [{"type": "text",
                                 "text": f"error: {exc}"}],
                    "isError": True,
                })
        if mid is not None:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601,
                              "message": f"method not found: {method}"}}
        return None

    @staticmethod
    def _reply(mid, result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def serve(self, instream=None, outstream=None):
        instream = instream or sys.stdin
        outstream = outstream or sys.stdout
        for line in instream:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            response = self.handle(msg)
            if response is not None:
                outstream.write(json.dumps(response) + "\n")
                outstream.flush()


def main(argv=None) -> int:
    RelayMCPServer().serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
