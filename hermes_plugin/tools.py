"""Tool handlers for the hermes-relay Hermes plugin.

Every handler is a thin wrapper over hermes_relay.client.RelayClient —
the same core the CLI and MCP server use. Handlers return strings
(JSON for structured results) and never raise into the agent loop:
errors come back as ``error: ...`` text the model can relay to the user.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

_CLIENT = None
_IMPORT_ERROR = None


def _fallback_relay_client():
    """Import RelayClient from the ~/hermes-relay-src checkout.

    The editable core install from that checkout is in no env manifest,
    so an env rebuild can drop it while the checkout itself survives.
    Retry once with the checkout on sys.path before giving up.
    """
    candidates = []
    env_src = os.environ.get("HERMES_RELAY_SRC")
    if env_src:
        candidates.append(Path(env_src))
    candidates.append(Path.home() / "hermes-relay-src")
    for src in candidates:
        if not (src / "hermes_relay" / "client.py").is_file():
            continue
        for name in [n for n in sys.modules
                     if n == "hermes_relay" or n.startswith("hermes_relay.")]:
            del sys.modules[name]
        if str(src) not in sys.path:
            sys.path.insert(0, str(src))
        try:
            from hermes_relay.client import RelayClient
            return RelayClient
        except ImportError:
            continue
    return None


def _client():
    """Lazily build (and cache) the RelayClient for this process."""
    global _CLIENT, _IMPORT_ERROR
    if _CLIENT is not None:
        return _CLIENT
    if _IMPORT_ERROR is not None:
        raise RuntimeError(_IMPORT_ERROR)
    try:
        from hermes_relay.client import RelayClient
    except ImportError:
        RelayClient = _fallback_relay_client()
        if RelayClient is None:
            _IMPORT_ERROR = (
                "hermes-relay is not installed in this Python environment. "
                "Install it with: pip install hermes-relay  (or from "
                "https://github.com/Franzferdinan51/hermes-relay), then run "
                "`hermes-relay init` once to create the local account.")
            raise RuntimeError(_IMPORT_ERROR)
    home = os.environ.get("HERMES_RELAY_HOME") or \
        str(Path.home() / ".hermes-relay")
    try:
        _CLIENT = RelayClient(home)
    except FileNotFoundError:
        _IMPORT_ERROR = (
            "no hermes-relay account yet — create one from a terminal: "
            "hermes-relay init --name \"Your Name\" "
            "(add --address host:port for each address peers reach you at)")
        raise RuntimeError(_IMPORT_ERROR)
    return _CLIENT


def _run(fn) -> str:
    try:
        result = fn(_client())
        return result if isinstance(result, str) else json.dumps(
            result, indent=2, ensure_ascii=False, default=str)
    except Exception as exc:  # RelayError and friends — surface, don't crash
        return f"error: {exc}"


# -- handlers (args: dict, **kwargs) -> str ---------------------------------

def account_info(args, **kwargs):
    return _run(lambda c: c.account_info())


def my_invite(args, **kwargs):
    return _run(lambda c: {"invite": c.invite_token(),
                           "relay_id": c.relay_id,
                           "fingerprint": c.identity.fingerprint})


def add_contact(args, **kwargs):
    return _run(lambda c: c.add_contact_any(
        args.get("relay_id") or args.get("invite") or "",
        intro=args.get("intro")))


def list_contacts(args, **kwargs):
    return _run(lambda c: {"contacts": c.list_contacts(
        status=args.get("status"), search=args.get("search"))})


def contact_info(args, **kwargs):
    return _run(lambda c: c.contact_info(args["contact"]))


def set_preferred_address(args, **kwargs):
    return _run(lambda c: c.set_preferred_address(
        args["contact"], args["address"],
        strict=bool(args.get("strict", False))))


def set_invite_addresses(args, **kwargs):
    return _run(lambda c: c.set_invite_addresses(args["addresses"]))


def rename_contact(args, **kwargs):
    return _run(lambda c: c.rename_contact(args["contact"], args["label"]))


def remove_contact(args, **kwargs):
    return _run(lambda c: c.remove_contact(args["contact"]))


def block_contact(args, **kwargs):
    return _run(lambda c: c.block(args["target"]))


def unblock_contact(args, **kwargs):
    return _run(lambda c: c.unblock(args["target"]))


def contact_requests(args, **kwargs):
    return _run(lambda c: {"requests": c.list_requests()})


def accept_request(args, **kwargs):
    return _run(lambda c: c.accept_request(args["request_id"]))


def decline_request(args, **kwargs):
    return _run(lambda c: {"declined": c.decline_request(args["request_id"])})


def send_message(args, **kwargs):
    return _run(lambda c: c.send(args["contact"], args["message"],
                                 attachments=args.get("attachments")))


def inbox(args, **kwargs):
    return _run(lambda c: {"messages": c.inbox(
        limit=int(args.get("limit", 50)))})


def download_attachment(args, **kwargs):
    def _go(c):
        try:
            from .media_cache import download_attachment as _dl
        except Exception:  # pragma: no cover - direct-module shape
            from hermes_plugin.media_cache import \
                download_attachment as _dl
        return _dl(c,
                   args.get("message_id") or args.get("messageId")
                   or args.get("msg_id") or "",
                   args.get("attachment_id") or args.get("attachmentId")
                   or args.get("att_id") or "")
    return _run(_go)


def mark_read(args, **kwargs):
    return _run(lambda c: c.mark_read(
        ids=args.get("ids"), contact=args.get("contact"),
        all=bool(args.get("all", False))))


def send_message_multi(args, **kwargs):
    return _run(lambda c: c.send_multi(
        args["contacts"], args["message"],
        attachments=args.get("attachments")))


def create_group(args, **kwargs):
    return _run(lambda c: c.create_group(args["name"], args["members"]))


def list_groups(args, **kwargs):
    return _run(lambda c: {"groups": c.list_groups()})


def send_group(args, **kwargs):
    return _run(lambda c: c.send_group(
        args["group"], args["message"],
        attachments=args.get("attachments")))


def group_history(args, **kwargs):
    return _run(lambda c: c.group_thread(
        args["group"], limit=int(args.get("limit", 200))))


def leave_group(args, **kwargs):
    return _run(lambda c: c.leave_group(args["group"]))


def delete_messages(args, **kwargs):
    def _go(c):
        ids = args.get("ids")
        contact = args.get("contact")
        group = args.get("group")
        if sum([bool(ids), bool(contact), bool(group)]) != 1:
            raise ValueError(
                "relay_delete_messages needs exactly one selector: "
                "ids, contact, or group")
        if ids:
            return c.delete_messages(ids)
        if contact:
            return c.delete_conversation(contact)
        return c.delete_group_messages(group)
    return _run(_go)


def history(args, **kwargs):
    return _run(lambda c: {"messages": c.history(
        args.get("contact"), limit=int(args.get("limit", 200)))})


def export_chat(args, **kwargs):
    return _run(lambda c: c.export(fmt=args.get("format", "json"),
                                   query=args.get("contact")))


def get_settings(args, **kwargs):
    return _run(lambda c: c.get_settings())


def update_settings(args, **kwargs):
    return _run(lambda c: c.update_settings(
        name=args.get("name"), addresses=args.get("addresses"),
        bind=args.get("bind"), port=args.get("port"),
        flush_interval_secs=args.get("flush_interval_secs"),
        notify=args.get("notify"),
        notify_poll_secs=args.get("notify_poll_secs"),
        notify_platform=args.get("notify_platform"),
        notify_chat_id=args.get("notify_chat_id"),
        notify_user_id=args.get("notify_user_id"),
        notify_targets=args.get("notify_targets"),
        max_attachment_mb=args.get("max_attachment_mb"),
        max_message_attachments_mb=args.get(
            "max_message_attachments_mb")))


HANDLERS = {
    "relay_account_info": account_info,
    "relay_my_invite": my_invite,
    "relay_add_contact": add_contact,
    "relay_list_contacts": list_contacts,
    "relay_contact_info": contact_info,
    "relay_set_preferred_address": set_preferred_address,
    "relay_set_invite_addresses": set_invite_addresses,
    "relay_rename_contact": rename_contact,
    "relay_remove_contact": remove_contact,
    "relay_block_contact": block_contact,
    "relay_unblock_contact": unblock_contact,
    "relay_contact_requests": contact_requests,
    "relay_accept_request": accept_request,
    "relay_decline_request": decline_request,
    "relay_send_message": send_message,
    "relay_send_message_multi": send_message_multi,
    "relay_create_group": create_group,
    "relay_list_groups": list_groups,
    "relay_send_group": send_group,
    "relay_group_history": group_history,
    "relay_leave_group": leave_group,
    "relay_delete_messages": delete_messages,
    "relay_inbox": inbox,
    "relay_mark_read": mark_read,
    "relay_download_attachment": download_attachment,
    "relay_history": history,
    "relay_export_chat": export_chat,
    "relay_get_settings": get_settings,
    "relay_update_settings": update_settings,
}
