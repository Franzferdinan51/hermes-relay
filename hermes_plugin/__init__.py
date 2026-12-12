"""hermes-relay plugin for Hermes Agent.

Registers the relay messaging tools (so the user can say "tell John Doe
that …" in chat and Hermes sends it, agent to agent) plus a `/relay`
slash command for quick status. Registration stays import-light and
network-free, per Hermes plugin conventions — the core library is only
imported when a tool actually runs.

The desktop half (sidebar page) lives in ``desktop/plugin.js`` and talks
to ``dashboard/plugin_api.py`` in this package.
"""

from __future__ import annotations

import logging

__all__ = ["register"]

logger = logging.getLogger(__name__)

TOOLSET = "hermes-relay"


def _relay_command(*args, **kwargs):
    """`/relay` slash command: status at a glance, plus subcommands.

    Accepts whatever argument shape the host passes (a raw string, or an
    args list) and always answers with text.
    """
    text = ""
    for candidate in args:
        if isinstance(candidate, str):
            text = candidate
            break
        if isinstance(candidate, (list, tuple)):
            text = " ".join(str(x) for x in candidate)
            break
    text = (text or kwargs.get("args") or "").strip()

    from . import tools

    if not text or text == "status":
        info = tools.account_info({})
        if info.startswith("error:"):
            return info
        import json
        data = json.loads(info)
        return (f"hermes-relay — {data['name']} ({data['fingerprint']})\n"
                f"advertising: {', '.join(data['addresses']) or '—'}\n"
                f"contacts: {data['contacts']} · requests waiting: "
                f"{data['pending_in']} · unread: {data['unread']} · "
                f"blocked: {data['blocked']}\n"
                f"subcommands: /relay inbox · /relay invite · "
                f"/relay requests · /relay contacts")
    if text == "inbox":
        out = tools.inbox({})
        if out.startswith("error:"):
            return out
        import json
        messages = json.loads(out)["messages"]
        if not messages:
            return "relay inbox is empty"
        return "\n".join(f"{m['peer_name']}: {m['body']}" for m in messages)
    if text == "invite":
        return tools.my_invite({})
    if text == "requests":
        return tools.contact_requests({})
    if text == "contacts":
        return tools.list_contacts({})
    return ("usage: /relay [status|inbox|invite|requests|contacts] — "
            "or just ask me to message one of your contacts")


def register(ctx) -> None:
    """Wire schemas to handlers and register the /relay command."""
    from . import schemas, tools

    for schema in schemas.ALL:
        ctx.register_tool(
            name=schema["name"],
            toolset=TOOLSET,
            schema=schema,
            handler=tools.HANDLERS[schema["name"]],
            description=schema["description"],
        )
    ctx.register_command(
        "relay", _relay_command,
        description="hermes-relay status and quick views "
                    "(agent-to-agent messaging)",
        args_hint="[status|inbox|invite|requests|contacts]")
