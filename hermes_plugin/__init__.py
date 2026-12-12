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


_NOTIFIER = None


def _make_inject(ctx):
    """Build the host-injection callable for the notify watcher.

    Uses PluginContext.inject_message — the host's plugin-triggered
    turn API — once per notify target: keyless for the local target
    (the host routes it to the profile's open local session), with an
    origin dict for chat targets. A chat target without a chat_id
    resolves the platform's Hermes home channel at send time (see
    home_channel.py); no resolvable home means the injection reports
    refusal and the watcher retries at poll cadence. Returns None
    when this host has no inject_message (older Hermes), so the
    watcher simply never starts."""
    inject_message = getattr(ctx, "inject_message", None)
    if inject_message is None:
        logger.warning(
            "hermes-relay: this Hermes has no PluginContext."
            "inject_message; inbox notifications are unavailable")
        return None

    from .home_channel import resolve_home_channel

    def inject(text: str, target: dict) -> bool:
        try:
            if (target or {}).get("type") == "chat":
                platform = (target.get("platform") or "").strip()
                if not platform:
                    return False
                chat_id = (target.get("chat_id") or "").strip()
                user_id = (target.get("user_id") or "").strip()
                if not chat_id:
                    home = resolve_home_channel(platform)
                    if not home or not home.get("chat_id"):
                        return False  # no home channel saved (yet)
                    chat_id = home["chat_id"]
                    user_id = user_id or home.get("user_id", "")
                origin = {"platform": platform, "chat_id": chat_id,
                          "chat_type": "dm"}
                if user_id:
                    origin["user_id"] = user_id
                return bool(inject_message(text, origin=origin))
            return bool(inject_message(text))
        except Exception as exc:
            logger.debug("hermes-relay notify inject failed: %s", exc)
            return False

    return inject


def _start_notifier(ctx, tools) -> None:
    """Start the inbox notification watcher (see notify.py).

    Best-effort by design: no account yet, notifications off, or a
    host without inject_message all leave the plugin fully working —
    just without arrival notifications."""
    global _NOTIFIER
    if _NOTIFIER is not None:
        _NOTIFIER.stop()
        _NOTIFIER = None
    try:
        client = tools._client()
    except Exception as exc:
        logger.info("hermes-relay: notify watcher not started (%s)", exc)
        return
    try:
        settings = client.get_settings()
    except Exception as exc:
        logger.info("hermes-relay: notify watcher not started (%s)", exc)
        return
    if settings.get("notify", "on") != "on":
        logger.info("hermes-relay: inbox notifications are off "
                    "(relay setting notify=off)")
        return
    inject = _make_inject(ctx)
    if inject is None:
        return
    from pathlib import Path

    from .notify import InboxNotifier

    notifier = InboxNotifier(
        tools._client, inject,
        state_path=Path(client.home) / "notify-state.json",
        poll_secs=int(settings.get("notify_poll_secs", 30)))
    notifier.start()
    _NOTIFIER = notifier
    on_unload = getattr(ctx, "on_unload", None)
    if callable(on_unload):
        try:
            on_unload(notifier.stop)
        except Exception:
            pass
    logger.info("hermes-relay: inbox notification watcher running "
                "(poll %ss)", notifier._poll_secs)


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
    _start_notifier(ctx, tools)
