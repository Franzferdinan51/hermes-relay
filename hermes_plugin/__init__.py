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


def _make_inject(ctx, *, hermes_home=None, profile_name=None,
                 local_candidates=None):
    """Build the host-injection callable for the notify watcher.

    Uses PluginContext.inject_message — the host's plugin-triggered
    turn API — once per notify target, with an origin dict for chat
    targets. A chat target without a chat_id resolves the platform's
    Hermes home channel at send time (see home_channel.py); no
    resolvable home means the injection reports refusal and the
    watcher retries at poll cadence.

    The local target tries, in order: (1) a keyless inject — the
    host routes it to the profile's attached *classic CLI* session,
    the only kind its keyless resolver accepts; (2) the key that
    last worked; (3) this profile's local sessions resolved from
    the gateway's own session store (see local_sessions.py),
    newest first, injected by session_key. The keyed path is what
    reaches desktop-app chats: their sessions are local but not
    classic-CLI, so keyless refuses them while a keyed inject is
    admitted as long as the session is live. The winning key is
    cached; a refused cached key is dropped and resolution runs
    again. No live local session anywhere means refusal, and the
    watcher retries quietly at poll cadence. Returns None when
    this host has no inject_message (older Hermes), so the watcher
    simply never starts."""
    inject_message = getattr(ctx, "inject_message", None)
    if inject_message is None:
        logger.warning(
            "hermes-relay: this Hermes has no PluginContext."
            "inject_message; inbox notifications are unavailable")
        return None

    from .home_channel import resolve_home_channel

    if local_candidates is None:
        from .home_channel import _hermes_home
        from .local_sessions import local_session_candidates

        def local_candidates():  # noqa: F811 — the default resolver
            home = hermes_home if hermes_home is not None \
                else _hermes_home()
            profile = profile_name
            if profile is None:
                profile = getattr(ctx, "profile_name", None) or "default"
            return local_session_candidates(home, profile)

    local_key: dict[str, str | None] = {"key": None}

    def inject_local(text: str) -> bool:
        if inject_message(text):
            return True  # keyless: a classic CLI session is attached
        tried: set[str] = set()
        cached = local_key["key"]
        if cached:
            tried.add(cached)
            if inject_message(text, session_key=cached):
                return True
            local_key["key"] = None  # stale — re-resolve below
        for key in local_candidates():
            if key in tried:
                continue
            tried.add(key)
            if inject_message(text, session_key=key):
                local_key["key"] = key
                return True
        return False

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
            return inject_local(text)
        except Exception as exc:
            logger.debug("hermes-relay notify inject failed: %s", exc)
            return False

    return inject


def _make_session_check(ctx, *, hermes_home=None, profile_name=None):
    """Build the session-existence check the notify watcher uses to
    hold chat-target notifications for chats the bot has never
    served (see notify.py's session gate and local_sessions.py).
    Resolves a chat target's effective chat_id — its own, or the
    platform's Hermes home channel — then asks the gateway's own
    session store whether a committed session exists for it.
    Returns None (unknown → deliver as before) whenever the chat
    can't be resolved; never raises."""
    from .home_channel import _hermes_home, resolve_home_channel
    from .local_sessions import chat_session_exists

    def session_check(target: dict):
        try:
            platform = (target.get("platform") or "").strip()
            if not platform:
                return None
            chat_id = (target.get("chat_id") or "").strip()
            if not chat_id:
                home = resolve_home_channel(platform)
                if not home or not home.get("chat_id"):
                    return None  # no home channel saved (yet)
                chat_id = str(home["chat_id"])
            home = hermes_home if hermes_home is not None \
                else _hermes_home()
            profile = profile_name
            if profile is None:
                profile = getattr(ctx, "profile_name", None) or "default"
            return chat_session_exists(home, profile, platform, chat_id)
        except Exception as exc:
            logger.debug("hermes-relay session check failed: %s", exc)
            return None

    return session_check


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
        poll_secs=int(settings.get("notify_poll_secs", 30)),
        session_check=_make_session_check(ctx))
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


# The plugin.yaml config_schema fields and the plugin.yaml defaults for
# them. Hermes renders its native plugin settings form from that
# schema, seeded from the user's Hermes config — a store the relay
# account (and therefore the daemon, CLI, and MCP server) never reads.
# _sync_settings reconciles the two stores at plugin load so the
# account stays the single source of truth (see its docstring).
_SCHEMA_DEFAULTS = {
    "name": "",
    "addresses": "",
    "bind": "127.0.0.1",
    "port": "8799",
    "flush_interval_secs": "20",
}


def _sync_settings(ctx, tools) -> None:
    """Reconcile Hermes' plugin settings form with the relay account.

    The relay account is the single source of truth — the daemon, CLI,
    MCP server, and the desktop Relay page all read and write it. The
    Hermes-native settings form edits a separate Hermes config entry,
    so without this sync the two silently disagree (the form showed
    plugin.yaml defaults while the account held the real values).

    Contract, applied once per plugin load:
    - A form field still at its schema default is "untouched" and
      NEVER overwrites the account. (Consequence: you cannot reset a
      field to its default from the Hermes form — use the Relay page
      or `hermes-relay config` for that.)
    - A form field changed away from its default and differing from
      the account is a user edit: it is applied to the account.
    - Afterwards the account's current values are published back via
      set_config, so the form displays the account's values.

    Best-effort throughout: no account yet, or a Hermes without
    get/set_config, leaves everything working — just unsynced.
    """
    get_config = getattr(ctx, "get_config", None)
    if get_config is None:
        return
    try:
        client = tools._client()
        settings = client.get_settings()
    except Exception as exc:
        logger.info("hermes-relay: settings sync skipped (%s)", exc)
        return
    updates = {}
    for field, default in _SCHEMA_DEFAULTS.items():
        try:
            raw = get_config(field, None)
        except Exception:
            continue
        if raw is None:
            continue
        text = str(raw).strip()
        if text == default:
            continue  # untouched schema default: never clobbers
        if field == "addresses":
            value = [a.strip() for a in text.split(",") if a.strip()]
            if value != list(settings.get("addresses") or []):
                updates["addresses"] = value
        elif field in ("port", "flush_interval_secs"):
            try:
                value = int(text)
            except ValueError:
                continue
            if value != settings.get(field):
                updates[field] = value
        elif text != str(settings.get(field) or ""):
            updates[field] = text
    if updates:
        try:
            client.update_settings(**updates)
            settings = client.get_settings()
            logger.info(
                "hermes-relay: applied Hermes settings-form edits to "
                "the relay account: %s", ", ".join(sorted(updates)))
        except Exception as exc:
            logger.warning(
                "hermes-relay: could not apply Hermes settings-form "
                "edits to the relay account: %s", exc)
    set_config = getattr(ctx, "set_config", None)
    if set_config is not None:
        publish = {
            "name": str(settings.get("name") or ""),
            "addresses": ", ".join(settings.get("addresses") or []),
            "bind": str(settings.get("bind") or ""),
            "port": str(settings.get("port") or ""),
            "flush_interval_secs": str(
                settings.get("flush_interval_secs") or ""),
        }
        for key, value in publish.items():
            try:
                set_config(key, value)
            except Exception:
                pass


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
    _sync_settings(ctx, tools)
    _start_notifier(ctx, tools)
