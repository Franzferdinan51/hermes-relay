"""Resolve a messaging platform's home channel from Hermes.

A notify target may name a platform (e.g. ``telegram``) without a
chat_id. The notification should then land in the chat the user
already told Hermes is home — the channel ``/sethome`` saves in the
profile config as ``platforms.<platform>.home_channel``. Two routes,
mirroring Hermes' own cron delivery:

1. **Loaded** — the gateway config object in this process:
   ``gateway.config.load_gateway_config().get_home_channel(
   Platform(platform))`` returns a HomeChannel with
   chat_id/thread_id/user_id.
2. **Disk fallback** — the platform isn't loaded here, so read the
   saved config block directly, the way
   ``cron/scheduler_delivery_unloaded.py`` does:
   ``hermes_cli.left_core_migration.homes._merged_platform_block(
   get_hermes_home(), platform)["home_channel"]["chat_id"]``.

Everything is best-effort and lazily imported: outside Hermes (or
with no home channel saved) this returns None, and the caller treats
the injection as refused — the notify watcher retries quietly at
poll cadence. This module must never raise into the watcher.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def _platform_arg(name: str):
    """The Platform enum value for *name*, or the raw string when the
    enum can't be built (unknown platform, older Hermes)."""
    import importlib

    for modname in ("gateway.config", "gateway.session"):
        try:
            module = importlib.import_module(modname)
        except Exception:
            continue
        cls = getattr(module, "Platform", None)
        if cls is None:
            continue
        try:
            return cls(name)
        except Exception:
            return name
    return name


def _from_loaded_config(platform: str) -> dict | None:
    try:
        from gateway.config import load_gateway_config
        config = load_gateway_config()
        home = config.get_home_channel(_platform_arg(platform))
    except Exception as exc:
        logger.debug("relay notify: loaded home-channel lookup for "
                     "%s failed: %s", platform, exc)
        return None
    if home is None:
        return None
    chat_id = str(getattr(home, "chat_id", "") or "").strip()
    if not chat_id:
        return None
    out = {"chat_id": chat_id}
    for attr in ("user_id", "thread_id"):
        value = getattr(home, attr, None)
        if value:
            out[attr] = str(value)
    return out


def _hermes_home():
    import importlib
    from pathlib import Path

    for modname, attr in (("hermes_cli.config", "get_hermes_home"),
                          ("hermes_constants", "get_hermes_home"),
                          ("hermes_constants", "get_default_hermes_root")):
        try:
            module = importlib.import_module(modname)
            fn = getattr(module, attr, None)
            if callable(fn):
                return fn()
        except Exception:
            continue
    return Path.home() / ".hermes"


def _from_saved_config(platform: str) -> dict | None:
    try:
        from hermes_cli.left_core_migration.homes import (
            _merged_platform_block)
        block = _merged_platform_block(_hermes_home(), platform) or {}
        home = block.get("home_channel") or {}
    except Exception as exc:
        logger.debug("relay notify: saved home-channel lookup for "
                     "%s failed: %s", platform, exc)
        return None
    chat_id = str(home.get("chat_id") or "").strip()
    if not chat_id:
        return None
    out = {"chat_id": chat_id}
    for attr in ("user_id", "thread_id"):
        if home.get(attr):
            out[attr] = str(home[attr])
    return out


def resolve_home_channel(platform: str) -> dict | None:
    """The saved home channel for *platform* as
    ``{"chat_id": ..., "user_id": ...?, "thread_id": ...?}``, or
    None when Hermes has none (or isn't importable here)."""
    platform = (platform or "").strip().lower()
    if not platform:
        return None
    loaded = _from_loaded_config(platform)
    if loaded and loaded.get("user_id"):
        return loaded
    saved = _from_saved_config(platform)
    if loaded is None:
        return saved
    # Environment overrides can replace the loaded home with a chat ID
    # and omit the user ID that gateway authorization needs. Recover
    # that identity only for the same saved destination.
    if saved and saved.get("user_id") \
            and loaded["chat_id"] == saved["chat_id"] \
            and loaded.get("thread_id") == saved.get("thread_id"):
        return {**loaded, "user_id": saved["user_id"]}
    return loaded
