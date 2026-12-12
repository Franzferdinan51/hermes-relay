"""Resolve this profile's local Hermes sessions for keyed injection.

Why this exists: ``PluginContext.inject_message`` called *keyless*
from a plugin thread is routed by the gateway's keyless resolver
(``gateway/plugin_keyless_inject.py``) to the profile's one attached
local session **launched by the classic CLI** (frozen policy source
``cli``) — and refused otherwise. Desktop-app local chats register
as local sessions too, but not as classic-CLI ones, so for a
desktop-only user every keyless notification is refused ("no classic
CLI session is attached in its profile") even while the app sits
open. The *keyed* path (``gateway/run_plugin_injection.py``) has no
such restriction: a local session is admissible when the plugin
profile's own session authority holds it live under the given key.
So the local notify target falls back to naming a key.

**Where the key comes from.** The gateway's own session routing
index — the store ``gateway/session.py``'s SessionStore maintains
(``gateway/session_persistence.py``: "state.db gateway_routing
primary, sessions.json legacy mirror"):

- primary: ``<hermes home>/state.db``, table
  ``gateway_routing(session_key, entry_json, updated_at)`` — the
  entry JSON carries ``origin: {platform, chat_id, profile, …}``;
- fallback: ``<hermes home>/sessions/sessions.json``, the same
  index as a JSON mirror (it can lag the DB; the DB wins whenever
  it has rows for us).

A desktop chat's key looks like
``agent:main:local:dm:20260822_145112_2fdc33`` (chat_id is a
date_time_hex stamp; other local clients use ``local-<hash>``).
Candidates are this profile's local entries only — matched by the
entry's origin profile and the key's ``agent:<namespace>:``
prefix — most recently updated first. A stored key is only a
*hint*: the host still decides liveness at dispatch, and a refused
key just moves the caller to the next candidate.

Everything here is read-only and best-effort: no Hermes import is
required, any failure (no store, locked DB, malformed rows) yields
an empty or partial list, and this module never raises into the
notify watcher.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)


def _profile_rules(profile: str | None):
    """(key prefixes, accepted origin.profile values) for *profile*.

    Mirrors gateway/session.py's namespace rule: default profile →
    ``agent:main``, a profile literally named ``main`` →
    ``agent:main~``, any other named profile → ``agent:<name>``.
    ``custom`` (a home outside the profiles tree) has no derivable
    namespace, so it accepts any local entry in its own home's
    store — that store is home-scoped already."""
    name = (profile or "").strip()
    if name in ("", "default"):
        return ("agent:main:",), {None, "", "default"}
    if name == "custom":
        return (), {"custom", None, ""}
    if name == "main":
        return ("agent:main~:",), {"main"}
    return (f"agent:{name}:",), {name}


def _matches(session_key: str, origin: dict, prefixes, profiles) -> bool:
    if not isinstance(origin, dict):
        return False
    if (origin.get("platform") or "") != "local":
        return False
    if prefixes and not session_key.startswith(prefixes):
        return False
    origin_profile = origin.get("profile")
    if origin_profile is not None and not isinstance(origin_profile, str):
        origin_profile = str(origin_profile)
    return origin_profile in profiles


def _from_state_db(home: Path, prefixes, profiles) -> list[str]:
    """Newest-first local session keys from the gateway_routing
    table — the primary copy of the routing index."""
    db_path = home / "state.db"
    if not db_path.is_file():
        return []
    try:
        conn = sqlite3.connect(
            f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        try:
            rows = conn.execute(
                "SELECT session_key, entry_json FROM gateway_routing"
                " ORDER BY updated_at DESC").fetchall()
        finally:
            conn.close()
    except Exception as exc:
        logger.debug("relay notify: gateway_routing read failed: %s",
                     exc)
        return []
    keys: list[str] = []
    for session_key, entry_json in rows:
        try:
            entry = json.loads(entry_json)
        except (TypeError, ValueError):
            continue
        if not isinstance(entry, dict):
            continue
        key = entry.get("session_key") or session_key
        if isinstance(key, str) and _matches(
                key, entry.get("origin") or {}, prefixes, profiles):
            keys.append(key)
    return keys


def _from_sessions_json(home: Path, prefixes, profiles) -> list[str]:
    """Newest-first local session keys from the legacy JSON mirror
    of the routing index (used when the DB has nothing for us)."""
    path = home / "sessions" / "sessions.json"
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    rows = []
    for key, entry in data.items():
        if not isinstance(entry, dict):
            continue
        origin = entry.get("origin") or {}
        if _matches(str(key), origin, prefixes, profiles):
            rows.append((str(entry.get("updated_at") or ""), str(key)))
    rows.sort(key=lambda row: row[0], reverse=True)
    return [key for _, key in rows]


def local_session_candidates(home, profile: str | None = None) -> list[str]:
    """This profile's local session keys, most recently active
    first, read from the gateway's own session store under *home*
    (the plugin profile's Hermes home). Empty when there is no
    store or no local session — the caller stays silent then."""
    try:
        home = Path(home)
    except Exception:
        return []
    prefixes, profiles = _profile_rules(profile)
    keys = _from_state_db(home, prefixes, profiles)
    if not keys:
        keys = _from_sessions_json(home, prefixes, profiles)
    seen: set[str] = set()
    out: list[str] = []
    for key in keys:
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out
