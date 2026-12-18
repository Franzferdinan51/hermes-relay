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

**Stale hints are worse than no hint.** The host answers a keyed
``inject_message`` with True once the turn is *scheduled*; whether
it was ever routed is only visible in the gateway's log. A routing
entry left behind by a long-dead session can schedule-accept and
then silently never route (found live 2026-12-18: a desktop
session last updated 104 days earlier accepted a notification the
watcher then recorded as delivered — the message never surfaced
anywhere and was never retried). Candidates whose newest routing
entry is more than ``_MAX_CANDIDATE_AGE_SECS`` older than the
store's newest local entry are therefore dropped: with the poison
gone, a dead session refuses honestly, the watcher marks nothing,
and the notification retries on a later poll instead of burning.
The reference point is the store's own newest entry, not the wall
clock, so a gateway that has been idle for months still resolves
its most recent session.

Everything here is read-only and best-effort: no Hermes import is
required, any failure (no store, locked DB, malformed rows) yields
an empty or partial list, and this module never raises into the
notify watcher.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# A local routing entry this much older than the store's newest
# local entry is treated as a leftover of a dead session, not a
# candidate (see the module docstring's schedule-accept hazard).
_MAX_CANDIDATE_AGE_SECS = 7 * 24 * 3600


def _epoch(value) -> float | None:
    """Best-effort epoch seconds for a stored ``updated_at``:
    epoch numbers (state.db REAL) and ISO-8601 text (sessions.json)
    both occur; anything else reads as None (unknown — the caller
    keeps such candidates, the host's own checks still apply)."""
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return float(text)
        except ValueError:
            pass
        try:
            return datetime.fromisoformat(text).timestamp()
        except ValueError:
            return None
    return None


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


def _from_state_db(home: Path, prefixes, profiles) -> list:
    """Newest-first (key, updated_epoch) pairs from the
    gateway_routing table — the primary copy of the routing
    index."""
    db_path = home / "state.db"
    if not db_path.is_file():
        return []
    try:
        conn = sqlite3.connect(
            f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        try:
            rows = conn.execute(
                "SELECT session_key, entry_json, updated_at"
                " FROM gateway_routing"
                " ORDER BY updated_at DESC").fetchall()
        finally:
            conn.close()
    except Exception as exc:
        logger.debug("relay notify: gateway_routing read failed: %s",
                     exc)
        return []
    pairs: list = []
    for session_key, entry_json, updated_at in rows:
        try:
            entry = json.loads(entry_json)
        except (TypeError, ValueError):
            continue
        if not isinstance(entry, dict):
            continue
        key = entry.get("session_key") or session_key
        if isinstance(key, str) and _matches(
                key, entry.get("origin") or {}, prefixes, profiles):
            pairs.append((key, _epoch(updated_at)))
    return pairs


def _from_sessions_json(home: Path, prefixes, profiles) -> list:
    """Newest-first (key, updated_epoch) pairs from the legacy
    JSON mirror of the routing index (used when the DB has
    nothing for us)."""
    path = home / "sessions" / "sessions.json"
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    pairs = []
    for key, entry in data.items():
        if not isinstance(entry, dict):
            continue
        origin = entry.get("origin") or {}
        if _matches(str(key), origin, prefixes, profiles):
            pairs.append((str(key), _epoch(entry.get("updated_at"))))
    pairs.sort(key=lambda pair: (
        pair[1] is not None, pair[1] or 0.0), reverse=True)
    return pairs


def local_session_candidates(home, profile: str | None = None) -> list[str]:
    """This profile's local session keys, most recently active
    first, read from the gateway's own session store under *home*
    (the plugin profile's Hermes home). Empty when there is no
    store or no local session — the caller stays silent then.

    Entries far older than the store's newest local entry are
    dropped (see ``_MAX_CANDIDATE_AGE_SECS``): they belong to
    sessions long gone, and the host can schedule-accept an
    injection for one of them without ever routing it."""
    try:
        home = Path(home)
    except Exception:
        return []
    prefixes, profiles = _profile_rules(profile)
    pairs = _from_state_db(home, prefixes, profiles)
    if not pairs:
        pairs = _from_sessions_json(home, prefixes, profiles)
    newest: dict[str, float | None] = {}
    order: list[str] = []
    for key, ts in pairs:
        if key not in newest:
            newest[key] = ts
            order.append(key)
        elif ts is not None and (newest[key] is None
                                 or ts > newest[key]):
            newest[key] = ts
    known = [ts for ts in newest.values() if ts is not None]
    if not known:
        return order
    reference = max(known)
    cutoff = reference - _MAX_CANDIDATE_AGE_SECS
    return [key for key in order
            if newest[key] is None or newest[key] >= cutoff]


def _profile_match(session_key: str, origin: dict, prefixes,
                   profiles) -> bool:
    """The profile half of _matches, for any platform: the entry
    must belong to this profile (key namespace + origin profile)."""
    if not isinstance(origin, dict):
        return False
    if prefixes and not session_key.startswith(prefixes):
        return False
    origin_profile = origin.get("profile")
    if origin_profile is not None and not isinstance(origin_profile, str):
        origin_profile = str(origin_profile)
    return origin_profile in profiles


def _routing_origins(home: Path) -> list[tuple[str, dict]]:
    """(session_key, origin) pairs from the gateway routing store,
    DB first, JSON mirror when the DB yields nothing."""
    pairs: list[tuple[str, dict]] = []
    db_path = home / "state.db"
    if db_path.is_file():
        try:
            conn = sqlite3.connect(
                f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
            try:
                rows = conn.execute(
                    "SELECT session_key, entry_json FROM"
                    " gateway_routing ORDER BY updated_at DESC"
                ).fetchall()
            finally:
                conn.close()
            for session_key, entry_json in rows:
                try:
                    entry = json.loads(entry_json)
                except (TypeError, ValueError):
                    continue
                if isinstance(entry, dict) \
                        and isinstance(entry.get("origin"), dict):
                    key = entry.get("session_key") or session_key
                    pairs.append((str(key), entry["origin"]))
        except Exception as exc:
            logger.debug("relay notify: gateway_routing read failed:"
                         " %s", exc)
            pairs = []
    if pairs:
        return pairs
    path = home / "sessions" / "sessions.json"
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    for key, entry in data.items():
        if isinstance(entry, dict) \
                and isinstance(entry.get("origin"), dict):
            pairs.append((str(key), entry["origin"]))
    return pairs


def chat_session_exists(home, profile: str | None,
                        platform: str, chat_id) -> bool:
    """True when this profile's gateway holds a committed session
    for (platform, chat_id) — the precondition for a chat notify
    target to actually receive an injection: the host can continue
    a chat, never open one (see ROADMAP: session-less chat bug).
    Read-only and best-effort; any store failure reads as False
    only when the store was readable but empty of the chat — a
    hard failure also returns False, and the caller treats False
    as "hold, don't mark notified", which is the safe direction."""
    try:
        home = Path(home)
    except Exception:
        return False
    prefixes, profiles = _profile_rules(profile)
    want_platform = (platform or "").strip().lower()
    want_chat = str(chat_id or "").strip()
    if not want_platform or not want_chat:
        return False
    for key, origin in _routing_origins(home):
        if (origin.get("platform") or "").strip().lower() \
                != want_platform:
            continue
        if str(origin.get("chat_id") or "").strip() != want_chat:
            continue
        if _profile_match(key, origin, prefixes, profiles):
            return True
    return False
