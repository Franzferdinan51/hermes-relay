"""Resolver tests: local session keys from a stubbed gateway store.

The stub store mirrors the real one (gateway/session_persistence.py:
state.db ``gateway_routing`` primary, sessions/sessions.json legacy
mirror): a state.db whose gateway_routing rows carry SessionEntry
JSON, plus the JSON mirror for the fallback cases. No Hermes needed.
"""

import json
import sqlite3

from hermes_plugin.local_sessions import (chat_session_exists,
                                          local_session_candidates)

DESKTOP_KEY = "agent:main:local:dm:20260822_145112_2fdc33"
CLI_KEY = "agent:main:local:dm:local-aaaa"
TELEGRAM_KEY = "agent:main:telegram:dm:424242"
OTHER_PROFILE_KEY = "agent:ops:local:dm:local-bbbb"


def _entry(key, platform="local", profile=None, chat_id="x"):
    origin = {"platform": platform, "chat_id": chat_id,
              "chat_type": "dm", "user_id": "uid:501"}
    if profile is not None:
        origin["profile"] = profile
    return {"session_key": key, "session_id": key.rsplit(":", 1)[-1],
            "origin": origin}


def _write_db(home, rows):
    """rows: (session_key, entry dict, updated_at epoch)."""
    conn = sqlite3.connect(home / "state.db")
    conn.execute(
        "CREATE TABLE gateway_routing (scope TEXT NOT NULL DEFAULT '',"
        " session_key TEXT NOT NULL, entry_json TEXT NOT NULL,"
        " updated_at REAL NOT NULL,"
        " PRIMARY KEY (scope, session_key))")
    for key, entry, updated in rows:
        conn.execute(
            "INSERT INTO gateway_routing VALUES (?, ?, ?, ?)",
            (str(home / "sessions"), key, json.dumps(entry), updated))
    conn.commit()
    conn.close()


def _write_json(home, entries):
    """entries: session_key -> entry dict with updated_at ISO text."""
    sessions = home / "sessions"
    sessions.mkdir(parents=True, exist_ok=True)
    (sessions / "sessions.json").write_text(json.dumps(entries))


def test_db_newest_local_first_and_filtered(tmp_path):
    _write_db(tmp_path, [
        (CLI_KEY, _entry(CLI_KEY, chat_id="local-aaaa"), 100.0),
        (TELEGRAM_KEY, _entry(TELEGRAM_KEY, platform="telegram",
                              chat_id="424242"), 300.0),
        (OTHER_PROFILE_KEY, _entry(OTHER_PROFILE_KEY, profile="ops",
                                   chat_id="local-bbbb"), 400.0),
        (DESKTOP_KEY, _entry(DESKTOP_KEY,
                             chat_id="20260822_145112_2fdc33"), 200.0),
    ])
    assert local_session_candidates(tmp_path, "default") == [
        DESKTOP_KEY, CLI_KEY]


def test_named_profile_gets_its_own_sessions(tmp_path):
    _write_db(tmp_path, [
        (DESKTOP_KEY, _entry(DESKTOP_KEY,
                             chat_id="20260822_145112_2fdc33"), 200.0),
        (OTHER_PROFILE_KEY, _entry(OTHER_PROFILE_KEY, profile="ops",
                                   chat_id="local-bbbb"), 100.0),
    ])
    assert local_session_candidates(tmp_path, "ops") == [
        OTHER_PROFILE_KEY]


def test_json_mirror_used_when_no_db(tmp_path):
    entries = {
        CLI_KEY: {**_entry(CLI_KEY, chat_id="local-aaaa"),
                  "updated_at": "2026-12-10T10:00:00"},
        DESKTOP_KEY: {**_entry(DESKTOP_KEY,
                                chat_id="20260822_145112_2fdc33"),
                      "updated_at": "2026-12-12T13:19:41"},
        TELEGRAM_KEY: {**_entry(TELEGRAM_KEY, platform="telegram",
                                chat_id="424242"),
                       "updated_at": "2026-12-12T14:00:00"},
    }
    _write_json(tmp_path, entries)
    assert local_session_candidates(tmp_path, "default") == [
        DESKTOP_KEY, CLI_KEY]


def test_json_fallback_when_db_has_no_local_rows(tmp_path):
    _write_db(tmp_path, [
        (TELEGRAM_KEY, _entry(TELEGRAM_KEY, platform="telegram",
                              chat_id="424242"), 300.0),
    ])
    _write_json(tmp_path, {
        DESKTOP_KEY: {**_entry(DESKTOP_KEY,
                                chat_id="20260822_145112_2fdc33"),
                      "updated_at": "2026-12-12T13:19:41"},
    })
    assert local_session_candidates(tmp_path, "default") == [DESKTOP_KEY]


def test_no_store_no_sessions(tmp_path):
    assert local_session_candidates(tmp_path, "default") == []
    assert local_session_candidates(tmp_path / "missing", "default") == []


def test_unreadable_db_falls_back_to_json(tmp_path):
    (tmp_path / "state.db").write_bytes(b"not a database")
    _write_json(tmp_path, {
        DESKTOP_KEY: {**_entry(DESKTOP_KEY,
                                chat_id="20260822_145112_2fdc33"),
                      "updated_at": "2026-12-12T13:19:41"},
    })
    assert local_session_candidates(tmp_path, "default") == [DESKTOP_KEY]


# ------------------------------------------------------------------
# chat_session_exists: the notify watcher's session gate reads the
# same routing store for (platform, chat_id) pairs.
# ------------------------------------------------------------------

def _chat_entry(platform, chat_id, profile=None):
    origin = {"platform": platform, "chat_id": chat_id}
    if profile is not None:
        origin["profile"] = profile
    return {"session_key": None, "origin": origin}


def _write_routing_db(home, rows):
    import sqlite3
    conn = sqlite3.connect(home / "state.db")
    conn.execute("CREATE TABLE gateway_routing (session_key TEXT,"
                 " entry_json TEXT, updated_at REAL)")
    for key, entry, ts in rows:
        entry = dict(entry)
        entry["session_key"] = key
        conn.execute("INSERT INTO gateway_routing VALUES (?, ?, ?)",
                     (key, json.dumps(entry), ts))
    conn.commit()
    conn.close()


def test_chat_session_exists_in_db(tmp_path):
    _write_routing_db(tmp_path, [
        ("agent:main:telegram:dm:1712710057",
         _chat_entry("telegram", "1712710057"), 2.0),
        ("agent:main:local:dm:20260822_145112_2fdc33",
         _chat_entry("local", "20260822_145112_2fdc33"), 1.0),
    ])
    assert chat_session_exists(tmp_path, "default", "telegram",
                               "1712710057") is True
    assert chat_session_exists(tmp_path, "default", "telegram",
                               "999") is False
    assert chat_session_exists(tmp_path, "default", "whatsapp",
                               "1712710057") is False


def test_chat_session_exists_json_fallback(tmp_path):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    (sessions / "sessions.json").write_text(json.dumps({
        "agent:main:telegram:dm:42": {
            "origin": {"platform": "telegram", "chat_id": "42"},
            "updated_at": "2026-12-01T00:00:00",
        },
    }))
    assert chat_session_exists(tmp_path, None, "telegram", "42") is True
    assert chat_session_exists(tmp_path, None, "telegram", "43") is False


def test_chat_session_exists_no_store(tmp_path):
    assert chat_session_exists(tmp_path, "default", "telegram",
                               "1") is False


STALE_KEY = "agent:main:local:dm:20200101_000000_000000"


def test_db_stale_entry_dropped(tmp_path):
    """A routing entry ~104 days older than the store's newest
    local entry is a dead session's leftover: the host can
    schedule-accept an injection for it and never route it, so it
    must not be a candidate. A 6-day-old entry still is."""
    fresh = 1_700_000_000.0
    _write_db(tmp_path, [
        (DESKTOP_KEY, _entry(DESKTOP_KEY,
                             chat_id="20260822_145112_2fdc33"), fresh),
        (STALE_KEY, _entry(STALE_KEY,
                           chat_id="20200101_000000_000000"),
         fresh - 104 * 24 * 3600),
        (CLI_KEY, _entry(CLI_KEY, chat_id="local-aaaa"),
         fresh - 6 * 24 * 3600),
    ])
    assert local_session_candidates(tmp_path, "default") == [
        DESKTOP_KEY, CLI_KEY]


def test_json_stale_entry_dropped(tmp_path):
    _write_json(tmp_path, {
        DESKTOP_KEY: {**_entry(DESKTOP_KEY,
                                chat_id="20260822_145112_2fdc33"),
                      "updated_at": "2026-12-12T13:19:41"},
        STALE_KEY: {**_entry(STALE_KEY,
                              chat_id="20200101_000000_000000"),
                    "updated_at": "2026-08-30T10:17:53"},
    })
    assert local_session_candidates(tmp_path, "default") == [DESKTOP_KEY]
