"""Resolver tests: local session keys from a stubbed gateway store.

The stub store mirrors the real one (gateway/session_persistence.py:
state.db ``gateway_routing`` primary, sessions/sessions.json legacy
mirror): a state.db whose gateway_routing rows carry SessionEntry
JSON, plus the JSON mirror for the fallback cases. No Hermes needed.
"""

import json
import sqlite3

from hermes_plugin.local_sessions import local_session_candidates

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
