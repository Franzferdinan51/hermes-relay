"""Local-target delivery: keyless first, keyed fallback by key.

The fake host mirrors the real gateway's split behavior
(gateway/plugin_keyless_inject.py vs run_plugin_injection.py):
keyless injects are refused unless a classic CLI session is
"attached", while a keyed inject is accepted for any live local
session of the profile — including desktop-app chats, which are
never keyless-eligible. The resolver is stubbed with a candidate
list, newest first, exactly as local_sessions returns it.
"""

from hermes_plugin import _make_inject

KEY_NEW = "agent:main:local:dm:20260822_145112_2fdc33"
KEY_OLD = "agent:main:local:dm:local-aaaa"
LOCAL = {"type": "local"}


class FakeHost:
    """inject_message with gateway-faithful acceptance rules."""

    def __init__(self, *, keyless_ok=False, live_keys=()):
        self.keyless_ok = keyless_ok
        self.live_keys = set(live_keys)
        self.calls = []  # (session_key or None, origin or None)

    def inject_message(self, content, role="user", session_key=None,
                       origin=None):
        self.calls.append((session_key, origin))
        if origin is not None:
            return True
        if session_key is None:
            return self.keyless_ok
        return session_key in self.live_keys


def _inject_for(host, candidates):
    return _make_inject(host, local_candidates=lambda: list(candidates))


def test_keyless_refused_falls_back_to_latest_local_session():
    host = FakeHost(live_keys={KEY_NEW, KEY_OLD})
    inject = _inject_for(host, [KEY_NEW, KEY_OLD])
    assert inject("hello", LOCAL) is True
    # keyless attempted first, then the newest candidate — which the
    # host accepts, so the older one is never tried.
    assert host.calls == [(None, None), (KEY_NEW, None)]


def test_keyless_accepted_needs_no_resolution():
    host = FakeHost(keyless_ok=True)
    resolved = []
    inject = _make_inject(
        host, local_candidates=lambda: resolved.append(1) or [KEY_NEW])
    assert inject("hello", LOCAL) is True
    assert host.calls == [(None, None)]
    assert resolved == [], "keyless success must not touch the store"


def test_newest_local_session_wins_even_if_a_previous_key_still_accepts():
    host = FakeHost(live_keys={KEY_OLD})
    candidates = [KEY_OLD]
    inject = _inject_for(host, candidates)
    assert inject("one", LOCAL) is True
    # The gateway can still accept scheduling for an old route even
    # after a newer local session becomes the intended destination.
    host.live_keys.add(KEY_NEW)
    candidates.insert(0, KEY_NEW)
    host.calls.clear()
    assert inject("two", LOCAL) is True
    assert host.calls == [(None, None), (KEY_NEW, None)]


def test_no_local_session_stays_silent():
    host = FakeHost(live_keys=set())
    inject = _inject_for(host, [])
    assert inject("hello", LOCAL) is False
    assert host.calls == [(None, None)]  # keyless only; nothing invented


def test_stored_but_dead_keys_all_refused():
    host = FakeHost(live_keys=set())
    inject = _inject_for(host, [KEY_NEW, KEY_OLD])
    assert inject("hello", LOCAL) is False
    assert host.calls == [(None, None), (KEY_NEW, None), (KEY_OLD, None)]


def test_chat_target_untouched_by_local_fallback():
    host = FakeHost()
    inject = _inject_for(host, [KEY_NEW])
    target = {"type": "chat", "platform": "telegram", "chat_id": "777"}
    assert inject("hello", target) is True
    assert len(host.calls) == 1
    session_key, origin = host.calls[0]
    assert session_key is None
    assert origin == {"platform": "telegram", "chat_id": "777",
                      "chat_type": "dm"}
