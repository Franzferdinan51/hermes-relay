"""Unit tests for the inbox notification watcher (hermes_plugin/notify).

The watcher polls a RelayClient inbox and injects one host turn per
new unread message via a callable standing in for
PluginContext.inject_message. These tests pin the delivery semantics:
baseline summary (no storm), once per message, read means silent,
refusals retry, state survives a reload.
"""

import json

import pytest

from hermes_plugin.notify import (
    InboxNotifier,
    format_message_notification,
    format_summary_notification,
)


def msg(mid, name="Stephano", body="hello there", unread=True):
    return {"id": mid, "peer": f"peer-{mid}", "peer_name": name,
            "direction": "in", "ts": 0.0, "status": "unread" if unread
            else "read", "body": body, "preview": body[:140],
            "unread": unread}


class FakeClient:
    def __init__(self, messages=(), settings=None):
        self.messages = list(messages)
        self._settings = {"notify": "on", "notify_poll_secs": 30}
        if settings:
            self._settings.update(settings)

    def get_settings(self):
        return dict(self._settings)

    def inbox_view(self, limit=200):
        return list(self.messages)


class Injector:
    """Stands in for the per-target host injection: inject(text,
    target) -> bool. Records texts in .calls and the target of each
    call in .targets."""

    def __init__(self, results=()):
        self.calls = []
        self.targets = []
        self._results = list(results)

    def __call__(self, text, target=None):
        self.calls.append(text)
        self.targets.append(target)
        if self._results:
            result = self._results.pop(0)
            if isinstance(result, Exception):
                raise result
            return result
        return True


@pytest.fixture()
def state_path(tmp_path):
    return tmp_path / "notify-state.json"


def make_notifier(client, injector, state_path):
    return InboxNotifier(lambda: client, injector,
                         state_path=state_path, poll_secs=10)


def test_baseline_summarizes_preexisting_unread_once(state_path):
    client = FakeClient([msg("m1"), msg("m2", body="second")])
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 1
    assert len(injector.calls) == 1
    assert "2 unread relay messages" in injector.calls[0]
    assert "Stephano" in injector.calls[0]
    # No repeats on later polls, even though both stay unread.
    assert n.poll_once() == 0
    assert len(injector.calls) == 1


def test_baseline_with_nothing_unread_is_silent(state_path):
    client = FakeClient([msg("m1", unread=False)])
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 0
    assert injector.calls == []


def test_new_message_after_baseline_fires_once_with_content(state_path):
    client = FakeClient()
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 0  # baseline (empty)
    client.messages.append(msg("m1", body="the eagle has landed"))
    assert n.poll_once() == 1
    assert len(injector.calls) == 1
    assert "Stephano" in injector.calls[0]
    assert "the eagle has landed" in injector.calls[0]
    assert n.poll_once() == 0  # never twice for the same message
    assert len(injector.calls) == 1


def test_second_message_fires_again(state_path):
    client = FakeClient()
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    n.poll_once()
    client.messages.append(msg("m1", body="one"))
    assert n.poll_once() == 1
    client.messages.insert(0, msg("m2", body="two"))
    assert n.poll_once() == 1
    assert "two" in injector.calls[1]


def test_burst_notifies_oldest_first(state_path):
    client = FakeClient()
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    n.poll_once()
    # inbox_view order is newest-first.
    client.messages.extend([msg("m2", body="newer"), msg("m1", body="older")])
    assert n.poll_once() == 2
    assert "older" in injector.calls[0]
    assert "newer" in injector.calls[1]


def test_read_message_never_notified(state_path):
    client = FakeClient()
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    n.poll_once()
    client.messages.append(msg("m1", unread=False))
    assert n.poll_once() == 0
    assert injector.calls == []


def test_refused_injection_retries_next_poll(state_path):
    client = FakeClient()
    injector = Injector(results=[False, True])
    n = make_notifier(client, injector, state_path)
    n.poll_once()  # baseline (empty)
    client.messages.append(msg("m1"))
    assert n.poll_once() == 0  # host refused — not marked notified
    assert n.poll_once() == 1  # retried, accepted
    assert len(injector.calls) == 2
    assert n.poll_once() == 0


def test_raising_injection_is_contained(state_path):
    client = FakeClient()
    injector = Injector(results=[RuntimeError("host exploded"), True])
    n = make_notifier(client, injector, state_path)
    n.poll_once()
    client.messages.append(msg("m1"))
    assert n.poll_once() == 0  # no crash out of poll_once
    assert n.poll_once() == 1


def test_baseline_summary_refusal_leaves_state_untouched(state_path):
    client = FakeClient([msg("m1")])
    injector = Injector(results=[False, True])
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 0
    assert not state_path.exists() or \
        not json.loads(state_path.read_text()).get("baselined")
    assert n.poll_once() == 1  # summary retried and accepted


def test_state_survives_a_fresh_notifier(state_path):
    client = FakeClient()
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    n.poll_once()
    client.messages.append(msg("m1"))
    assert n.poll_once() == 1
    # A plugin reload builds a new notifier over the same state file:
    # the still-unread message must NOT be notified again.
    injector2 = Injector()
    n2 = make_notifier(client, injector2, state_path)
    assert n2.poll_once() == 0
    assert injector2.calls == []


def test_notify_off_setting_disables_polling(state_path):
    client = FakeClient([msg("m1")], settings={"notify": "off"})
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 0
    assert injector.calls == []


def test_broken_client_is_contained(state_path):
    def factory():
        raise RuntimeError("no account")
    injector = Injector()
    n = InboxNotifier(factory, injector, state_path=state_path,
                      poll_secs=10)
    assert n.poll_once() == 0
    assert injector.calls == []


def test_formatters_carry_sender_and_body_and_truncate():
    text = format_message_notification(msg("m1", body="x" * 1000))
    assert "Stephano" in text
    assert "…" in text and len(text) < 700
    summary = format_summary_notification([msg("m1"), msg("m2")])
    assert "2 unread relay messages" in summary
