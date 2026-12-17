"""Unit tests for the inbox notification watcher (hermes_plugin/notify).

The watcher polls a RelayClient inbox and injects one host turn per
new unread message via a callable standing in for
PluginContext.inject_message. These tests pin the delivery semantics:
baseline summary (no storm), once per message, read means silent,
refusals retry, state survives a reload.
"""

import json
from pathlib import Path

import pytest

from hermes_plugin.media_cache import _media_cache_path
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


def test_bodyless_inbox_rows_are_silent_at_baseline_and_on_arrival(state_path):
    old = msg("old", body="")
    old["body"] = None  # e.g. an unread row the client can no longer open
    client = FakeClient([old])
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 0

    client.messages = [msg("new", body="new text"), msg("blank", body=" \n"), old]
    assert n.poll_once() == 1
    assert len(injector.calls) == 1
    assert "new text" in injector.calls[0]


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


PNG_BYTES = b"pngbytes"
ATT = {"id": "a1", "name": "pic.png", "mime": "image/png",
       "size": len(PNG_BYTES), "sha256": "abc123deadbeefcafe",
       "state": "ready"}


def msg_with_att(mid="m1"):
    m = msg(mid, body="see attached")
    m["attachments"] = [dict(ATT)]
    return m


class AttClient(FakeClient):
    """FakeClient that can also decrypt one attachment."""

    def __init__(self, messages=(), home=None, settings=None,
                 fail=False):
        super().__init__(messages, settings=settings)
        self.home = Path(home)
        self.decrypt_calls = []
        self._fail = fail

    def decrypt_attachment_to(self, msg_id, att_id, out):
        self.decrypt_calls.append((msg_id, att_id))
        if self._fail:
            raise RuntimeError("decrypt boom")
        Path(out).write_bytes(PNG_BYTES)
        return {"name": ATT["name"], "mime": ATT["mime"],
                "size": len(PNG_BYTES), "sha256": ATT["sha256"],
                "path": str(out)}


def test_local_target_materializes_attachment_with_path(state_path,
                                                        tmp_path):
    client = AttClient(home=tmp_path)
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 0  # baseline (empty)
    attachment_only = msg_with_att()
    attachment_only.update(body="", preview="📎 pic.png")
    client.messages.append(attachment_only)
    assert n.poll_once() == 1
    text = injector.calls[-1]
    expected = str(_media_cache_path(client, ATT).resolve())
    assert expected in text
    assert Path(expected).read_bytes() == PNG_BYTES
    assert client.decrypt_calls == [("m1", "a1")]
    assert "read this file" in text
    assert "do not search the filesystem" in text
    assert "relay_download_attachment" in text


def test_chat_target_has_hint_but_no_path_and_no_materialize(
        state_path, tmp_path):
    client = AttClient(
        home=tmp_path,
        settings={"notify_targets": [
            {"type": "chat", "platform": "telegram",
             "chat_id": "42"}]})
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 0  # baseline (empty)
    client.messages.append(msg_with_att())
    assert n.poll_once() == 1
    text = injector.calls[-1]
    assert "pic.png" in text
    assert "relay_download_attachment" in text
    assert str(tmp_path) not in text
    assert "/media/" not in text
    assert client.decrypt_calls == []


def test_local_materialization_failure_still_injects_hint(
        state_path, tmp_path, caplog):
    client = AttClient(home=tmp_path, fail=True)
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 0
    client.messages.append(msg_with_att())
    assert n.poll_once() == 1  # still injected despite failure
    text = injector.calls[-1]
    assert "pic.png" in text
    assert "relay_download_attachment" in text
    assert str(tmp_path) not in text
    assert "could not materialize" in caplog.text


def test_summary_notification_does_not_materialize(state_path,
                                                   tmp_path):
    client = AttClient([msg_with_att()], home=tmp_path)
    injector = Injector()
    n = make_notifier(client, injector, state_path)
    assert n.poll_once() == 1  # one baseline summary
    assert "unread relay message" in injector.calls[0]
    assert client.decrypt_calls == []


# ------------------------------------------------------------------
# Session gate: a chat target whose chat has no committed gateway
# session holds its notifications (nothing marked, baseline intact)
# and warns the owner once via the local target.
# ------------------------------------------------------------------

LOCAL_T = {"type": "local"}
CHAT_T = {"type": "chat", "platform": "telegram", "chat_id": "1712710057"}
GATED_SETTINGS = {"notify_targets": [LOCAL_T, CHAT_T]}


def make_gated(client, injector, state_path, check):
    return InboxNotifier(lambda: client, injector,
                         state_path=state_path, poll_secs=10,
                         session_check=check)


def _chat_state(state_path):
    data = json.loads(Path(state_path).read_text())
    return data["targets"]["chat:telegram:1712710057"]


def test_sessionless_chat_holds_everything_and_warns_once(state_path):
    client = FakeClient([msg("m1")], settings=GATED_SETTINGS)
    injector = Injector()
    n = make_gated(client, injector, state_path, lambda t: False)
    n.poll_once()
    # Local baselined (summary) + exactly one warning; the chat
    # target itself was never injected into.
    assert CHAT_T not in injector.targets
    warnings = [c for c in injector.calls if "alerts are waiting" in c]
    assert len(warnings) == 1
    st = _chat_state(state_path)
    assert st["baselined"] is False
    assert st["notified"] == []
    assert st["warned"] is True
    # Second poll: no re-warning, still nothing to the chat target.
    calls_before = len(injector.calls)
    n.poll_once()
    assert len(injector.calls) == calls_before
    assert CHAT_T not in injector.targets


def test_session_appearing_releases_held_notifications(state_path):
    client = FakeClient([msg("m1")], settings=GATED_SETTINGS)
    injector = Injector()
    gate = {"open": False}
    n = make_gated(client, injector, state_path,
                   lambda t: gate["open"])
    n.poll_once()
    assert CHAT_T not in injector.targets
    gate["open"] = True
    n.poll_once()
    # The held message arrives as the chat target's baseline summary,
    # and the warning re-arms for a future lapse.
    assert CHAT_T in injector.targets
    st = _chat_state(state_path)
    assert st["baselined"] is True
    assert st["notified"] == ["m1"]
    assert st["warned"] is False


def test_unknown_session_state_delivers_as_before(state_path):
    client = FakeClient([msg("m1")], settings=GATED_SETTINGS)
    injector = Injector()
    n = make_gated(client, injector, state_path, lambda t: None)
    n.poll_once()
    assert CHAT_T in injector.targets
    assert _chat_state(state_path)["baselined"] is True


def test_sessionless_chat_without_local_target_stays_silent(state_path):
    client = FakeClient([msg("m1")],
                        settings={"notify_targets": [CHAT_T]})
    injector = Injector()
    n = make_gated(client, injector, state_path, lambda t: False)
    n.poll_once()
    n.poll_once()
    assert injector.calls == []
    st = _chat_state(state_path)
    assert st["baselined"] is False and st["notified"] == []
