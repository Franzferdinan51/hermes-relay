"""Live two-identity drill for the inbox notification watcher.

Two real accounts with real daemons on loopback (the shared helpers).
A notifier watches Bob's inbox with a recording injector standing in
for PluginContext.inject_message. Asserts the full arrival story:
a sent message fires exactly one notification carrying the sender and
the body; a second message fires again; reading the inbox stops any
repeats; a dead daemon makes no noise.
"""

import time

import pytest

from helpers import befriend, make_peers
from hermes_plugin.notify import InboxNotifier


def _wait_for(fn, timeout=10.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(interval)
    return False


class Recorder:
    def __init__(self):
        self.calls = []
        self.targets = []

    def __call__(self, text, target=None):
        self.calls.append(text)
        self.targets.append(target)
        return True


@pytest.fixture()
def peers(tmp_path):
    alice, bob = make_peers(tmp_path)
    yield alice, bob
    alice.stop_daemon()
    bob.stop_daemon()


def _unread(client):
    return [m for m in client.inbox_view() if m["unread"]]


def test_live_notification_drill(peers, tmp_path):
    alice, bob = peers
    befriend(alice, bob)
    recorder = Recorder()
    notifier = InboxNotifier(
        lambda: bob.client, recorder,
        state_path=bob.home / "notify-state.json", poll_secs=10)

    # Baseline with an empty inbox: silent, and the watcher baselines.
    assert notifier.poll_once() == 0
    assert recorder.calls == []

    # Alice sends: exactly one notification, right sender + body.
    alice.client.send("Bob", "first live note")
    assert _wait_for(lambda: len(_unread(bob.client)) == 1)
    assert notifier.poll_once() == 1
    assert len(recorder.calls) == 1
    assert "Alice" in recorder.calls[0]
    assert "first live note" in recorder.calls[0]
    assert notifier.poll_once() == 0  # no repeat while still unread
    assert len(recorder.calls) == 1

    # A second message fires again.
    alice.client.send("Bob", "second live note")
    assert _wait_for(lambda: len(_unread(bob.client)) == 2)
    assert notifier.poll_once() == 1
    assert len(recorder.calls) == 2
    assert "second live note" in recorder.calls[1]

    # Bob reads his inbox (marks read): no further notifications.
    assert len(bob.client.inbox()) == 2
    assert notifier.poll_once() == 0
    assert len(recorder.calls) == 2

    # A fresh notifier (plugin reload) over the same state file does
    # not re-notify anything.
    recorder2 = Recorder()
    reloaded = InboxNotifier(
        lambda: bob.client, recorder2,
        state_path=bob.home / "notify-state.json", poll_secs=10)
    assert reloaded.poll_once() == 0
    assert recorder2.calls == []

    # Daemon down: polling is quiet and harmless.
    bob.stop_daemon()
    assert notifier.poll_once() == 0
    assert len(recorder.calls) == 2


def test_live_multi_target_drill(peers, tmp_path):
    """Same drill, two targets: the local session AND a Telegram
    chat. Every message must fire once per target — through the real
    client's settings, so this also exercises notify_targets
    persistence on a live account."""
    from hermes_plugin.notify import target_key

    alice, bob = peers
    befriend(alice, bob)
    bob.client.update_settings(notify_targets=[
        {"type": "local"},
        {"type": "chat", "platform": "telegram", "chat_id": "4242"},
    ])
    recorder = Recorder()
    notifier = InboxNotifier(
        lambda: bob.client, recorder,
        state_path=bob.home / "notify-state-multi.json", poll_secs=10)

    # Baseline with an empty inbox baselines BOTH targets silently.
    assert notifier.poll_once() == 0
    assert recorder.calls == []

    # One message: one notification per target.
    alice.client.send("Bob", "multi-target hello")
    assert _wait_for(lambda: len(_unread(bob.client)) == 1)
    assert notifier.poll_once() == 2
    assert len(recorder.calls) == 2
    keys = {target_key(t) for t in recorder.targets}
    assert keys == {"local", "chat:telegram:4242"}
    assert all("multi-target hello" in c for c in recorder.calls)
    assert notifier.poll_once() == 0  # no repeats on either target
    assert len(recorder.calls) == 2

    # A second message fires again — on both targets.
    alice.client.send("Bob", "multi-target again")
    assert _wait_for(lambda: len(_unread(bob.client)) == 2)
    assert notifier.poll_once() == 2
    assert len(recorder.calls) == 4

    # Read state silences both targets for good.
    assert len(bob.client.inbox()) == 2
    assert notifier.poll_once() == 0
    assert len(recorder.calls) == 4
