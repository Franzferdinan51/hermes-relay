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
from hermes_plugin import _make_inject, home_channel
from hermes_plugin.notify import InboxNotifier
from hermes_relay.client import RelayError
from hermes_relay.crypto import canonical_json
from hermes_relay.daemon import RelayDaemon
from hermes_relay.transport import send_first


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


@pytest.mark.parametrize(("kind", "payload"), [
    ("message", {}),
    ("message", {"body": " \t\n"}),
    ("message", {"body": "", "attachments": [{}]}),
    ("sync", {"body": "control data"}),
])
def test_peer_drops_empty_or_non_message_envelopes(peers, kind, payload):
    alice, bob = peers
    befriend(alice, bob)
    sender, receiver = alice.client.identity, bob.client.identity
    inner = {"id": "unrecognized-frame", "ts": time.time(), **payload}
    packet = {"payload": inner, **sender.sign_dual(inner)}
    envelope = {
        "v": 1, "type": kind, "from": sender.sign_pub_b64,
        "to": receiver.sign_pub_b64,
        **sender.encrypt_for(receiver.public_card(), canonical_json(packet)),
    }
    assert send_first([f"127.0.0.1:{bob.port}"], "/v1/message", envelope) == (
        202, {"status": "accepted"})
    assert bob.client.inbox_view() == []


def test_send_requires_text_or_an_attachment(peers):
    alice, bob = peers
    befriend(alice, bob)
    with pytest.raises(RelayError, match="text or an attachment"):
        alice.client.send("Bob", " \n ")
    assert alice.client.history("Bob") == []
    assert bob.client.inbox_view() == []


def test_send_delivers_attachment_without_text(peers, tmp_path):
    alice, bob = peers
    befriend(alice, bob)
    attachment = tmp_path / "note.txt"
    attachment.write_bytes(b"attached text")
    result = alice.client.send("Bob", "", attachments=[attachment])
    assert result["status"] == "delivered"
    message, = bob.client.inbox_view()
    media, = message["attachments"]
    _, _, data = bob.client.get_attachment(message["id"], media["id"])
    assert data == b"attached text"


def test_outbox_retry_skips_rows_missing_ciphertext(peers, monkeypatch):
    alice, bob = peers
    befriend(alice, bob)
    alice.stop_daemon()
    alice.client.store.add_message(
        msg_id="incomplete", peer=bob.client.identity.sign_pub_b64,
        direction="out", ts=time.time(), status="queued", wire_ct="{}")
    daemon = RelayDaemon(alice.home, discovery=alice.dht)

    def fail_on_send(addresses, path, payload):
        pytest.fail(f"unexpected peer request to {path}")

    monkeypatch.setattr("hermes_relay.daemon.send_first", fail_on_send)
    try:
        assert daemon.flush_outbox_once() == 0
    finally:
        daemon.store.close()


def test_relay_send_notifies_telegram_home_with_saved_user(peers, monkeypatch):
    alice, bob = peers
    befriend(alice, bob)
    bob.client.update_settings(notify_targets=[
        {"type": "chat", "platform": "telegram"},
    ])
    monkeypatch.setattr(home_channel, "_from_loaded_config",
                        lambda platform: {"chat_id": "4242"})
    monkeypatch.setattr(home_channel, "_from_saved_config",
                        lambda platform: {"chat_id": "4242", "user_id": "4242"})

    class Gateway:
        def __init__(self):
            self.turns = []

        def inject_message(self, text, *, origin):
            if origin.get("user_id") != "4242":
                return False
            self.turns.append(text)
            return True

    gateway = Gateway()
    notifier = InboxNotifier(
        lambda: bob.client, _make_inject(gateway),
        state_path=bob.home / "notify-state.json")
    assert notifier.poll_once() == 0

    sent = alice.client.send("Bob", "UI note")
    assert sent["status"] == "delivered"
    assert [row["body"] for row in _unread(bob.client)] == ["UI note"]
    assert notifier.poll_once() == 1
    assert len(gateway.turns) == 1
    assert "UI note" in gateway.turns[0]
    assert notifier.poll_once() == 0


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
