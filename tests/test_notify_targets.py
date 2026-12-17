"""Multi-target inbox notifications + the settings-persistence fix.

Covers:
- the identity.py allowlist regression: notify settings written
  through a REAL RelayClient (and the CLI) must survive a reload —
  they were silently dropped before notify*/notify_targets joined
  the keyfile allowlist;
- notify_targets derivation/back-compat (stored list vs the legacy
  single-origin fields, [] resetting to the local default, legacy
  kwargs clearing a stored list);
- per-target delivery semantics in the watcher: fan-out, exactly
  once per target, partial-refusal isolation, a late-added target
  baselining with one summary, and v1 state migration;
- the Hermes home-channel resolver, with stubbed Hermes modules.
"""

import json
import sys
import types

import pytest

from hermes_plugin import home_channel
from hermes_plugin.notify import InboxNotifier, target_key
from hermes_relay import cli as relay_cli
from hermes_relay.client import (RelayClient, RelayError,
                                 derive_notify_targets,
                                 parse_notify_target_spec)

LOCAL = {"type": "local"}
TELEGRAM_HOME = {"type": "chat", "platform": "telegram"}
TELEGRAM_4242 = {"type": "chat", "platform": "telegram",
                 "chat_id": "4242"}


# ----------------------------------------------------------------------
# persistence — the allowlist regression
# ----------------------------------------------------------------------

@pytest.fixture()
def account(tmp_path):
    home = tmp_path / "relay-home"
    RelayClient.create(home, name="Persist", addresses=["127.0.0.1:9"])
    return home


def test_notify_settings_persist_across_client_reload(account):
    client = RelayClient(account)
    client.update_settings(notify="off", notify_poll_secs=45,
                           notify_platform="telegram",
                           notify_chat_id="99", notify_user_id="u7")
    fresh = RelayClient(account)
    settings = fresh.get_settings()
    assert settings["notify"] == "off"
    assert settings["notify_poll_secs"] == 45
    assert settings["notify_platform"] == "telegram"
    assert settings["notify_chat_id"] == "99"
    assert settings["notify_user_id"] == "u7"


def test_notify_targets_persist_across_client_reload(account):
    client = RelayClient(account)
    client.update_settings(notify_targets=[LOCAL, TELEGRAM_4242])
    fresh = RelayClient(account)
    settings = fresh.get_settings()
    assert settings["notify_targets"] == [LOCAL, TELEGRAM_4242]
    # Legacy mirror fields follow the first chat target.
    assert settings["notify_platform"] == "telegram"
    assert settings["notify_chat_id"] == "4242"


def test_notify_targets_persist_via_cli(account, capsys):
    relay_cli.main(["--home", str(account), "config",
                    "--notify-target", "local",
                    "--notify-target", "telegram:4242"])
    capsys.readouterr()
    settings = RelayClient(account).get_settings()
    assert settings["notify_targets"] == [LOCAL, TELEGRAM_4242]
    # And the CLI's own read-back shows them.
    relay_cli.main(["--home", str(account), "--json", "config"])
    shown = json.loads(capsys.readouterr().out)
    assert shown["notify_targets"] == [LOCAL, TELEGRAM_4242]


def test_cli_notify_targets_clear_resets_to_local(account):
    relay_cli.main(["--home", str(account), "config",
                    "--notify-target", "telegram:4242"])
    relay_cli.main(["--home", str(account), "config",
                    "--notify-targets-clear"])
    settings = RelayClient(account).get_settings()
    assert settings["notify_targets"] == [LOCAL]


# ----------------------------------------------------------------------
# derivation / back-compat
# ----------------------------------------------------------------------

def test_derive_defaults_to_local():
    assert derive_notify_targets({}) == [LOCAL]
    assert derive_notify_targets({"notify_targets": []}) == [LOCAL]


def test_derive_from_legacy_fields():
    assert derive_notify_targets(
        {"notify_platform": "telegram"}) == [TELEGRAM_HOME]
    assert derive_notify_targets(
        {"notify_platform": "telegram", "notify_chat_id": "4242",
         "notify_user_id": "u7"}) == [
        {"type": "chat", "platform": "telegram", "chat_id": "4242",
         "user_id": "u7"}]


def test_stored_list_wins_over_legacy(account):
    client = RelayClient(account)
    client.update_settings(notify_platform="telegram",
                           notify_chat_id="1")
    client.update_settings(notify_targets=[LOCAL])
    assert client.get_settings()["notify_targets"] == [LOCAL]


def test_legacy_kwargs_clear_stored_list(account):
    client = RelayClient(account)
    client.update_settings(notify_targets=[LOCAL, TELEGRAM_4242])
    client.update_settings(notify_platform="telegram",
                           notify_chat_id="7")
    settings = client.get_settings()
    assert settings["notify_targets"] == [
        {"type": "chat", "platform": "telegram", "chat_id": "7"}]
    # The stored list is really gone from the keyfile, not shadowed.
    assert "notify_targets" not in client.keyfile


def test_explicit_empty_targets_reset_to_local(account):
    client = RelayClient(account)
    client.update_settings(notify_targets=[TELEGRAM_4242])
    client.update_settings(notify_targets=[])
    assert client.get_settings()["notify_targets"] == [LOCAL]


def test_invalid_targets_rejected(account):
    client = RelayClient(account)
    with pytest.raises(RelayError):
        client.update_settings(notify_targets=[{"type": "chat"}])
    with pytest.raises(RelayError):
        client.update_settings(notify_targets="telegram")
    with pytest.raises(RelayError):
        client.update_settings(notify_targets=[{"type": "smoke-signal"}])


def test_parse_notify_target_spec():
    assert parse_notify_target_spec("local") == LOCAL
    assert parse_notify_target_spec("telegram") == TELEGRAM_HOME
    assert parse_notify_target_spec("telegram:4242") == TELEGRAM_4242
    assert parse_notify_target_spec("telegram:4242:u7") == {
        "type": "chat", "platform": "telegram", "chat_id": "4242",
        "user_id": "u7"}
    with pytest.raises(RelayError):
        parse_notify_target_spec("a:b:c:d")
    with pytest.raises(RelayError):
        parse_notify_target_spec("")


def test_target_key():
    assert target_key(LOCAL) == "local"
    assert target_key(TELEGRAM_4242) == "chat:telegram:4242"
    assert target_key(TELEGRAM_HOME) == "chat:telegram:@home"


# ----------------------------------------------------------------------
# watcher fan-out semantics
# ----------------------------------------------------------------------

def msg(mid, name="Stephano", body="hello there", unread=True):
    return {"id": mid, "peer": f"peer-{mid}", "peer_name": name,
            "direction": "in", "ts": 0.0,
            "status": "unread" if unread else "read", "body": body,
            "preview": body[:140], "unread": unread}


class FakeClient:
    def __init__(self, messages=(), targets=None, settings=None):
        self.messages = list(messages)
        self._settings = {"notify": "on", "notify_poll_secs": 30,
                          "notify_targets":
                              targets if targets is not None else [LOCAL]}
        if settings:
            self._settings.update(settings)

    def get_settings(self):
        return dict(self._settings)

    def inbox_view(self, limit=200):
        return list(self.messages)


class TargetInjector:
    """inject(text, target) with per-target refusal control."""

    def __init__(self, refuse_keys=()):
        self.calls = []  # (target_key, text)
        self.refuse_keys = set(refuse_keys)

    def __call__(self, text, target):
        key = target_key(target)
        self.calls.append((key, text))
        return key not in self.refuse_keys

    def for_key(self, key):
        return [text for k, text in self.calls if k == key]


@pytest.fixture()
def state_path(tmp_path):
    return tmp_path / "notify-state.json"


def make(client, injector, state_path):
    return InboxNotifier(lambda: client, injector,
                         state_path=state_path, poll_secs=10)


def test_fanout_delivers_to_every_target_once(state_path):
    client = FakeClient(targets=[LOCAL, TELEGRAM_4242])
    injector = TargetInjector()
    n = make(client, injector, state_path)
    assert n.poll_once() == 0  # baseline, both targets
    client.messages.append(msg("m1", body="fanout hello"))
    assert n.poll_once() == 2
    assert len(injector.for_key("local")) == 1
    assert len(injector.for_key("chat:telegram:4242")) == 1
    assert "fanout hello" in injector.calls[0][1]
    assert n.poll_once() == 0  # exactly once per target
    # State is v2 with per-target sections.
    data = json.loads(state_path.read_text())
    assert data["v"] == 2
    assert set(data["targets"]) == {"local", "chat:telegram:4242"}
    # A fresh notifier over the same state stays silent too.
    injector2 = TargetInjector()
    n2 = make(client, injector2, state_path)
    assert n2.poll_once() == 0
    assert injector2.calls == []


def test_partial_refusal_isolates_the_refusing_target(state_path):
    client = FakeClient(targets=[LOCAL, TELEGRAM_4242])
    injector = TargetInjector(refuse_keys={"chat:telegram:4242"})
    n = make(client, injector, state_path)
    assert n.poll_once() == 0  # empty inbox: both targets baseline
    client.messages.append(msg("m1", body="partial"))
    # Local accepts, chat refuses: only the local round counts.
    assert n.poll_once() == 1
    assert len(injector.for_key("local")) == 1
    # Chat un-refuses: it gets the message (its second call — the
    # first was the refused attempt); local is NOT re-notified.
    injector.refuse_keys.clear()
    assert n.poll_once() == 1
    assert len(injector.for_key("local")) == 1
    assert len(injector.for_key("chat:telegram:4242")) == 2
    assert "partial" in injector.for_key("chat:telegram:4242")[-1]
    assert n.poll_once() == 0


def test_late_added_target_gets_one_summary_not_a_replay(state_path):
    client = FakeClient(targets=[LOCAL])
    injector = TargetInjector()
    n = make(client, injector, state_path)
    assert n.poll_once() == 0
    client.messages.append(msg("m1", body="first"))
    assert n.poll_once() == 1  # local hears about m1 individually
    # The user adds Telegram while m1 is still unread; m2 lands too.
    client._settings["notify_targets"] = [LOCAL, TELEGRAM_4242]
    client.messages.insert(0, msg("m2", body="second"))
    assert n.poll_once() == 2  # local: m2; telegram: ONE summary
    chat_calls = injector.for_key("chat:telegram:4242")
    assert len(chat_calls) == 1
    assert "2 unread relay messages" in chat_calls[0]
    local_calls = injector.for_key("local")
    assert len(local_calls) == 2
    assert "second" in local_calls[-1]
    assert n.poll_once() == 0


def test_v1_state_migrates_onto_the_legacy_chat_target(state_path):
    state_path.write_text(json.dumps(
        {"v": 1, "baselined": True, "notified": ["m1"]}))
    client = FakeClient(
        messages=[msg("m1")], targets=[TELEGRAM_4242],
        settings={"notify_platform": "telegram",
                  "notify_chat_id": "4242"})
    injector = TargetInjector()
    n = make(client, injector, state_path)
    # m1 was already notified under v1: silent.
    assert n.poll_once() == 0
    assert injector.calls == []
    # New mail notifies on the migrated target.
    client.messages.insert(0, msg("m2", body="fresh"))
    assert n.poll_once() == 1
    assert injector.for_key("chat:telegram:4242")
    # And the file is v2 now.
    assert json.loads(state_path.read_text())["v"] == 2


def test_v1_state_migrates_onto_local_by_default(state_path):
    state_path.write_text(json.dumps(
        {"v": 1, "baselined": True, "notified": ["m1"]}))
    client = FakeClient(messages=[msg("m1")], targets=[LOCAL])
    injector = TargetInjector()
    n = make(client, injector, state_path)
    assert n.poll_once() == 0
    assert injector.calls == []


# ----------------------------------------------------------------------
# home-channel resolver (stubbed Hermes modules)
# ----------------------------------------------------------------------

def _stub_module(monkeypatch, name, **attrs):
    module = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    monkeypatch.setitem(sys.modules, name, module)
    return module


def test_resolver_loaded_config_path(monkeypatch):
    class FakePlatform:
        def __init__(self, name):
            self.name = name

    home = types.SimpleNamespace(chat_id="555", user_id="u1",
                                 thread_id=None)
    config = types.SimpleNamespace(
        get_home_channel=lambda platform: home)
    _stub_module(monkeypatch, "gateway.config",
                 load_gateway_config=lambda: config,
                 Platform=FakePlatform)
    assert home_channel.resolve_home_channel("telegram") == {
        "chat_id": "555", "user_id": "u1"}


@pytest.mark.parametrize("saved_home", [
    {"chat_id": "777", "user_id": "u1"},
    {"chat_id": "555", "thread_id": "42", "user_id": "u1"},
])
def test_resolver_keeps_user_id_scoped_to_the_saved_chat_and_thread(
        monkeypatch, saved_home):
    monkeypatch.setattr(home_channel, "_from_loaded_config",
                        lambda platform: {"chat_id": "555"})
    monkeypatch.setattr(home_channel, "_from_saved_config",
                        lambda platform: saved_home)
    assert home_channel.resolve_home_channel("telegram") == {"chat_id": "555"}


def test_resolver_disk_fallback(monkeypatch):
    def _no_gateway():
        raise ImportError("no gateway here")
    _stub_module(monkeypatch, "gateway.config",
                 load_gateway_config=_no_gateway)
    _stub_module(monkeypatch, "hermes_cli")
    _stub_module(monkeypatch, "hermes_cli.left_core_migration")
    _stub_module(
        monkeypatch, "hermes_cli.left_core_migration.homes",
        _merged_platform_block=lambda home, platform:
            {"home_channel": {"chat_id": "777"}})
    _stub_module(monkeypatch, "hermes_cli.config",
                 get_hermes_home=lambda: "/nonexistent-home")
    assert home_channel.resolve_home_channel("telegram") == {
        "chat_id": "777"}


def test_resolver_without_hermes_returns_none(monkeypatch):
    # None of the Hermes modules exist in this environment; resolution
    # must degrade to None, never raise.
    for name in ("gateway.config", "gateway.session",
                 "hermes_cli.config", "hermes_constants",
                 "hermes_cli.left_core_migration.homes"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    assert home_channel.resolve_home_channel("telegram") is None
    assert home_channel.resolve_home_channel("") is None
