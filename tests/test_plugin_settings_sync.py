"""Settings-sync tests: the Hermes-native plugin settings form and
the relay account must not be two disconnected stores.

Hermes renders its form from plugin.yaml's config_schema, seeded
from the user's Hermes config entry; the daemon/CLI/MCP read only
the relay account. register() reconciles them (account = source of
truth): untouched schema defaults never clobber the account, a form
edit away from a default is applied to the account, and the
account's values are published back so the form shows the truth.
"""

import pytest

import hermes_plugin
from hermes_plugin import tools as plugin_tools
from hermes_relay.client import RelayClient


class FakeCtx:
    def __init__(self, config=None):
        self.tools = []
        self.commands = []
        self.unload_callbacks = []
        self.config = dict(config or {})

    def register_tool(self, **kwargs):
        self.tools.append(kwargs)

    def register_command(self, *args, **kwargs):
        self.commands.append((args, kwargs))

    def on_unload(self, callback):
        self.unload_callbacks.append(callback)

    def inject_message(self, content, role="user", session_key=None,
                       origin=None):
        return False  # host refuses; registration must not break

    def get_config(self, key, default=None):
        return self.config.get(key, default)

    def set_config(self, key, value):
        self.config[key] = value


@pytest.fixture()
def account(tmp_path, monkeypatch):
    home = tmp_path / "relay-home"
    RelayClient.create(home, name="Synced", addresses=["10.0.0.9:9999"],
                       port=9999, bind="0.0.0.0")
    monkeypatch.setenv("HERMES_RELAY_HOME", str(home))
    monkeypatch.setattr(plugin_tools, "_CLIENT", None)
    monkeypatch.setattr(plugin_tools, "_IMPORT_ERROR", None)
    yield home
    if hermes_plugin._NOTIFIER is not None:
        hermes_plugin._NOTIFIER.stop()
        hermes_plugin._NOTIFIER = None


def _settings(home):
    return RelayClient(home).get_settings()


def test_untouched_form_never_clobbers_account(account):
    ctx = FakeCtx()  # nothing set on the Hermes side at all
    hermes_plugin.register(ctx)
    settings = _settings(account)
    assert settings["bind"] == "0.0.0.0"
    assert settings["port"] == 9999
    assert settings["name"] == "Synced"
    # ...and the account's truth was published back for the form.
    assert ctx.config["bind"] == "0.0.0.0"
    assert ctx.config["port"] == "9999"
    assert ctx.config["name"] == "Synced"
    assert ctx.config["addresses"] == "10.0.0.9:9999"


def test_schema_defaults_do_not_clobber_account(account):
    ctx = FakeCtx({"bind": "127.0.0.1", "port": "8799",
                   "flush_interval_secs": "20", "name": "",
                   "addresses": ""})
    hermes_plugin.register(ctx)
    settings = _settings(account)
    assert settings["bind"] == "0.0.0.0"
    assert settings["port"] == 9999


def test_form_edits_apply_to_account(account):
    ctx = FakeCtx({"bind": "192.168.1.5", "port": "9100",
                   "name": "Renamed"})
    hermes_plugin.register(ctx)
    settings = _settings(account)
    assert settings["bind"] == "192.168.1.5"
    assert settings["port"] == 9100
    assert settings["name"] == "Renamed"
    # Published back after the edit: form and account agree.
    assert ctx.config["bind"] == "192.168.1.5"
    assert ctx.config["port"] == "9100"


def test_form_value_matching_account_is_noop(account, monkeypatch):
    calls = []
    real = RelayClient.update_settings

    def spy(self, **kwargs):
        calls.append(kwargs)
        return real(self, **kwargs)

    monkeypatch.setattr(RelayClient, "update_settings", spy)
    ctx = FakeCtx({"bind": "0.0.0.0", "port": "9999"})
    hermes_plugin.register(ctx)
    assert calls == []


def test_register_without_account_still_registers(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_RELAY_HOME", str(tmp_path / "no-account"))
    monkeypatch.setattr(plugin_tools, "_CLIENT", None)
    monkeypatch.setattr(plugin_tools, "_IMPORT_ERROR", None)
    ctx = FakeCtx({"bind": "192.168.1.5"})
    hermes_plugin.register(ctx)  # must not raise
    assert len(ctx.tools) == len(plugin_tools.HANDLERS)
    assert ctx.commands
