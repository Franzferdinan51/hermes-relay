"""Wiring test: hermes_plugin.register() starts the notify watcher.

Uses a fake PluginContext (the handful of methods register touches)
and a real relay account in a temp home. The fake host's
inject_message refuses (returns False, like a host with no open
session / consent off): the watcher must start, poll, absorb the
refusals, and stop cleanly on unload — never breaking registration.
"""

import time

import pytest

import hermes_plugin
from hermes_plugin import tools as plugin_tools
from hermes_relay.client import RelayClient


class FakeCtx:
    def __init__(self):
        self.tools = []
        self.commands = []
        self.unload_callbacks = []
        self.injected = []

    def register_tool(self, **kwargs):
        self.tools.append(kwargs)

    def register_command(self, *args, **kwargs):
        self.commands.append((args, kwargs))

    def on_unload(self, callback):
        self.unload_callbacks.append(callback)

    def inject_message(self, content, role="user", session_key=None,
                       origin=None):
        self.injected.append((content, origin))
        return False  # host refuses: nothing may break


@pytest.fixture()
def account(tmp_path, monkeypatch):
    home = tmp_path / "relay-home"
    RelayClient.create(home, name="Wired", addresses=["127.0.0.1:9"])
    monkeypatch.setenv("HERMES_RELAY_HOME", str(home))
    monkeypatch.setattr(plugin_tools, "_CLIENT", None)
    monkeypatch.setattr(plugin_tools, "_IMPORT_ERROR", None)
    yield home
    if hermes_plugin._NOTIFIER is not None:
        hermes_plugin._NOTIFIER.stop()
        hermes_plugin._NOTIFIER = None


def test_register_starts_and_stops_watcher(account):
    ctx = FakeCtx()
    hermes_plugin.register(ctx)
    assert len(ctx.tools) == len(plugin_tools.HANDLERS)
    assert ctx.commands, "the /relay command must register"
    notifier = hermes_plugin._NOTIFIER
    assert notifier is not None
    assert notifier._thread is not None and notifier._thread.is_alive()
    assert ctx.unload_callbacks, "watcher stop must be on_unload-hooked"
    # The watcher polls and absorbs host refusals without dying.
    deadline = time.time() + 5
    while time.time() < deadline and notifier._thread.is_alive():
        time.sleep(0.05)
    assert notifier._thread.is_alive()
    # Unload path stops it.
    for callback in ctx.unload_callbacks:
        callback()
    assert hermes_plugin._NOTIFIER is None or \
        hermes_plugin._NOTIFIER._thread is None


def test_register_without_account_still_registers(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_RELAY_HOME", str(tmp_path / "missing"))
    monkeypatch.setattr(plugin_tools, "_CLIENT", None)
    monkeypatch.setattr(plugin_tools, "_IMPORT_ERROR", None)
    ctx = FakeCtx()
    hermes_plugin.register(ctx)  # must not raise
    assert len(ctx.tools) == len(plugin_tools.HANDLERS)
    assert hermes_plugin._NOTIFIER is None
