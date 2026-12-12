"""Agent mark-read: relay_mark_read across client / MCP / plugin / CLI.

Read state is one shared thing — the store's status column — so a
message an agent marks read must vanish from the unread counts the
app shows AND never be announced by the notification watcher (which
keys off the same unread state). Marking read is local-only: nothing
goes on the wire, the sender is never told.
"""

import json
import time

import pytest

from helpers import befriend, make_peers
from hermes_plugin import schemas as plugin_schemas
from hermes_plugin import tools as plugin_tools
from hermes_plugin.notify import InboxNotifier
from hermes_relay import cli
from hermes_relay.client import RelayError
from hermes_relay.mcp_server import RelayMCPServer


def _wait_for(fn, timeout=10.0, interval=0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(interval)
    return fn()


def _unread(client):
    return [m for m in client.inbox_view(limit=200) if m["unread"]]


@pytest.fixture()
def trio(tmp_path):
    alice, bob, carol = make_peers(tmp_path, ("Alice", "Bob", "Carol"))
    befriend(alice, bob)
    befriend(carol, bob)
    yield alice, bob, carol
    for peer in (alice, bob, carol):
        peer.stop_daemon()


def _deliver(sender, receiver, body, total_unread):
    sender.client.send(receiver.client.account_info()["name"], body)
    assert _wait_for(
        lambda: len(_unread(receiver.client)) >= total_unread)


def _seed_three(trio):
    """Alice -> Bob x2, Carol -> Bob x1; returns Bob's unread list."""
    alice, bob, carol = trio
    _deliver(alice, bob, "a1", 1)
    _deliver(alice, bob, "a2", 2)
    _deliver(carol, bob, "c1", 3)
    return _unread(bob.client)


# -- client-level semantics ---------------------------------------------------

def test_mark_by_id_only_those_flip(trio):
    unread = _seed_three(trio)
    bob = trio[1]
    target = next(m for m in unread if m["body"] == "a1")
    result = bob.client.mark_read(ids=[target["id"]])
    assert result["marked"] == 1
    remaining = _unread(bob.client)
    assert {m["body"] for m in remaining} == {"a2", "c1"}


def test_mark_by_contact_only_that_thread(trio):
    _seed_three(trio)
    bob = trio[1]
    result = bob.client.mark_read(contact="Alice")
    assert result["marked"] == 2
    remaining = _unread(bob.client)
    assert [m["body"] for m in remaining] == ["c1"]


def test_mark_all(trio):
    _seed_three(trio)
    bob = trio[1]
    assert bob.client.mark_read(all=True)["marked"] == 3
    assert _unread(bob.client) == []


def test_mark_read_is_idempotent_noop(trio):
    unread = _seed_three(trio)
    bob = trio[1]
    mid = next(m for m in unread if m["body"] == "a1")["id"]
    assert bob.client.mark_read(ids=[mid])["marked"] == 1
    assert bob.client.mark_read(ids=[mid])["marked"] == 0
    assert bob.client.mark_read(contact="Alice")["marked"] == 1
    assert bob.client.mark_read(contact="Alice")["marked"] == 0
    assert bob.client.mark_read(all=True)["marked"] == 1
    assert bob.client.mark_read(all=True)["marked"] == 0


def test_unknown_id_errors_and_marks_nothing(trio):
    unread = _seed_three(trio)
    bob = trio[1]
    with pytest.raises(RelayError, match="no incoming message"):
        bob.client.mark_read(ids=[unread[0]["id"], "deadbeef" * 4])
    # The valid id in the same call was NOT marked — all or nothing.
    assert len(_unread(bob.client)) == 3


def test_outgoing_id_is_rejected(trio):
    alice, bob, _ = trio
    sent = bob.client.send("Alice", "from bob")
    with pytest.raises(RelayError, match="no incoming message"):
        bob.client.mark_read(ids=[sent["id"]])


def test_unknown_contact_errors(trio):
    _seed_three(trio)
    with pytest.raises(RelayError, match="no contact matches"):
        trio[1].client.mark_read(contact="Nobody")


def test_exactly_one_selector_required(trio):
    bob = trio[1]
    with pytest.raises(RelayError, match="exactly one selector"):
        bob.client.mark_read()
    with pytest.raises(RelayError, match="exactly one selector"):
        bob.client.mark_read(ids=["x"], all=True)
    with pytest.raises(RelayError, match="exactly one selector"):
        bob.client.mark_read(contact="Alice", all=True)


# -- MCP surface ----------------------------------------------------------------

def _mcp_call(server, name, args=None):
    resp = server.handle({"jsonrpc": "2.0", "id": 1,
                          "method": "tools/call",
                          "params": {"name": name,
                                     "arguments": args or {}}})
    assert resp is not None
    return resp["result"]


def test_mcp_tool_listed_and_marks_by_contact(trio):
    _seed_three(trio)
    bob = trio[1]
    server = RelayMCPServer(bob.home)
    resp = server.handle({"jsonrpc": "2.0", "id": 0,
                          "method": "tools/list"})
    names = {t["name"] for t in resp["result"]["tools"]}
    assert "relay_mark_read" in names
    result = _mcp_call(server, "relay_mark_read", {"contact": "Carol"})
    assert not result["isError"]
    payload = json.loads(result["content"][0]["text"])
    assert payload["marked"] == 1
    assert {m["body"] for m in _unread(bob.client)} == {"a1", "a2"}


def test_mcp_tool_unknown_id_is_an_error_result(trio):
    _seed_three(trio)
    server = RelayMCPServer(trio[1].home)
    result = _mcp_call(server, "relay_mark_read",
                       {"ids": ["deadbeef" * 4]})
    assert result["isError"]
    assert len(_unread(trio[1].client)) == 3


# -- Hermes plugin surface -------------------------------------------------------

def test_plugin_tool_marks_all(trio, monkeypatch):
    _seed_three(trio)
    bob = trio[1]
    monkeypatch.setenv("HERMES_RELAY_HOME", str(bob.home))
    monkeypatch.setattr(plugin_tools, "_CLIENT", None)
    assert "relay_mark_read" in plugin_tools.HANDLERS
    assert "relay_mark_read" in {s["name"] for s in plugin_schemas.ALL}
    out = plugin_tools.HANDLERS["relay_mark_read"]({"all": True})
    assert json.loads(out)["marked"] == 3
    assert _unread(bob.client) == []
    # Errors come back as text, never raise into the agent loop.
    out = plugin_tools.HANDLERS["relay_mark_read"]({"contact": "Nobody"})
    assert out.startswith("error:")


# -- CLI surface ------------------------------------------------------------------

def test_cli_read_by_id_and_all(trio, capsys):
    unread = _seed_three(trio)
    bob = trio[1]
    home = ["--home", str(bob.home)]
    target = next(m for m in unread if m["body"] == "c1")
    assert cli.main(home + ["read", "--id", target["id"]]) == 0
    assert "marked 1 message read" in capsys.readouterr().out
    assert {m["body"] for m in _unread(bob.client)} == {"a1", "a2"}
    assert cli.main(home + ["read", "--all"]) == 0
    assert "marked 2 messages read" in capsys.readouterr().out
    assert _unread(bob.client) == []


def test_cli_read_unknown_contact_errors(trio, capsys):
    _seed_three(trio)
    assert cli.main(["--home", str(trio[1].home),
                     "read", "--contact", "Nobody"]) == 1
    assert "error:" in capsys.readouterr().err
    assert len(_unread(trio[1].client)) == 3


def test_cli_read_needs_a_selector(trio):
    with pytest.raises(SystemExit):
        cli.main(["--home", str(trio[1].home), "read"])


# -- the watcher integration -------------------------------------------------------

class _Injector:
    def __init__(self):
        self.calls = []

    def __call__(self, text, target=None):
        self.calls.append(text)
        return True


def test_message_marked_read_via_tool_is_never_notified(trio, tmp_path):
    alice, bob, _ = trio
    injector = _Injector()
    notifier = InboxNotifier(lambda: bob.client, injector,
                             state_path=tmp_path / "notify-state.json",
                             poll_secs=10)
    # Baseline on an empty inbox: silent.
    assert notifier.poll_once() == 0
    # First message: notified normally.
    _deliver(alice, bob, "first", 1)
    assert notifier.poll_once() == 1
    assert len(injector.calls) == 1
    # Second message: the agent handles it and marks it read BEFORE
    # the next poll — the watcher must stay silent about it. (The
    # first message is still unread, so unread goes 1 -> 2 here.)
    _deliver(alice, bob, "second", 2)
    second = next(m for m in _unread(bob.client)
                  if m["body"] == "second")
    assert bob.client.mark_read(ids=[second["id"]])["marked"] == 1
    assert notifier.poll_once() == 0
    assert len(injector.calls) == 1
    # Only the first (notified, never marked) message remains unread.
    assert [m["body"] for m in _unread(bob.client)] == ["first"]
