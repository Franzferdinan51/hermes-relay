import json

import pytest

from helpers import Peer
from hermes_relay.mcp_server import RelayMCPServer


@pytest.fixture()
def server(tmp_path):
    peer = Peer(tmp_path / "mcp", "McpUser", start_daemon=False)
    return RelayMCPServer(peer.home)


def _call(server, name, args=None):
    resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": name, "arguments": args or {}}})
    assert resp is not None
    return resp["result"]


def test_initialize_and_tools_list(server):
    resp = server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                          "params": {}})
    assert resp["result"]["serverInfo"]["name"] == "hermes-relay"
    resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = {t["name"] for t in resp["result"]["tools"]}
    for expected in ("send_message", "list_contacts", "contact_requests",
                     "accept_request", "decline_request", "inbox",
                     "history", "export_chat", "account_info",
                     "block_contact", "unblock_contact", "rename_contact",
                     "set_preferred_address", "set_invite_addresses",
                     "get_settings", "update_settings", "contact_info"):
        assert expected in names


def test_tool_calls(server):
    result = _call(server, "account_info")
    assert not result["isError"]
    info = json.loads(result["content"][0]["text"])
    assert info["name"] == "McpUser"
    result = _call(server, "list_contacts")
    assert json.loads(result["content"][0]["text"]) == {"contacts": []}
    result = _call(server, "update_settings", {"flush_interval_secs": 30})
    settings = json.loads(result["content"][0]["text"])
    assert settings["flush_interval_secs"] == 30
    # delete_account is guarded
    result = _call(server, "delete_account", {})
    assert result["isError"]
    result = _call(server, "delete_account", {"confirm": True})
    assert not result["isError"]
