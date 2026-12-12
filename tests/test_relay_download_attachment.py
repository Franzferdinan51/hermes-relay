"""relay_download_attachment: plugin tool + MCP parity.

The tool materializes one message attachment into the shared
media cache and returns a readable local path. It must be
idempotent (second call reuses the cache, no second decrypt)
and must surface failures as "error: ..." text in the plugin
house style.
"""

import hashlib
import json
from pathlib import Path

import pytest

from helpers import befriend, make_peers
from hermes_plugin import tools as plugin_tools
from hermes_relay.client import RelayClient
from hermes_relay.mcp_server import RelayMCPServer

PNG = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)


@pytest.fixture()
def served(tmp_path):
    alice, bob = make_peers(tmp_path)
    befriend(alice, bob)
    png = tmp_path / "pic.png"
    png.write_bytes(PNG)
    result = alice.client.send("Bob", "a picture",
                               attachments=[str(png)])
    assert result["status"] == "delivered"
    bob.stop_daemon()  # tools drive the account in-process
    client = RelayClient(bob.home)
    old_client, old_err = plugin_tools._CLIENT, plugin_tools._IMPORT_ERROR
    plugin_tools._CLIENT = client
    plugin_tools._IMPORT_ERROR = None
    try:
        yield client, bob
    finally:
        plugin_tools._CLIENT = old_client
        plugin_tools._IMPORT_ERROR = old_err
        alice.stop_daemon()
        bob.stop_daemon()


def _ids(client):
    view = client.inbox_view(limit=10)
    assert len(view) == 1
    att = view[0]["attachments"][0]
    assert att["state"] == "ready"
    return view[0]["id"], att


def test_download_attachment_returns_readable_path_idempotent(served):
    client, _bob = served
    msg_id, att = _ids(client)
    calls = []
    original = client.decrypt_attachment_to

    def counting(m, a, dest):
        calls.append(a)
        return original(m, a, dest)

    client.decrypt_attachment_to = counting
    try:
        out = plugin_tools.download_attachment(
            {"message_id": msg_id, "attachment_id": att["id"]})
        assert not out.startswith("error:")
        info = json.loads(out)
        assert info["name"] == "pic.png"
        assert info["mime"] == "image/png"
        assert info["size"] == len(PNG)
        assert info["sha256"] == hashlib.sha256(PNG).hexdigest()
        assert Path(info["path"]).read_bytes() == PNG
        # Idempotent: same path, no second decryption.
        out2 = plugin_tools.download_attachment(
            {"message_id": msg_id, "attachment_id": att["id"]})
        info2 = json.loads(out2)
        assert info2["path"] == info["path"]
        assert calls.count(att["id"]) == 1
    finally:
        client.decrypt_attachment_to = original


def test_download_attachment_errors_are_error_text(served):
    _client, _bob = served
    out = plugin_tools.download_attachment(
        {"message_id": "no-such", "attachment_id": "no-such"})
    assert out.startswith("error:")
    out = plugin_tools.download_attachment({})
    assert out.startswith("error:")


def test_mcp_parity_download_attachment(served):
    client, bob = served
    msg_id, att = _ids(client)
    server = RelayMCPServer(bob.home)
    listed = server.handle({"jsonrpc": "2.0", "id": 1,
                            "method": "tools/list"})
    names = {t["name"] for t in listed["result"]["tools"]}
    assert "relay_download_attachment" in names
    result = server.call_tool(
        "relay_download_attachment",
        {"message_id": msg_id, "attachment_id": att["id"]})
    assert Path(result["path"]).read_bytes() == PNG
    assert result["name"] == "pic.png"
    assert result["size"] == len(PNG)
    assert result["sha256"] == hashlib.sha256(PNG).hexdigest()
    # Alias dispatch works too, and is idempotent.
    result2 = server.call_tool(
        "download_attachment",
        {"message_id": msg_id, "attachment_id": att["id"]})
    assert result2["path"] == result["path"]


def test_mcp_fallback_download_attachment(served):
    """The self-contained MCP fallback (used when the Hermes
    plugin package is not importable) behaves the same."""
    from hermes_relay.mcp_server import _download_attachment_fallback

    client, _bob = served
    msg_id, att = _ids(client)
    result = _download_attachment_fallback(client, msg_id, att["id"])
    assert Path(result["path"]).read_bytes() == PNG
    assert result["path"] == str(
        Path(result["path"]).resolve())


def test_mcp_fallback_survives_store_failure(served):
    """A store lookup that raises must not kill the fallback: the
    shared helper falls through to the inbox/history views, and the
    fallback mirrors it (Codex review of c8a4f47)."""
    from hermes_relay.mcp_server import _download_attachment_fallback

    client, _bob = served
    msg_id, att = _ids(client)

    # Fail only the FIRST lookup: decrypt_attachment_to legitimately
    # needs the store too, so a permanently dead store is out of
    # scope — the discrepancy is the unguarded first call.
    real_get_message = client.store.get_message
    calls = {"n": 0}

    def flaky(message_id):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("store unavailable")
        return real_get_message(message_id)

    client.store.get_message = flaky
    result = _download_attachment_fallback(client, msg_id, att["id"])
    assert Path(result["path"]).read_bytes() == PNG
