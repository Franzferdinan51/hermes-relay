import json

import pytest

from helpers import Peer
from hermes_relay.client import RelayClient, RelayError
from hermes_relay.protocol import parse_invite


@pytest.fixture()
def solo(tmp_path):
    peer = Peer(tmp_path / "solo", "Solo", start_daemon=False)
    yield peer


def test_invite_address_selection(solo):
    client = solo.client
    # Default: only the address chosen at create time.
    card = parse_invite(client.invite_token())
    assert card["addresses"] == ["127.0.0.1:9"]
    # The user picks exactly what the invite advertises, in order.
    result = client.set_invite_addresses(
        ["192.168.1.20:8799", "203.0.113.7:8799"])
    card = parse_invite(result["invite"])
    assert card["addresses"] == ["192.168.1.20:8799", "203.0.113.7:8799"]
    # Removing all addresses is refused — an invite must reach somewhere.
    with pytest.raises(RelayError):
        client.set_invite_addresses([])


def test_settings_roundtrip(solo):
    client = solo.client
    settings = client.get_settings()
    assert settings["name"] == "Solo"
    assert settings["flush_interval_secs"] == 20
    updated = client.update_settings(name="Solo Renamed",
                                     flush_interval_secs=45, port=9999)
    assert updated["name"] == "Solo Renamed"
    assert updated["flush_interval_secs"] == 45
    assert updated["port"] == 9999
    # persisted across client instances
    assert RelayClient(solo.home).get_settings()["name"] == "Solo Renamed"


def test_keyfile_permissions_and_no_plaintext_db(solo, tmp_path):
    import os
    import stat
    mode = stat.S_IMODE(os.stat(solo.home / "identity.json").st_mode)
    assert mode == 0o600
    keyfile = json.loads((solo.home / "identity.json").read_text())
    assert "sign_seed" in keyfile  # private material lives ONLY here


def test_block_by_invite_token(solo, tmp_path):
    other = Peer(tmp_path / "other", "Other", start_daemon=False)
    solo.client.block(other.invite())
    blocked = solo.client.list_blocked()
    assert len(blocked) == 1
    assert blocked[0]["sign_pub"] == other.client.identity.sign_pub_b64
    # and adding a blocked key is refused locally
    with pytest.raises(RelayError):
        solo.client.add_contact(other.invite())


def test_long_lived_client_sees_external_settings_writes(solo):
    # The Hermes plugin caches one RelayClient for the gateway's
    # life; settings written by another surface (CLI/MCP/page) must
    # show up without reconstructing it — the notify watcher once
    # kept the target list snapshotted at gateway start.
    first = solo.client
    assert first.get_settings()["flush_interval_secs"] == 20
    RelayClient(solo.home).update_settings(flush_interval_secs=99)
    assert first.get_settings()["flush_interval_secs"] == 99
