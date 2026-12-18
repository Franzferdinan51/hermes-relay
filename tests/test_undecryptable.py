"""Regression: an incoming message that cannot be decrypted locally
must surface a visible placeholder + a log line, never a silent
empty body.

Root cause of the 2026-12-15..18 Windows outage: the Hermes PM env
serving the Relay plugin had no pqcrypto (pq.BACKEND was None), so
identity.decrypt_from raised for EVERY incoming message, _open_in
swallowed the exception, and every UI rendered a blank bubble with
no error anywhere.
"""
import json
import logging

from hermes_relay.client import UNDECRYPTABLE_BODY, RelayClient
from tests.helpers import Peer


def _garbage_msg(client, msg_id="f" * 32):
    ident = client.identity
    return {
        "id": msg_id,
        "peer": ident.sign_pub_b64,
        "direction": "in",
        "ts": 1797619318.0,
        "status": "unread",
        # Valid JSON, undecryptable content: decrypt_from must raise.
        "wire_ct": json.dumps({"garbage": True}),
        "peer_box": ident.box_pub_b64,
        "local_ct": None,
        "receipt_sig": None,
        "group_id": None,
    }


def test_open_in_failure_logs_with_message_id(tmp_path, caplog):
    peer = Peer(tmp_path / "solo", "Solo", start_daemon=False)
    msg = _garbage_msg(peer.client)
    with caplog.at_level(logging.WARNING, logger="hermes_relay.client"):
        assert peer.client._open_in(msg) is None
    assert any(
        msg["id"] in r.message and r.levelno >= logging.WARNING
        for r in caplog.records
    ), "decrypt failure must be logged with the message id"


def test_present_shows_placeholder_not_empty_body(tmp_path):
    peer = Peer(tmp_path / "solo", "Solo", start_daemon=False)
    msg = _garbage_msg(peer.client)
    presented = peer.client._present(msg)
    assert presented["body"] == UNDECRYPTABLE_BODY
    assert presented["body"] == "(undecryptable message)"
    enriched = peer.client._enrich_peer(dict(presented))
    assert enriched["preview"] == UNDECRYPTABLE_BODY


def test_account_info_reports_pq_backend(tmp_path):
    peer = Peer(tmp_path / "solo", "Solo", start_daemon=False)
    info = RelayClient(peer.home).account_info()
    assert "pq_backend" in info
