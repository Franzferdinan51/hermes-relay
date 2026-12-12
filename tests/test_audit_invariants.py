"""Independent audit probes (2026-12-12): the v1 security invariants,
exercised live rather than inferred from the code.

  (a) no plaintext message storage anywhere in the data dir
  (a2) a queued add-by-ID intro is not stored in plaintext either
  (b) mutual-add gate: strangers and declined requesters cannot deliver
  (c) blocking: a blocked key's messages AND requests silently drop
  (d) keyfile 0600 / home 0700; no keys or plaintext in any file/log
  (e) daemon binds localhost by default
  (f) no Tailscale dependency in the code
  (g) export works; delete-account wipes keys + data completely
"""

import os
import stat
from pathlib import Path

from hermes_relay.client import RelayClient
from hermes_relay.daemon import RelayDaemon
from hermes_relay.discovery import FakeDHT
from hermes_relay.protocol import build_message_envelope
from hermes_relay.transport import send_first

from helpers import Peer, befriend, make_peers

MSG = "AUDITMARKER-message-7f3d9c"
INTRO = "AUDITMARKER-intro-51be02"
REPO = Path(__file__).resolve().parent.parent


def _all_bytes(home: Path) -> bytes:
    out = b""
    for p in sorted(Path(home).rglob("*")):
        if p.is_file():
            out += p.read_bytes()
    return out


def _deliver_raw(sender_peer, recipient_peer, body=MSG):
    """Craft a properly encrypted+signed envelope from sender to
    recipient and POST it straight at the recipient's daemon, bypassing
    the sender's client-side contact checks (an attacker would)."""
    card = {
        "sign_pub": recipient_peer.client.identity.sign_pub_b64,
        "box_pub": recipient_peer.client.identity.box_pub_b64,
        "mlkem_pub": recipient_peer.client.keyfile["mlkem_pub"],
        "mldsa_pub": recipient_peer.client.keyfile["mldsa_pub"],
    }
    envelope, _inner = build_message_envelope(
        sender_peer.client.identity, card, body)
    return send_first([f"127.0.0.1:{recipient_peer.port}"],
                      "/v1/message", envelope)


def test_a_no_plaintext_anywhere(tmp_path):
    a, b = make_peers(tmp_path)
    befriend(a, b)
    a.client.send("Bob", MSG)
    b.client.send("Alice", MSG + "-reply")
    assert b.client.inbox()[0]["body"] == MSG  # delivery really happened
    for peer in (a, b):
        blob = _all_bytes(peer.home)
        assert MSG.encode() not in blob
        assert (MSG + "-reply").encode() not in blob


def test_a2_pending_lookup_intro_not_plaintext(tmp_path):
    dht = FakeDHT()
    carol = Peer(tmp_path / "carol", "Carol", dht=dht)
    ghost = Peer(tmp_path / "ghost", "Ghost", start_daemon=False, dht=FakeDHT())
    # Carol's discovery cannot resolve Ghost's ID -> intent is queued.
    result = carol.client.add_contact_by_id(ghost.relay_id(), intro=INTRO)
    assert result["status"] == "pending_resolution"
    assert INTRO.encode() not in _all_bytes(carol.home)


def test_a3_queued_intro_still_delivers_after_resolution(tmp_path):
    carol = Peer(tmp_path / "carol", "Carol", dht=FakeDHT())
    shared = FakeDHT()
    ghost = Peer(tmp_path / "ghost", "Ghost", dht=shared)
    result = carol.client.add_contact_by_id(ghost.relay_id(), intro=INTRO)
    assert result["status"] == "pending_resolution"
    # Owner-facing listing shows the intro, not the ciphertext.
    assert carol.client.pending_lookups()[0]["intro"] == INTRO
    # Discovery comes back; the daemon's retry must send the real intro.
    ghost.publish_discovery()
    carol.daemon.discovery = shared
    carol.daemon.flush_outbox_once()
    reqs = ghost.client.list_requests()
    assert len(reqs) == 1 and reqs[0]["intro"] == INTRO


def test_a4_legacy_plaintext_intro_migrated_on_open(tmp_path):
    home = tmp_path / "legacy"
    client = RelayClient.create(home, name="Legacy")
    # Simulate pre-fix rows: raw plaintext, incl. one that merely
    # *starts* with the encryption marker.
    client.store.add_pending_lookup("relay_id", "hr_legacy1", INTRO)
    client.store.add_pending_lookup("relay_id", "hr_legacy2",
                                    "enc1:looks-marked-but-is-text")
    client.store.close()
    reopened = RelayClient(home)
    blob = _all_bytes(home)
    assert INTRO.encode() not in blob
    assert b"looks-marked-but-is-text" not in blob
    intros = {r["target"]: r["intro"]
              for r in reopened.pending_lookups()}
    assert intros["hr_legacy1"] == INTRO
    assert intros["hr_legacy2"] == "enc1:looks-marked-but-is-text"


def test_b_stranger_and_declined_cannot_deliver(tmp_path):
    a, b = make_peers(tmp_path)
    # Stranger: never added at all.
    code, resp = _deliver_raw(a, b)
    assert code == 202 and "receipt" not in (resp or {})
    assert b.client.inbox() == []
    # Declined requester: asks, is declined, still cannot deliver.
    a.client.add_contact(b.invite(), intro="please")
    reqs = b.client.list_requests()
    assert len(reqs) == 1
    assert b.client.decline_request(reqs[0]["id"])
    code, resp = _deliver_raw(a, b)
    assert code == 202 and "receipt" not in (resp or {})
    assert b.client.inbox() == []


def test_c_blocked_key_silently_dropped(tmp_path):
    a, b = make_peers(tmp_path)
    befriend(a, b)
    b.client.block("Alice")
    # Message from the blocked key: generic drop, nothing in the inbox.
    code, resp = _deliver_raw(a, b)
    assert code == 202 and "receipt" not in (resp or {})
    assert b.client.inbox() == []
    # Fresh contact request from the blocked key: also silently dropped.
    a.client.add_contact(b.invite(), intro="let me back in")
    assert b.client.list_requests() == []


def test_d_keyfile_perms_and_no_key_leak(tmp_path):
    a, b = make_peers(tmp_path)
    befriend(a, b)
    a.client.send("Bob", MSG)
    for peer in (a, b):
        keyfile = peer.home / "identity.json"
        assert stat.S_IMODE(os.stat(keyfile).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(peer.home).st_mode) == 0o700
        seed = peer.client.keyfile["sign_seed"].encode()
        local = peer.client.keyfile["local_key"].encode()
        for p in Path(peer.home).rglob("*"):
            if p.is_file() and p.name != "identity.json":
                data = p.read_bytes()
                assert seed not in data and local not in data
                assert MSG.encode() not in data


def test_e_daemon_binds_localhost_by_default(tmp_path):
    home = tmp_path / "solo"
    RelayClient.create(home, name="Solo")
    daemon = RelayDaemon(home)
    try:
        assert daemon.host == "127.0.0.1"
    finally:
        daemon.store.close()


def test_f_no_tailscale_dependency_in_code():
    hits = []
    for ext in ("*.py", "*.js", "*.yaml", "*.toml"):
        for p in (REPO / "hermes_relay").rglob(ext):
            if "tailscale" in p.read_text(errors="ignore").lower():
                hits.append(str(p))
        for p in (REPO / "hermes_plugin").rglob(ext):
            if "tailscale" in p.read_text(errors="ignore").lower():
                hits.append(str(p))
    assert hits == []


def test_g_export_and_delete_account(tmp_path):
    a, b = make_peers(tmp_path)
    befriend(a, b)
    a.client.send("Bob", MSG)
    exported = a.client.export(fmt="json")
    assert MSG in exported  # export is the explicit plaintext exception
    home = Path(a.home)
    a.client.delete_account()
    assert not home.exists()
