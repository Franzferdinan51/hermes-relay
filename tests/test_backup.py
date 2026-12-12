"""Key backup / recovery flow.

A backup is the account keyfile ONLY, encrypted under a passphrase
(scrypt + SecretBox). These tests prove the roundtrip preserves the
account (fingerprint + decryptable history), that a wrong passphrase or
a tampered ciphertext fails, that no secret material leaks into the
backup text, and that restore never silently overwrites live keys.
"""

import json
import os
import stat
import time

import pytest

from helpers import Peer, befriend, make_peers
from hermes_relay import cli
from hermes_relay.backup import (create_backup, inspect_backup,
                                 restore_backup)
from hermes_relay.client import RelayClient
from hermes_relay.identity import load_keyfile_at

PASSPHRASE = "correct horse battery staple"


def _wait_for(fn, timeout=10.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(interval)
    return False


@pytest.fixture()
def solo(tmp_path):
    return Peer(tmp_path / "solo", "Solo", start_daemon=False)


def test_roundtrip_restores_fingerprint_and_history(tmp_path):
    alice, bob = make_peers(tmp_path)
    try:
        befriend(alice, bob)
        alice.client.send("Bob", "a message worth keeping")
        assert _wait_for(lambda: len(bob.client.inbox()) == 1)
        bob.client.send("Alice", "and a reply worth keeping")
        assert _wait_for(lambda: len(alice.client.inbox()) == 1)

        fingerprint = alice.client.identity.fingerprint
        before = [m["body"] for m in RelayClient(alice.home).history()]
        assert before == ["a message worth keeping",
                          "and a reply worth keeping"]

        backup_text = create_backup(alice.home, PASSPHRASE)
        # Simulate losing the keyfile on the same machine (DB preserved).
        (alice.home / "identity.json").unlink()
        result = restore_backup(alice.home, backup_text, PASSPHRASE)
        assert result == {"fingerprint": fingerprint, "name": "Alice"}

        restored = RelayClient(alice.home)
        assert restored.identity.fingerprint == fingerprint
        after = [m["body"] for m in restored.history()]
        assert after == before
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_wrong_passphrase_fails(solo, tmp_path):
    backup_text = create_backup(solo.home, PASSPHRASE)
    with pytest.raises(ValueError):
        restore_backup(tmp_path / "newhome", backup_text,
                       "not the passphrase")


def test_tampered_ciphertext_fails(solo, tmp_path):
    envelope = json.loads(create_backup(solo.home, PASSPHRASE))
    ct = envelope["ct"]
    envelope["ct"] = ("A" if ct[0] != "A" else "B") + ct[1:]
    with pytest.raises(ValueError):
        restore_backup(tmp_path / "newhome", json.dumps(envelope),
                       PASSPHRASE)


def test_backup_contains_no_secret_material(solo):
    backup_text = create_backup(solo.home, PASSPHRASE)
    keyfile = load_keyfile_at(solo.home)
    for field in ("sign_seed", "box_seed", "mlkem_secret", "mldsa_secret",
                  "local_key"):
        assert keyfile[field] not in backup_text


def test_restore_refuses_overwrite_without_force(solo, tmp_path):
    backup_text = create_backup(solo.home, PASSPHRASE)
    with pytest.raises(FileExistsError):
        restore_backup(solo.home, backup_text, PASSPHRASE)
    result = restore_backup(solo.home, backup_text, PASSPHRASE, force=True)
    assert result["fingerprint"] == solo.client.identity.fingerprint


def test_short_passphrase_rejected(solo):
    with pytest.raises(ValueError):
        create_backup(solo.home, "short")
    with pytest.raises(ValueError):
        create_backup(solo.home, "")


def test_restored_keyfile_permissions(solo, tmp_path):
    backup_text = create_backup(solo.home, PASSPHRASE)
    new_home = tmp_path / "newhome"
    restore_backup(new_home, backup_text, PASSPHRASE)
    mode = stat.S_IMODE(os.stat(new_home / "identity.json").st_mode)
    assert mode == 0o600


def test_inspect_backup_metadata(solo):
    backup_text = create_backup(solo.home, PASSPHRASE)
    info = inspect_backup(backup_text)
    assert info["fingerprint"] == solo.client.identity.fingerprint
    assert info["name"] == "Solo"
    assert isinstance(info["created_at"], int)
    with pytest.raises(ValueError):
        inspect_backup("this is not a backup")


def test_cli_backup_and_restore(solo, tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_RELAY_BACKUP_PASSPHRASE", PASSPHRASE)
    backup_file = tmp_path / "backup.json"
    assert cli.main(["--home", str(solo.home), "backup",
                     "--out", str(backup_file)]) == 0
    assert backup_file.exists()
    assert stat.S_IMODE(os.stat(backup_file).st_mode) == 0o600

    home2 = tmp_path / "fresh"
    assert cli.main(["--home", str(home2), "restore",
                     "--in", str(backup_file)]) == 0
    restored = RelayClient(home2)
    assert restored.identity.fingerprint == \
        solo.client.identity.fingerprint
    assert restored.identity.name == "Solo"


def test_restore_rejects_hostile_scrypt_params(tmp_path):
    peer = Peer(tmp_path / "victim", "Victim", start_daemon=False)
    text = create_backup(peer.home, "correct horse battery")
    envelope = json.loads(text)
    envelope["scrypt"]["n"] = 2 ** 30  # CPU/memory bomb if honored
    with pytest.raises(ValueError):
        restore_backup(tmp_path / "newhome", json.dumps(envelope),
                       "correct horse battery")


def _encrypt_payload(payload: dict, passphrase: str) -> str:
    """Build a well-formed backup envelope around an arbitrary payload,
    the way create_backup would — for feeding restore doctored payloads."""
    import hashlib
    import nacl.secret
    from hermes_relay.backup import FORMAT, KDF, VERSION
    from hermes_relay.crypto import b64e
    salt = b"\x01" * 16
    key = hashlib.scrypt(passphrase.encode(), salt=salt, n=32768, r=8,
                         p=1, dklen=32, maxmem=128 * 1024 * 1024)
    ct = nacl.secret.SecretBox(key).encrypt(
        json.dumps(payload).encode("utf-8"))
    return json.dumps({
        "format": FORMAT, "version": VERSION, "kdf": KDF,
        "scrypt": {"n": 32768, "r": 8, "p": 1, "salt": b64e(salt)},
        "fingerprint": "AAAA-BBBB-CCCC-DDDD-EEEE", "name": "Doctored",
        "created_at": 0, "ct": b64e(bytes(ct)),
    })


def test_restore_invalid_payload_never_clobbers_keyfile(tmp_path):
    # Codex review 2026-12-12: payload validation must happen BEFORE the
    # keyfile is replaced — a doctored backup must not destroy a working
    # account even with force=True.
    peer = Peer(tmp_path / "victim", "Victim", start_daemon=False)
    before = (peer.home / "identity.json").read_bytes()
    data = load_keyfile_at(peer.home)
    del data["mlkem_pub"]  # secrets present, identity won't construct
    text = _encrypt_payload(data, "correct horse battery")
    with pytest.raises(ValueError):
        restore_backup(peer.home, text, "correct horse battery",
                       force=True)
    assert (peer.home / "identity.json").read_bytes() == before


def test_restore_fingerprint_mismatch_rejected(tmp_path):
    peer = Peer(tmp_path / "victim", "Victim", start_daemon=False)
    envelope = json.loads(create_backup(peer.home, "correct horse battery"))
    envelope["fingerprint"] = "AAAA-BBBB-CCCC-DDDD-EEEE"
    with pytest.raises(ValueError):
        restore_backup(tmp_path / "newhome", json.dumps(envelope),
                       "correct horse battery")
    assert not (tmp_path / "newhome" / "identity.json").exists()
