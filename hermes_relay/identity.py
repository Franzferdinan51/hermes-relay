"""Local identity storage.

The data home (default ``~/.hermes-relay``, override with the
``HERMES_RELAY_HOME`` environment variable) holds exactly two sensitive
files:

  * ``identity.json`` — the keyfile: both private key seeds + the local
    at-rest data key. Written with mode 0600 inside a 0700 directory.
  * ``relay.db`` — SQLite store. Message bodies in it are ciphertext only.

Private keys are never logged, never put in invites, and never leave the
machine. Deleting the account means deleting this directory.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import nacl.public
import nacl.signing
import nacl.utils

from . import pq
from .crypto import Identity, b64d, b64e

KEYFILE = "identity.json"
DBFILE = "relay.db"
PIDFILE = "daemon.pid"


def data_home() -> Path:
    override = os.environ.get("HERMES_RELAY_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".hermes-relay"


def ensure_home() -> Path:
    home = data_home()
    home.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home, 0o700)
    except OSError:
        pass
    return home


def keyfile_path() -> Path:
    return data_home() / KEYFILE


def account_exists() -> bool:
    return keyfile_path().exists()


def _write_keyfile(path: Path, data: dict) -> None:
    """Atomically replace *path* with *data* at mode 0600.

    Writes the whole payload in a loop (os.write may be short), fsyncs the
    temp file, then renames it into place so a crash can never leave a torn
    keyfile. Shared by every keyfile writer (create, PQ upgrade, settings
    updates).
    """
    payload = json.dumps(data, indent=2).encode("utf-8")
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write to keyfile")
            view = view[written:]
        try:
            os.fsync(fd)
        except OSError:
            pass
    except BaseException:
        try:
            os.close(fd)
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass
        raise
    os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def save_identity(identity: Identity, *, addresses=None,
                  port: int = 8799, bind: str = "127.0.0.1") -> Path:
    return save_identity_at(data_home(), identity, addresses=addresses,
                            port=port, bind=bind)


def save_identity_at(home, identity: Identity, *, addresses=None,
                     port: int = 8799, bind: str = "127.0.0.1") -> Path:
    """Write the keyfile with owner-only permissions (0600).

    ``addresses`` is the ordered list of candidate addresses peers should
    try to reach us at (any mix of LAN / public / VPN / loopback).
    """
    home = Path(home)
    home.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home, 0o700)
    except OSError:
        pass
    path = home / KEYFILE
    addrs = [a for a in (addresses or []) if a]
    data = {
        "version": 2,
        "name": identity.name,
        "sign_seed": b64e(bytes(identity.sign_key)),
        "box_seed": b64e(bytes(identity.box_key)),
        # Post-quantum key material (ML-KEM-768 + ML-DSA-65). Secret keys
        # live only in this 0600 keyfile; publics go in invites/cards.
        "mlkem_pub": b64e(identity.mlkem_pk),
        "mlkem_secret": b64e(identity.mlkem_sk),
        "mldsa_pub": b64e(identity.mldsa_pk),
        "mldsa_secret": b64e(identity.mldsa_sk),
        # Random local key used to encrypt *our own sent* message bodies at
        # rest (received bodies stay as wire ciphertext). Lives only here.
        "local_key": b64e(nacl.utils.random(32)),
        "addresses": addrs,
        "address": addrs[0] if addrs else "",
        "port": port,
        "bind": bind,
        # Store-and-forward retry cadence for the daemon's outbox flush.
        "flush_interval_secs": 20,
    }
    _write_keyfile(path, data)
    return path


def load_keyfile() -> dict:
    path = keyfile_path()
    if not path.exists():
        raise FileNotFoundError(
            f"no hermes-relay account at {path} — run `hermes-relay init` first")
    return json.loads(path.read_text(encoding="utf-8"))


def _identity_from_keyfile(data: dict) -> Identity:
    return Identity(
        sign_key=nacl.signing.SigningKey(b64d(data["sign_seed"])),
        box_key=nacl.public.PrivateKey(b64d(data["box_seed"])),
        mlkem_pk=b64d(data["mlkem_pub"]),
        mlkem_sk=b64d(data["mlkem_secret"]),
        mldsa_pk=b64d(data["mldsa_pub"]),
        mldsa_sk=b64d(data["mldsa_secret"]),
        name=data.get("name", ""),
    )


def _ensure_pq_material(home: Path, data: dict) -> dict:
    """Keyfiles written before PQ support (version 1) gain freshly
    generated ML-KEM/ML-DSA keys on first load, keeping the classical
    keys (and thus the account) intact. The fingerprint changes — it
    covers all four public keys — which is the honest signal that the
    identity's key material changed."""
    if data.get("mlkem_secret") and data.get("mldsa_secret"):
        return data
    mlkem_pk, mlkem_sk = pq.mlkem_keygen()
    mldsa_pk, mldsa_sk = pq.mldsa_keygen()
    data.update({
        "version": 2,
        "mlkem_pub": b64e(mlkem_pk), "mlkem_secret": b64e(mlkem_sk),
        "mldsa_pub": b64e(mldsa_pk), "mldsa_secret": b64e(mldsa_sk),
    })
    _write_keyfile(home / KEYFILE, data)
    return data


def load_identity() -> Identity:
    data = _ensure_pq_material(data_home(), load_keyfile())
    return _identity_from_keyfile(data)


# Non-key fields update_keyfile_at / update_keyfile may write. The
# notify* fields MUST stay in this set: client.update_settings() writes
# through here, and a field missing from the allowlist is silently
# dropped — notification settings set via CLI/MCP/plugin never
# persisted until they were added (regression-tested in
# tests/test_notify_targets.py).
SETTINGS_FIELDS = {"name", "address", "addresses", "port", "bind",
                   "flush_interval_secs", "discovery",
                   "discovery_interval_secs",
                   "notify", "notify_poll_secs", "notify_platform",
                   "notify_chat_id", "notify_user_id", "notify_targets",
                   "max_attachment_mb", "max_message_attachments_mb"}


def _apply_fields(data: dict, fields: dict, allowed: set) -> None:
    for key, value in fields.items():
        if key not in allowed:
            continue
        if key == "notify_targets" and value is None:
            # None means "clear the stored list" — the effective
            # targets are then derived from the legacy fields again.
            data.pop("notify_targets", None)
        else:
            data[key] = value


def update_keyfile_at(home, **fields) -> dict:
    """Update non-key fields in the keyfile at *home*, preserving keys."""
    home = Path(home)
    data = load_keyfile_at(home)
    _apply_fields(data, fields, SETTINGS_FIELDS)
    if "addresses" in fields:
        addrs = [a for a in (fields["addresses"] or []) if a]
        data["addresses"] = addrs
        data["address"] = addrs[0] if addrs else ""
    _write_keyfile(home / KEYFILE, data)
    return data


def load_keyfile_at(home) -> dict:
    path = Path(home) / KEYFILE
    if not path.exists():
        raise FileNotFoundError(f"no hermes-relay account at {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_identity_at(home) -> Identity:
    data = _ensure_pq_material(Path(home), load_keyfile_at(home))
    return _identity_from_keyfile(data)


def addresses_of(keyfile: dict) -> list:
    """Ordered candidate addresses from a keyfile dict (with back-compat
    for a lone ``address`` field)."""
    addrs = keyfile.get("addresses") or []
    if not addrs and keyfile.get("address"):
        addrs = [keyfile["address"]]
    return list(addrs)


def update_keyfile(**fields) -> dict:
    """Update non-key fields (name/addresses/port/bind/settings)
    preserving keys."""
    data = load_keyfile()
    _apply_fields(data, fields, SETTINGS_FIELDS)
    _write_keyfile(keyfile_path(), data)
    return data
