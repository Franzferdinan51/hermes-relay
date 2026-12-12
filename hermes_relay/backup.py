"""Passphrase-encrypted backup / recovery for the account keyfile.

A backup is a single JSON envelope holding the account's ``identity.json``
contents — and nothing else — encrypted under a user passphrase
(scrypt KDF + NaCl SecretBox).

WARNING: the backup contains the account's private keys encrypted under
the passphrase — anyone with the file + passphrase owns the account.
Treat the backup file like a key: keep it somewhere private, and use a
passphrase you will not forget (there is no recovery if you lose it).

The ``fingerprint`` and ``name`` fields in the envelope are
public-derived metadata: they let you identify which account a backup
belongs to without decrypting it. They reveal nothing secret.

Contacts and message history live in ``relay.db``, not in the keyfile,
so a backup/restore only ever touches the account's keys.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import nacl.exceptions
import nacl.secret
import nacl.utils

from .crypto import b64d, b64e
from .identity import KEYFILE, _identity_from_keyfile, load_keyfile_at

FORMAT = "hermes-relay-backup"
VERSION = 1
KDF = "scrypt"
_SCRYPT_N = 32768
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 128 * 1024 * 1024
_MIN_PASSPHRASE_LEN = 8

_REQUIRED_KEYFILE_FIELDS = {
    "sign_seed", "box_seed", "mlkem_secret", "mldsa_secret", "local_key",
}


def _derive_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32,
        maxmem=_SCRYPT_MAXMEM)


def _parse_envelope(backup_text) -> dict:
    """Parse and validate the envelope structure (no decryption)."""
    try:
        envelope = json.loads(backup_text)
    except (ValueError, TypeError) as exc:
        raise ValueError("backup is not valid JSON") from exc
    if not isinstance(envelope, dict):
        raise ValueError("backup is not a JSON object")
    if envelope.get("format") != FORMAT:
        raise ValueError("not a hermes-relay backup file")
    if envelope.get("version") != VERSION:
        raise ValueError(
            f"unsupported backup version: {envelope.get('version')!r}")
    if envelope.get("kdf") != KDF:
        raise ValueError(f"unsupported backup kdf: {envelope.get('kdf')!r}")
    return envelope


def create_backup(home, passphrase: str) -> str:
    """Encrypt the keyfile at *home* under *passphrase*.

    Returns the backup envelope as JSON text. Raises ValueError if the
    passphrase is empty or shorter than 8 characters.
    """
    if not passphrase or len(passphrase) < _MIN_PASSPHRASE_LEN:
        raise ValueError(
            f"backup passphrase must be at least "
            f"{_MIN_PASSPHRASE_LEN} characters")
    data = load_keyfile_at(home)
    identity = _identity_from_keyfile(data)
    plaintext = json.dumps(data, separators=(",", ":")).encode("utf-8")
    salt = nacl.utils.random(16)
    key = _derive_key(passphrase, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    box = nacl.secret.SecretBox(key)
    envelope = {
        "format": FORMAT,
        "version": VERSION,
        "kdf": KDF,
        "scrypt": {"n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P,
                   "salt": b64e(salt)},
        "fingerprint": identity.fingerprint,
        "name": identity.name,
        "created_at": int(time.time()),
        "ct": b64e(bytes(box.encrypt(plaintext))),
    }
    return json.dumps(envelope, indent=2) + "\n"


def restore_backup(home, backup_text, passphrase: str,
                   force: bool = False) -> dict:
    """Decrypt *backup_text* and write the keyfile into *home*.

    Refuses to overwrite an existing ``identity.json`` unless
    *force* is true (FileExistsError). A wrong passphrase or a corrupted
    backup raises ValueError. Returns {"fingerprint": ..., "name": ...}
    for the restored account.
    """
    envelope = _parse_envelope(backup_text)
    try:
        params = envelope["scrypt"]
        salt = b64d(params["salt"])
        n, r, p = int(params["n"]), int(params["r"]), int(params["p"])
        ciphertext = b64d(envelope["ct"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("malformed backup envelope") from exc
    # The KDF parameters come from the (untrusted) backup file: bound them
    # so a hostile backup can't turn restore into a memory/CPU bomb.
    # scrypt's cost is ~n*r*p and its memory ~128*n*r bytes; cap both
    # (our own backups use n=2**15, r=8, p=1 — product 2**18).
    if n < 2 or n > 2 ** 17 or (n & (n - 1)) != 0 \
            or not (1 <= r <= 16) or not (1 <= p <= 4) \
            or n * r * p > 2 ** 21 or n * r > 2 ** 19 \
            or not (8 <= len(salt) <= 64):
        raise ValueError("malformed backup envelope: bad scrypt parameters")
    if not passphrase:
        raise ValueError("wrong passphrase or corrupted backup")
    key = _derive_key(passphrase, salt, n, r, p)
    box = nacl.secret.SecretBox(key)
    try:
        plaintext = box.decrypt(ciphertext)
    except nacl.exceptions.CryptoError as exc:
        raise ValueError("wrong passphrase or corrupted backup") from exc
    try:
        data = json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("backup does not contain a valid keyfile") from exc
    if not isinstance(data, dict) or \
            not _REQUIRED_KEYFILE_FIELDS.issubset(data):
        raise ValueError("backup does not contain a valid keyfile")
    # Validate the payload FULLY before anything is written: the identity
    # must construct (all public fields present and well-formed) and its
    # fingerprint must match the envelope's — a bad payload must never
    # replace a working keyfile, even under force.
    try:
        identity = _identity_from_keyfile(data)
    except Exception as exc:
        raise ValueError("backup does not contain a valid keyfile") from exc
    if identity.fingerprint != envelope.get("fingerprint"):
        raise ValueError("backup fingerprint does not match its keyfile")

    home = Path(home)
    path = home / KEYFILE
    if path.exists() and not force:
        raise FileExistsError(
            f"an account already exists at {path} — "
            f"pass force=True / --force to overwrite its keys")
    home.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home, 0o700)
    except OSError:
        pass
    # Write to a temp file then rename, exactly like
    # identity.save_identity_at, so a crash can't leave a torn keyfile.
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(plaintext)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write writing restored keyfile")
            view = view[written:]
    except BaseException:
        os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return {"fingerprint": identity.fingerprint, "name": identity.name}


def inspect_backup(backup_text) -> dict:
    """Return {fingerprint, name, created_at} from a backup envelope —
    public-derived metadata only; no passphrase needed (or accepted)."""
    envelope = _parse_envelope(backup_text)
    try:
        return {
            "fingerprint": envelope["fingerprint"],
            "name": envelope["name"],
            "created_at": envelope["created_at"],
        }
    except KeyError as exc:
        raise ValueError("malformed backup envelope") from exc
