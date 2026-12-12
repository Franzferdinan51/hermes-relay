"""Attachment blobs: chunked streaming encryption + content-addressed
ciphertext storage.

A message attachment never travels inside the envelope JSON (a 500 MB
video base64'd into a signed payload would be absurd). Instead:

- the file is encrypted with a fresh random per-attachment data key
  using a chunked SecretBox stream (1 MiB plaintext frames), so
  neither side ever holds a whole file — or a whole ciphertext — in
  memory;
- the ciphertext lands in ``<home>/blobs/<sha256(ciphertext)>`` on
  both sides (content-addressed, so re-pushes are idempotent and the
  storage key is self-certifying: the daemon re-hashes what it
  received and discards anything that doesn't match the ticket);
- the data key is hybrid-wrapped (X25519 + ML-KEM, §3 of the
  protocol) into the message's encrypted inner payload, next to the
  plaintext SHA-256 that makes the attachment tamper-evident after
  decryption.

Stream format: a 24-byte base nonce, then frames of
``[4-byte BE length][frame ciphertext]``. Frame *i* encrypts up to
``CHUNK`` plaintext bytes with the base nonce whose last 8 bytes are
XORed with *i*. Each frame carries the SecretBox 16-byte MAC, so a
flipped bit anywhere fails that frame's open — corruption is loud,
never silent.
"""

from __future__ import annotations

import hashlib
import os
import struct
import tempfile
from pathlib import Path

import nacl.bindings
import nacl.utils

CHUNK = 1 << 20                    # 1 MiB plaintext per frame
_FRAME_OVERHEAD = 16               # SecretBox MAC bytes per frame
_HEADER = 24                       # base nonce length


class BlobError(Exception):
    pass


class BlobTooLarge(BlobError):
    """A stream exceeded the byte limit enforced while writing it."""


class BlobCorrupt(BlobError):
    """Ciphertext failed its MAC, or plaintext failed its SHA-256."""


def ct_size_for(plain_size: int) -> int:
    """Exact ciphertext size for a plaintext of *plain_size* bytes."""
    frames = max(1, -(-plain_size // CHUNK))
    return _HEADER + frames * 4 + plain_size + frames * _FRAME_OVERHEAD


def ct_cap_for(max_plain: int) -> int:
    """The largest ciphertext a sender may legitimately produce under
    a plaintext cap of *max_plain* bytes."""
    return ct_size_for(max_plain)


def _frame_nonce(base: bytes, index: int) -> bytes:
    tail = (int.from_bytes(base[16:24], "big") ^ index).to_bytes(8, "big")
    return base[:16] + tail


def encrypt_stream(fin, fout, key: bytes) -> tuple[int, str]:
    """Encrypt *fin* into *fout* under *key*, streaming.
    Returns (plaintext_size, sha256_hex_of_plaintext)."""
    base = nacl.utils.random(_HEADER)
    fout.write(base)
    hasher = hashlib.sha256()
    total = 0
    index = 0
    while True:
        chunk = fin.read(CHUNK)
        if not chunk:
            break
        hasher.update(chunk)
        total += len(chunk)
        ct = nacl.bindings.crypto_secretbox_easy(
            chunk, _frame_nonce(base, index), key)
        fout.write(struct.pack(">I", len(ct)))
        fout.write(ct)
        index += 1
    return total, hasher.hexdigest()


def decrypt_stream(fin, fout, key: bytes) -> tuple[int, str]:
    """Decrypt a stream produced by :func:`encrypt_stream`, streaming.
    Returns (plaintext_size, sha256_hex_of_plaintext).
    Raises BlobCorrupt on any MAC failure or truncation."""
    base = fin.read(_HEADER)
    if len(base) != _HEADER:
        raise BlobCorrupt("blob too short for its header")
    hasher = hashlib.sha256()
    total = 0
    index = 0
    while True:
        raw_len = fin.read(4)
        if not raw_len:
            break
        if len(raw_len) != 4:
            raise BlobCorrupt("truncated frame header")
        (flen,) = struct.unpack(">I", raw_len)
        if flen < _FRAME_OVERHEAD or flen > CHUNK + _FRAME_OVERHEAD:
            raise BlobCorrupt("frame length out of range")
        ct = fin.read(flen)
        if len(ct) != flen:
            raise BlobCorrupt("truncated frame")
        try:
            chunk = nacl.bindings.crypto_secretbox_open_easy(
                ct, _frame_nonce(base, index), key)
        except Exception as exc:
            raise BlobCorrupt(f"frame {index} failed its MAC") from exc
        hasher.update(chunk)
        total += len(chunk)
        fout.write(chunk)
        index += 1
    return total, hasher.hexdigest()


class BlobStore:
    """Content-addressed ciphertext files under ``<home>/blobs/``."""

    def __init__(self, home):
        self.dir = Path(home) / "blobs"
        self.dir.mkdir(parents=True, exist_ok=True)

    def path(self, blob_id: str) -> Path:
        return self.dir / blob_id

    def has(self, blob_id: str) -> bool:
        return bool(blob_id) and self.path(blob_id).is_file()

    def size(self, blob_id: str) -> int:
        try:
            return self.path(blob_id).stat().st_size
        except OSError:
            return 0

    def delete(self, blob_id: str) -> bool:
        try:
            self.path(blob_id).unlink()
            return True
        except OSError:
            return False

    def put_stream(self, fin, limit: int) -> tuple[str, int]:
        """Store raw ciphertext streamed from *fin*, enforcing *limit*
        DURING the transfer: the moment the running count passes the
        limit the partial file is discarded and BlobTooLarge raised —
        an over-cap stream never lands. Returns (blob_id, size) where
        blob_id is the SHA-256 of the stored ciphertext."""
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".incoming-")
        hasher = hashlib.sha256()
        total = 0
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = fin.read(1 << 18)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > limit:
                        raise BlobTooLarge(
                            f"blob stream exceeded the {limit}-byte cap")
                    hasher.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        blob_id = hasher.hexdigest()
        final = self.path(blob_id)
        if final.exists():
            # Same content-addressed bytes already stored — idempotent.
            os.unlink(tmp)
        else:
            os.replace(tmp, final)
        return blob_id, total

    def put_encrypted_file(self, src, key: bytes) -> tuple[str, int, str, int]:
        """Encrypt the local file at *src* under *key* into the store,
        streaming. Returns (blob_id, plain_size, sha256_plain, ct_size)."""
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".encrypting-")
        os.close(fd)
        tmp_path = Path(tmp)
        try:
            with open(src, "rb") as fin, open(tmp_path, "wb") as fout:
                plain_size, sha_plain = encrypt_stream(fin, fout, key)
            ct_hasher = hashlib.sha256()
            ct_size = 0
            with open(tmp_path, "rb") as fin:
                while True:
                    chunk = fin.read(1 << 18)
                    if not chunk:
                        break
                    ct_hasher.update(chunk)
                    ct_size += len(chunk)
            blob_id = ct_hasher.hexdigest()
            final = self.path(blob_id)
            if final.exists():
                tmp_path.unlink()
            else:
                os.replace(tmp_path, final)
            return blob_id, plain_size, sha_plain, ct_size
        except BaseException:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise

    def decrypt_to(self, blob_id: str, key: bytes, out_path,
                   expect_sha256: str | None = None) -> tuple[int, str]:
        """Decrypt blob *blob_id* to *out_path*, streaming, verifying
        the plaintext SHA-256 when given. On any failure the partial
        output is removed and BlobCorrupt raised — a corrupt
        attachment is never left looking whole."""
        src = self.path(blob_id)
        if not src.is_file():
            raise BlobError(f"blob {blob_id[:12]}… is not stored locally")
        out_path = Path(out_path)
        try:
            with open(src, "rb") as fin, open(out_path, "wb") as fout:
                size, sha = decrypt_stream(fin, fout, key)
        except BaseException:
            try:
                out_path.unlink()
            except OSError:
                pass
            raise
        if expect_sha256 and sha != expect_sha256:
            try:
                out_path.unlink()
            except OSError:
                pass
            raise BlobCorrupt(
                "attachment failed its SHA-256 check (expected "
                f"{expect_sha256[:12]}…, got {sha[:12]}…) — refusing "
                "the corrupted bytes")
        return size, sha
