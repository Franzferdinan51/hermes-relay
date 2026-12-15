"""Cryptographic primitives for hermes-relay — hybrid classical + PQ.

Four keys per identity, two classical and two post-quantum:

  * Ed25519 signing key      — classical signature half.
  * ML-DSA-65 signing key    — post-quantum signature half (FIPS 204).
  * X25519 encryption key    — classical KEM/DH half.
  * ML-KEM-768 key           — post-quantum KEM half (FIPS 203).

Signatures are DUAL: every protocol object carries an Ed25519 signature
and an ML-DSA-65 signature over the same canonical bytes, and verifiers
require both. A peer cannot strip the PQ half — verification fails.

Encryption is a HYBRID KEM: the message key is HKDF-SHA256 over
(X25519 shared secret ‖ ML-KEM shared secret), used with XSalsa20-
Poly1305 (NaCl SecretBox). Content stays confidential if either half
holds — including against harvest-now-decrypt-later.

Everything signed is signed over a canonical JSON encoding (sorted keys,
compact separators) of the object *without* its ``sig``/``pq_sig``
fields, so any implementation can reproduce the exact bytes.
See docs/PROTOCOL.md.
"""

from __future__ import annotations

import base64
import hashlib
import hmac as hmac_mod
import json
from dataclasses import dataclass

import nacl.bindings
import nacl.exceptions
import nacl.public
import nacl.secret
import nacl.signing
import nacl.utils

from . import pq


# --------------------------------------------------------------------------
# base64 helpers (urlsafe, unpadded on the wire; tolerant on decode)
# --------------------------------------------------------------------------

def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    if isinstance(text, bytes):
        text = text.decode("ascii")
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def canonical_json(obj) -> bytes:
    """The exact bytes that get signed / hashed for a protocol object."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _unsigned(obj: dict) -> dict:
    return {k: v for k, v in obj.items() if k not in ("sig", "pq_sig")}


# --------------------------------------------------------------------------
# Hybrid KEM key derivation
# --------------------------------------------------------------------------

def _hkdf_sha256(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256 (stdlib hmac/hashlib)."""
    salt = b"\x00" * 32
    prk = hmac_mod.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac_mod.new(prk, block + info + bytes([counter]),
                             hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def _hybrid_key(ss_x25519: bytes, ss_mlkem: bytes) -> bytes:
    return _hkdf_sha256(ss_x25519 + ss_mlkem,
                        info=b"hermes-relay/hybrid-kem/v1")


# --------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------

@dataclass
class Identity:
    """A user's four keys. Private material never leaves this object
    except into the 0600 keyfile written by :mod:`hermes_relay.identity`."""

    sign_key: nacl.signing.SigningKey
    box_key: nacl.public.PrivateKey
    mlkem_pk: bytes
    mlkem_sk: bytes
    mldsa_pk: bytes
    mldsa_sk: bytes
    name: str = ""

    # -- public encodings -------------------------------------------------
    @property
    def sign_pub(self) -> bytes:
        return bytes(self.sign_key.verify_key)

    @property
    def box_pub(self) -> bytes:
        return bytes(self.box_key.public_key)

    @property
    def sign_pub_b64(self) -> str:
        return b64e(self.sign_pub)

    @property
    def box_pub_b64(self) -> str:
        return b64e(self.box_pub)

    @property
    def mlkem_pub_b64(self) -> str:
        return b64e(self.mlkem_pk)

    @property
    def mldsa_pub_b64(self) -> str:
        return b64e(self.mldsa_pk)

    @property
    def fingerprint(self) -> str:
        """Short human-checkable fingerprint over ALL FOUR public keys."""
        digest = hashlib.sha256(
            self.sign_pub + self.box_pub + self.mlkem_pk
            + self.mldsa_pk).digest()
        raw = base64.b32encode(digest).decode("ascii").rstrip("=")
        return "-".join(raw[i:i + 4] for i in range(0, 20, 4))

    def public_card(self, addresses=None) -> dict:
        """Everything a peer needs to reach/verify us. Public material only.

        ``addresses`` is an ordered candidate list (LAN, public, VPN, …) —
        senders try them in order until one answers.
        """
        card = {
            "name": self.name,
            "sign_pub": self.sign_pub_b64,
            "box_pub": self.box_pub_b64,
            "mlkem_pub": self.mlkem_pub_b64,
            "mldsa_pub": self.mldsa_pub_b64,
        }
        addrs = [a for a in (addresses or []) if a]
        if addrs:
            card["addresses"] = addrs
            card["address"] = addrs[0]  # primary, for simple displays
        return card

    # -- signing (dual: Ed25519 + ML-DSA-65) -------------------------------
    def sign(self, obj: dict) -> str:
        """Ed25519 signature over the canonical form of *obj*."""
        return b64e(bytes(self.sign_key.sign(
            canonical_json(_unsigned(obj))).signature))

    def sign_pq(self, obj: dict) -> str:
        """ML-DSA-65 signature over the same canonical bytes."""
        return b64e(pq.mldsa_sign(self.mldsa_sk,
                                  canonical_json(_unsigned(obj))))

    def sign_dual(self, obj: dict) -> dict:
        """Both signatures for *obj*: ``{"sig": ..., "pq_sig": ...}``."""
        return {"sig": self.sign(obj), "pq_sig": self.sign_pq(obj)}

    # -- encryption (hybrid KEM: X25519 + ML-KEM-768) ----------------------
    def encrypt_for(self, peer: dict, plaintext: bytes) -> dict:
        """Hybrid-encrypt *plaintext* to a peer card (needs ``box_pub``
        and ``mlkem_pub``). Returns ``{"kem_ct": ..., "ct": ...}``."""
        peer_box_pub = b64d(peer["box_pub"])
        ss_x = nacl.bindings.crypto_scalarmult(
            bytes(self.box_key), peer_box_pub)
        kem_ct, ss_pq = pq.mlkem_encaps(b64d(peer["mlkem_pub"]))
        box = nacl.secret.SecretBox(_hybrid_key(ss_x, ss_pq))
        return {"kem_ct": b64e(kem_ct),
                "ct": b64e(bytes(box.encrypt(plaintext)))}

    def decrypt_from(self, peer_box_pub_b64: str, blob: dict) -> bytes:
        """Hybrid-decrypt a blob produced by :meth:`encrypt_for`."""
        ss_x = nacl.bindings.crypto_scalarmult(
            bytes(self.box_key), b64d(peer_box_pub_b64))
        ss_pq = pq.mlkem_decaps(self.mlkem_sk, b64d(blob["kem_ct"]))
        box = nacl.secret.SecretBox(_hybrid_key(ss_x, ss_pq))
        return box.decrypt(b64d(blob["ct"]))


# --------------------------------------------------------------------------
# Forward secrecy: prekeys + the v2 key agreement (docs/PREKEYS.md)
#
# v1 above is static-to-static: a stolen keyfile decrypts all recorded
# traffic. v2 mixes in a recipient *signed prekey* (SPK, medium-term)
# and, when available, a *one-time prekey* (OPK, consumed per message),
# plus a fresh ephemeral sender key per message. Private prekey halves
# are NOT part of Identity — they live in the store, wrapped under the
# keyfile's local_key, and OPK private halves are hard-deleted on
# consumption (store.py), so a later keyfile compromise has nothing
# left to decrypt a consumed-OPK envelope with.
# --------------------------------------------------------------------------

@dataclass
class PrekeyPair:
    """One prekey pair (an SPK or an OPK): X25519 + ML-KEM-768 halves."""
    x_key: nacl.public.PrivateKey
    pq_pk: bytes
    pq_sk: bytes

    @property
    def x_pub(self) -> bytes:
        return bytes(self.x_key.public_key)

    @property
    def x_secret(self) -> bytes:
        return bytes(self.x_key)

    @property
    def x_pub_b64(self) -> str:
        return b64e(self.x_pub)

    @property
    def pq_pub_b64(self) -> str:
        return b64e(self.pq_pk)


def generate_prekey_pair() -> PrekeyPair:
    """A fresh X25519 + ML-KEM-768 pair, usable as an SPK or an OPK."""
    pq_pk, pq_sk = pq.mlkem_keygen()
    return PrekeyPair(x_key=nacl.public.PrivateKey.generate(),
                      pq_pk=pq_pk, pq_sk=pq_sk)


def _hybrid_key_v2(ss1: bytes, ss2: bytes, ss3: bytes | None,
                   ss_pq: bytes) -> bytes:
    """HKDF over ss1 ‖ ss2 ‖ ss3 ‖ ss_pq (ss3 omitted in SPK-only
    mode) with the v2 info string — domain-separated from v1, so a v1
    key can never coincide with a v2 key."""
    ikm = ss1 + ss2 + (ss3 or b"") + ss_pq
    return _hkdf_sha256(ikm, info=b"hermes-relay/hybrid-kem/v2")


def encrypt_for_v2(sender: Identity, spk_x_pub_b64: str,
                   spk_pq_pub_b64: str, plaintext: bytes,
                   opk: dict | None = None) -> dict:
    """v2-encrypt *plaintext* from *sender* to a recipient's prekeys.

    *spk_x_pub_b64* / *spk_pq_pub_b64* are the recipient's signed
    prekey publics. *opk*, when given, is ``{"x_pub": ..., "pq_pub":
    ...}`` (b64) for one of the recipient's one-time prekeys — the
    strong per-message mode; without it the envelope is SPK-only.
    Returns ``{"eph_pub": ..., "kem_ct": ..., "ct": ...}``; the
    caller (protocol.py) adds ``spk_id`` / ``opk_id``.
    """
    spk_x_pub = b64d(spk_x_pub_b64)
    eph = nacl.public.PrivateKey.generate()
    ss1 = nacl.bindings.crypto_scalarmult(bytes(eph), spk_x_pub)
    ss2 = nacl.bindings.crypto_scalarmult(bytes(sender.box_key), spk_x_pub)
    if opk is not None:
        ss3 = nacl.bindings.crypto_scalarmult(bytes(eph), b64d(opk["x_pub"]))
        kem_ct, ss_pq = pq.mlkem_encaps(b64d(opk["pq_pub"]))
    else:
        ss3 = None
        kem_ct, ss_pq = pq.mlkem_encaps(b64d(spk_pq_pub_b64))
    box = nacl.secret.SecretBox(_hybrid_key_v2(ss1, ss2, ss3, ss_pq))
    return {"eph_pub": b64e(bytes(eph.public_key)),
            "kem_ct": b64e(kem_ct),
            "ct": b64e(bytes(box.encrypt(plaintext)))}


def decrypt_from_v2(sender_box_pub_b64: str, blob: dict, *,
                    spk_x_secret: bytes, spk_pq_secret: bytes,
                    opk_x_secret: bytes | None = None,
                    opk_pq_secret: bytes | None = None) -> bytes:
    """v2-decrypt a blob produced by :func:`encrypt_for_v2`.

    The caller supplies the private halves named by the envelope:
    the SPK always, plus the OPK pair iff the envelope carries an
    ``opk_id``. Passing only one OPK half is a programming error and
    raises ValueError. Decapsulating an OPK-mode envelope with the
    SPK's PQ half (a stripped-``opk_id`` downgrade) yields the wrong
    shared secret and the SecretBox open fails — there is no path
    that silently falls back.
    """
    if (opk_x_secret is None) != (opk_pq_secret is None):
        raise ValueError("OPK halves must be supplied together or not at all")
    eph_pub = b64d(blob["eph_pub"])
    ss1 = nacl.bindings.crypto_scalarmult(spk_x_secret, eph_pub)
    ss2 = nacl.bindings.crypto_scalarmult(spk_x_secret,
                                          b64d(sender_box_pub_b64))
    if opk_x_secret is not None:
        ss3 = nacl.bindings.crypto_scalarmult(opk_x_secret, eph_pub)
        ss_pq = pq.mlkem_decaps(opk_pq_secret, b64d(blob["kem_ct"]))
    else:
        ss3 = None
        ss_pq = pq.mlkem_decaps(spk_pq_secret, b64d(blob["kem_ct"]))
    box = nacl.secret.SecretBox(_hybrid_key_v2(ss1, ss2, ss3, ss_pq))
    return box.decrypt(b64d(blob["ct"]))


def verify_signature(sign_pub_b64: str, obj: dict, sig_b64: str) -> bool:
    """Verify the Ed25519 half over the canonical form of *obj*."""
    try:
        verify_key = nacl.signing.VerifyKey(b64d(sign_pub_b64))
        verify_key.verify(canonical_json(_unsigned(obj)), b64d(sig_b64))
        return True
    except (nacl.exceptions.BadSignatureError, ValueError, KeyError):
        return False


def verify_dual(sign_pub_b64: str, mldsa_pub_b64: str, obj: dict,
                sig_b64: str, pq_sig_b64: str) -> bool:
    """Verify BOTH signature halves. Both are required — a stripped or
    forged PQ half fails, which is what makes the scheme
    downgrade-resistant: v1 identities always carry ML-DSA keys, so a
    classical-only signature is never accepted from them."""
    if not verify_signature(sign_pub_b64, obj, sig_b64):
        return False
    try:
        return pq.mldsa_verify(b64d(mldsa_pub_b64),
                               canonical_json(_unsigned(obj)),
                               b64d(pq_sig_b64))
    except Exception:
        return False


def fingerprint_of(sign_pub_b64: str, box_pub_b64: str,
                   mlkem_pub_b64: str = "", mldsa_pub_b64: str = "") -> str:
    digest = hashlib.sha256(
        b64d(sign_pub_b64) + b64d(box_pub_b64)
        + (b64d(mlkem_pub_b64) if mlkem_pub_b64 else b"")
        + (b64d(mldsa_pub_b64) if mldsa_pub_b64 else b"")).digest()
    raw = base64.b32encode(digest).decode("ascii").rstrip("=")
    return "-".join(raw[i:i + 4] for i in range(0, 20, 4))


def new_identity(name: str = "") -> Identity:
    mlkem_pk, mlkem_sk = pq.mlkem_keygen()
    mldsa_pk, mldsa_sk = pq.mldsa_keygen()
    return Identity(
        sign_key=nacl.signing.SigningKey.generate(),
        box_key=nacl.public.PrivateKey.generate(),
        mlkem_pk=mlkem_pk, mlkem_sk=mlkem_sk,
        mldsa_pk=mldsa_pk, mldsa_sk=mldsa_sk,
        name=name,
    )
