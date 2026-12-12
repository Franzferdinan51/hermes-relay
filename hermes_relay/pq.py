"""Post-quantum primitives: ML-KEM-768 (FIPS 203) + ML-DSA-65 (FIPS 204).

hermes-relay is hybrid by design (the Signal PQXDH / Apple PQ3 pattern):
classical X25519/Ed25519 AND post-quantum ML-KEM/ML-DSA, combined so the
scheme holds if *either* half holds.

Backend choice: **pqcrypto** (>=1.0) is the primary backend — it ships
prebuilt wheels bundling the PQClean C implementations, so installing
hermes-relay needs no compiler, no system liboqs, and no build step.
**kyber-py / dilithium-py** (pure Python) are the fallback if pqcrypto
is unavailable on a platform: slower, but message rates make that a
non-issue, and they keep the install dependency-free. This module hides
which backend is active; `BACKEND` says which one loaded.

Sizes (bytes): ML-KEM-768 pk 1184 / sk 2400 / ct 1088 / ss 32;
ML-DSA-65 pk 1952 / sk 4032 / sig 3309.
"""

from __future__ import annotations

MLKEM_PK_LEN = 1184
MLKEM_SK_LEN = 2400
MLKEM_CT_LEN = 1088
MLDSA_PK_LEN = 1952
MLDSA_SK_LEN = 4032
MLDSA_SIG_LEN = 3309

BACKEND = None
_kem = None
_sign = None

try:  # primary: pqcrypto (C speed, wheels for common platforms)
    from pqcrypto.kem import ml_kem_768 as _kem
    from pqcrypto.sign import ml_dsa_65 as _sign
    BACKEND = "pqcrypto"
except Exception:  # pragma: no cover - exercised only without pqcrypto
    try:
        from kyber_py.ml_kem import ML_KEM_768 as _kem_cls
        from dilithium_py.ml_dsa import ML_DSA_65 as _sign_cls

        class _KemShim:
            @staticmethod
            def keygen():
                return _kem_cls.keygen()

            @staticmethod
            def encaps(pk):
                encaps = getattr(_kem_cls, "encaps", None)
                if encaps is None:
                    encaps = getattr(_kem_cls, "encapsulate")
                ss, ct = encaps(pk)
                return ct, ss

            @staticmethod
            def decaps(sk, ct):
                decaps = getattr(_kem_cls, "decaps", None)
                if decaps is None:
                    decaps = getattr(_kem_cls, "decapsulate")
                return decaps(sk, ct)

        class _SignShim:
            @staticmethod
            def keygen():
                return _sign_cls.keygen()

            @staticmethod
            def sign(sk, msg):
                return _sign_cls.sign(sk, msg)

            @staticmethod
            def verify(pk, msg, sig):
                if not _sign_cls.verify(pk, msg, sig):
                    raise ValueError("bad ML-DSA signature")
                return None

        _kem = _KemShim()
        _sign = _SignShim()
        BACKEND = "kyber-py/dilithium-py"
    except Exception:
        BACKEND = None

PQ_AVAILABLE = BACKEND is not None


def _require():
    if not PQ_AVAILABLE:
        raise RuntimeError(
            "no post-quantum backend available — install pqcrypto "
            "(`pip install pqcrypto`) or the pure-Python fallback "
            "(`pip install kyber-py dilithium-py`)")


# -- ML-KEM-768 -------------------------------------------------------------

def mlkem_keygen() -> tuple[bytes, bytes]:
    _require()
    pk, sk = _kem.keygen()
    return bytes(pk), bytes(sk)


def mlkem_encaps(pk: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret)."""
    _require()
    ct, ss = _kem.encaps(pk)
    return bytes(ct), bytes(ss)


def mlkem_decaps(sk: bytes, ct: bytes) -> bytes:
    _require()
    return bytes(_kem.decaps(sk, ct))


# -- ML-DSA-65 ---------------------------------------------------------------

def mldsa_keygen() -> tuple[bytes, bytes]:
    _require()
    pk, sk = _sign.keygen()
    return bytes(pk), bytes(sk)


def mldsa_sign(sk: bytes, msg: bytes) -> bytes:
    _require()
    return bytes(_sign.sign(sk, msg))


def mldsa_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    _require()
    try:
        _sign.verify(pk, msg, sig)
        return True
    except Exception:
        return False
