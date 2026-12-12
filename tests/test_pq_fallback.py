"""Exercise the pure-Python PQ backend without pqcrypto installed."""
import importlib.util
import subprocess
import sys
import textwrap

import pytest


def test_pure_python_pq_fallback_in_subprocess():
    if (importlib.util.find_spec("kyber_py") is None
            or importlib.util.find_spec("dilithium_py") is None):
        pytest.skip("kyber-py and dilithium-py are required for fallback test")

    script = textwrap.dedent("""
        import importlib.abc
        import sys

        class BlockPQCrypto(importlib.abc.MetaPathFinder):
            def find_spec(self, fullname, path=None, target=None):
                if fullname == "pqcrypto" or fullname.startswith("pqcrypto."):
                    raise ImportError("pqcrypto blocked for fallback test")

        sys.meta_path.insert(0, BlockPQCrypto())

        from hermes_relay import pq

        assert pq.BACKEND == "kyber-py/dilithium-py", pq.BACKEND
        kem_pk, kem_sk = pq.mlkem_keygen()
        ciphertext, shared_secret = pq.mlkem_encaps(kem_pk)
        assert len(ciphertext) == 1088
        assert len(shared_secret) == 32
        assert pq.mlkem_decaps(kem_sk, ciphertext) == shared_secret

        dsa_pk, dsa_sk = pq.mldsa_keygen()
        message = b"fallback backend check"
        signature = pq.mldsa_sign(dsa_sk, message)
        assert pq.mldsa_verify(dsa_pk, message, signature) is True
        assert pq.mldsa_verify(dsa_pk, message + b"!", signature) is False
        print("PQ-FALLBACK-OK")
    """)
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "PQ-FALLBACK-OK" in result.stdout
