import pytest

from hermes_relay import pq
from hermes_relay.crypto import (b64d, new_identity, verify_dual,
                                 verify_signature)
from hermes_relay.protocol import make_invite, parse_invite


def _card(ident, addresses=None):
    return ident.public_card(addresses)


def test_sign_verify_roundtrip_and_tamper():
    ident = new_identity("Alice")
    obj = {"type": "message", "body": "hello", "n": 3}
    obj["sig"] = ident.sign(obj)
    assert verify_signature(ident.sign_pub_b64, obj, obj["sig"])
    forged = dict(obj, body="HELLO")
    assert not verify_signature(ident.sign_pub_b64, forged, obj["sig"])
    other = new_identity("Mallory")
    assert not verify_signature(other.sign_pub_b64, obj, obj["sig"])


def test_dual_signatures_both_halves_required():
    ident = new_identity("Alice")
    obj = {"type": "contact_request", "ts": 1.0}
    obj.update(ident.sign_dual(obj))
    assert verify_dual(ident.sign_pub_b64, ident.mldsa_pub_b64, obj,
                       obj["sig"], obj["pq_sig"])
    # tampering with either half fails
    assert not verify_dual(ident.sign_pub_b64, ident.mldsa_pub_b64, obj,
                           obj["sig"], obj["pq_sig"][:-4] + "AAAA")
    forged = dict(obj, ts=2.0)
    assert not verify_dual(ident.sign_pub_b64, ident.mldsa_pub_b64, forged,
                           obj["sig"], obj["pq_sig"])
    # downgrade attack: stripping the PQ half must fail, not fall back
    assert not verify_dual(ident.sign_pub_b64, ident.mldsa_pub_b64, obj,
                           obj["sig"], "")
    assert not verify_dual(ident.sign_pub_b64, ident.mldsa_pub_b64, obj,
                           "", obj["pq_sig"])


def test_hybrid_encrypt_roundtrip_and_wrong_key():
    alice, bob, eve = new_identity("A"), new_identity("B"), new_identity("E")
    blob = alice.encrypt_for(_card(bob), b"secret plans")
    assert set(blob) == {"kem_ct", "ct"}
    assert bob.decrypt_from(alice.box_pub_b64, blob) == b"secret plans"
    assert b"secret" not in b64d(blob["ct"])
    with pytest.raises(Exception):
        eve.decrypt_from(alice.box_pub_b64, blob)
    # tampering with the ML-KEM ciphertext breaks decapsulation -> no open
    bad = dict(blob, kem_ct=blob["kem_ct"][:-4] + "AAAA")
    with pytest.raises(Exception):
        bob.decrypt_from(alice.box_pub_b64, bad)


def test_pq_key_sizes():
    ident = new_identity("A")
    assert len(ident.mlkem_pk) == pq.MLKEM_PK_LEN
    assert len(ident.mldsa_pk) == pq.MLDSA_PK_LEN
    assert pq.PQ_AVAILABLE and pq.BACKEND


def test_invite_roundtrip_multiple_addresses():
    ident = new_identity("Alice")
    addrs = ["192.168.1.20:8799", "203.0.113.7:8799", "100.64.0.2:8799"]
    token = make_invite(ident, addrs)
    assert token.startswith("hr1_")
    card = parse_invite(token)
    assert card["addresses"] == addrs
    assert card["address"] == addrs[0]
    assert card["sign_pub"] == ident.sign_pub_b64
    # PQ public keys ride along (that's what makes the invite ~4.5 KB)
    assert card["mlkem_pub"] == ident.mlkem_pub_b64
    assert card["mldsa_pub"] == ident.mldsa_pub_b64
    assert len(token) > 4000
    # invite must never carry private material
    raw = b64d(token[len("hr1_"):]).decode()
    assert "seed" not in raw and "secret" not in raw and "priv" not in raw.lower()


def test_invite_rejects_garbage_and_classical_only():
    with pytest.raises(ValueError):
        parse_invite("hr1_not-base64!!!")
    with pytest.raises(ValueError):
        parse_invite("hello world")
    # a card without PQ key material is not a valid v1 invite
    ident = new_identity("A")
    card = ident.public_card(["127.0.0.1:1"])
    del card["mlkem_pub"]
    import json
    from hermes_relay.crypto import b64e, canonical_json
    token = "hr1_" + b64e(canonical_json(card))
    with pytest.raises(ValueError):
        parse_invite(token)


def test_fingerprint_stable_and_formatted():
    ident = new_identity("A")
    fp = ident.fingerprint
    assert fp.count("-") == 4 and len(fp) == 24
    assert new_identity("A").fingerprint != fp
