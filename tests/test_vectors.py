"""Interop test vectors (docs/test-vectors.json, PROTOCOL.md §13).

Every vector is checked against the reference implementation. The
same file is the contract for a second implementation: canonical
bytes, fingerprint / Relay ID derivation, the HKDF step, dual
signature verification, ML-KEM decapsulation, hybrid decryption, and
the full recorded protocol objects must all agree. Negative vectors
prove the downgrade / tamper rejections a conforming implementation
must also make.

Regenerate with: .venv/bin/python scripts/generate_test_vectors.py
( PQ outputs are recorded instances — see that script's docstring.)
"""

import copy
import hashlib
import json
from pathlib import Path

import nacl.public
import nacl.signing
import pytest

from hermes_relay import pq
from hermes_relay.crypto import (Identity, _hybrid_key, b64d, b64e,
                                 canonical_json, fingerprint_of,
                                 verify_dual)
from hermes_relay.discovery import (relay_id_from_pubs,
                                    verify_endpoint_record)
from hermes_relay.protocol import (open_message_envelope, parse_invite,
                                   verify_contact_request, verify_receipt)

VECTORS = json.loads(
    (Path(__file__).parent.parent / "docs" / "test-vectors.json")
    .read_text(encoding="utf-8"))


def _identity(block: dict) -> Identity:
    return Identity(
        sign_key=nacl.signing.SigningKey(b64d(block["sign_seed"])),
        box_key=nacl.public.PrivateKey(b64d(block["box_seed"])),
        mlkem_pk=b64d(block["mlkem_pub"]),
        mlkem_sk=b64d(block["mlkem_secret"]),
        mldsa_pk=b64d(block["mldsa_pub"]),
        mldsa_sk=b64d(block["mldsa_secret"]),
        name=block["name"],
    )


ALICE = _identity(VECTORS["alice"])
BOB = _identity(VECTORS["bob"])


def test_vector_file_shape():
    assert VECTORS["format"] == "hermes-relay-test-vectors"
    assert VECTORS["protocol_version"] == 1
    assert "TEST KEYS ONLY" in VECTORS["warning"]


def test_classical_keys_reproducible_from_recorded_seeds():
    # Ed25519 / X25519 halves are re-derivable from the labels alone:
    # seed = SHA-256(label). A second implementation can check this
    # without trusting the recorded public keys.
    for block in (VECTORS["alice"], VECTORS["bob"]):
        labels = block["_seed_labels"]
        sign = nacl.signing.SigningKey(
            hashlib.sha256(labels["sign"].encode()).digest())
        box = nacl.public.PrivateKey(
            hashlib.sha256(labels["box"].encode()).digest())
        assert b64e(bytes(sign.verify_key)) == block["sign_pub"]
        assert b64e(bytes(box.public_key)) == block["box_pub"]
        assert b64e(bytes(sign)) == block["sign_seed"]
        assert b64e(bytes(box)) == block["box_seed"]


@pytest.mark.parametrize("case", VECTORS["canonical_json"],
                         ids=[c["name"] for c in VECTORS["canonical_json"]])
def test_canonical_json(case):
    # §2: the canonical form is taken over the object EXCLUDING the
    # sig / pq_sig fields — the sig_fields_excluded case proves it.
    unsigned = {k: v for k, v in case["object"].items()
                if k not in ("sig", "pq_sig")}
    raw = canonical_json(unsigned)
    assert raw.decode("utf-8") == case["canonical_utf8"]
    assert hashlib.sha256(raw).hexdigest() == case["canonical_sha256"]


def test_hkdf_hybrid_key():
    case = VECTORS["hkdf_hybrid_key"]
    derived = _hybrid_key(bytes.fromhex(case["ss_x25519_hex"]),
                          bytes.fromhex(case["ss_mlkem_hex"]))
    assert derived.hex() == case["derived_key_hex"]


def test_fingerprint_and_relay_id_derivation():
    for ident, block in ((ALICE, VECTORS["alice"]), (BOB, VECTORS["bob"])):
        assert ident.fingerprint == block["fingerprint"]
        assert fingerprint_of(block["sign_pub"], block["box_pub"],
                              block["mlkem_pub"],
                              block["mldsa_pub"]) == block["fingerprint"]
        assert relay_id_from_pubs(ident.sign_pub, ident.box_pub,
                                  ident.mlkem_pk,
                                  ident.mldsa_pk) == block["relay_id"]
        assert len(block["relay_id"]) == 82


def test_invite_vector():
    block = VECTORS["alice"]
    card = parse_invite(block["invite"])
    assert card["sign_pub"] == block["sign_pub"]
    assert card["mlkem_pub"] == block["mlkem_pub"]
    assert card["addresses"] == block["addresses"]
    # the invite itself carries public material only, even though the
    # vector file deliberately publishes the test secrets alongside it
    raw = b64d(block["invite"][len("hr1_"):]).decode("utf-8")
    assert "secret" not in raw and "seed" not in raw


def test_mlkem_decaps_recorded_instance():
    case = VECTORS["mlkem_decaps"]
    ss = pq.mlkem_decaps(b64d(case["sk"]), b64d(case["kem_ct"]))
    assert b64e(ss) == case["shared_secret"]


def test_hybrid_encryption_recorded_instance():
    case = VECTORS["hybrid_encryption"]
    blob = {"kem_ct": case["kem_ct"], "ct": case["ct"]}
    raw = BOB.decrypt_from(ALICE.box_pub_b64, blob)
    assert raw.hex() == case["plaintext_hex"]
    assert raw.decode("utf-8") == case["plaintext_utf8"]


def test_dual_signature_vector():
    case = VECTORS["dual_signature"]
    obj = case["object"]
    assert verify_dual(ALICE.sign_pub_b64, ALICE.mldsa_pub_b64, obj,
                       case["sig"], case["pq_sig"])
    # Ed25519 is deterministic: the recorded sig reproduces exactly.
    assert ALICE.sign(obj) == case["sig"]


def test_contact_request_vector():
    case = VECTORS["contact_request"]
    req = case["object"]
    assert verify_contact_request(req)
    intro = json.loads(BOB.decrypt_from(ALICE.box_pub_b64, req["intro"]))
    assert intro["text"] == case["expected_intro_text"]
    assert intro["from"] == ALICE.sign_pub_b64
    assert verify_dual(ALICE.sign_pub_b64, ALICE.mldsa_pub_b64, intro,
                       intro["sig"], intro["pq_sig"])


def test_message_envelope_vector():
    case = VECTORS["message_envelope"]
    inner = open_message_envelope(BOB, case["envelope"],
                                  ALICE.public_card())
    assert inner == case["expected_inner_payload"]


def test_receipt_vector():
    case = VECTORS["receipt"]
    assert verify_receipt(case["object"], BOB.sign_pub_b64,
                          BOB.mldsa_pub_b64, case["msg_id"])


def test_endpoint_record_vector():
    case = VECTORS["endpoint_record"]
    card = verify_endpoint_record(case["object"], case["relay_id"],
                                  now=case["verify_now"])
    assert card["sign_pub"] == VECTORS["alice"]["sign_pub"]
    assert card["addresses"] == VECTORS["alice"]["addresses"]


# ---------------------------------------------------------------------------
# Negative vectors — every rejection a conforming implementation must make
# ---------------------------------------------------------------------------

def _negative(kind):
    return next(n for n in VECTORS["negative_vectors"]
                if n["kind"] == kind)


def test_negative_stripped_signatures():
    _negative("dual_signature_stripped_pq")
    _negative("dual_signature_stripped_classical")
    case = VECTORS["dual_signature"]
    obj = case["object"]
    # unit level: either half missing/empty fails
    assert not verify_dual(ALICE.sign_pub_b64, ALICE.mldsa_pub_b64, obj,
                           case["sig"], "")
    assert not verify_dual(ALICE.sign_pub_b64, ALICE.mldsa_pub_b64, obj,
                           "", case["pq_sig"])
    # protocol level: a stripped contact request is not valid either
    req = copy.deepcopy(VECTORS["contact_request"]["object"])
    req["pq_sig"] = ""
    assert not verify_contact_request(req)
    req = copy.deepcopy(VECTORS["contact_request"]["object"])
    del req["sig"]
    assert not verify_contact_request(req)


def test_negative_tampered_signed_object():
    _negative("dual_signature_tampered_object")
    case = VECTORS["dual_signature"]
    forged = dict(case["object"], body="tampered")
    assert not verify_dual(ALICE.sign_pub_b64, ALICE.mldsa_pub_b64,
                           forged, case["sig"], case["pq_sig"])


def test_negative_invite_missing_pq():
    _negative("invite_missing_pq")
    card = dict(VECTORS["alice"]["public_card"])
    del card["mlkem_pub"]
    card["v"] = 1
    token = "hr1_" + b64e(canonical_json(card))
    with pytest.raises(ValueError):
        parse_invite(token)


def test_negative_envelope_wrong_version_and_tamper():
    _negative("envelope_wrong_version")
    _negative("envelope_tampered_ciphertext")
    env = copy.deepcopy(VECTORS["message_envelope"]["envelope"])
    env["v"] = 2
    assert open_message_envelope(BOB, env, ALICE.public_card()) is None
    env = copy.deepcopy(VECTORS["message_envelope"]["envelope"])
    env["ct"] = env["ct"][:-4] + "AAAA"
    assert open_message_envelope(BOB, env, ALICE.public_card()) is None


def test_negative_receipt_wrong_msg_id():
    _negative("receipt_wrong_msg_id")
    case = VECTORS["receipt"]
    assert not verify_receipt(case["object"], BOB.sign_pub_b64,
                              BOB.mldsa_pub_b64, "f" * 32)


def test_negative_endpoint_record_expired_and_wrong_id():
    _negative("endpoint_record_expired")
    _negative("endpoint_record_wrong_id")
    case = VECTORS["endpoint_record"]
    record = case["object"]
    with pytest.raises(ValueError):
        verify_endpoint_record(record, case["relay_id"],
                               now=record["exp"] + 1)
    with pytest.raises(ValueError):
        verify_endpoint_record(record, VECTORS["bob"]["relay_id"],
                               now=case["verify_now"])
