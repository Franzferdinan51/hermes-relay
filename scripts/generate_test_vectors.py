#!/usr/bin/env python3
"""Generate docs/test-vectors.json — the hermes-relay interop vectors.

Run from a clone root:

    .venv/bin/python scripts/generate_test_vectors.py

The vectors let a second implementation (any language) check itself
against the reference implementation's wire behavior without running
any Python: canonical JSON bytes, fingerprint / Relay ID derivation,
the HKDF hybrid-key step, dual-signature verification, ML-KEM
decapsulation, hybrid decryption, and full recorded protocol objects
(contact request, message envelope, receipt, endpoint record) — plus
the v2 prekey agreement (PROTOCOL §3.1/§5.6): the v2 HKDF step, a
dual-signed prekey bundle and fetch, and recorded v2 message
envelopes in both OPK and SPK-only mode. The prekey pairs are
recorded instances like the PQ keys (X25519 half included — the
reference generator draws them at random), with their test secrets
published alongside, exactly like the identity blocks.

Determinism, honestly:

* Classical keys come from FIXED, publicly-known test seeds (SHA-256
  of a label string). Anyone can re-derive Alice's and Bob's Ed25519 /
  X25519 keys from the seeds recorded in the file.
* Neither PQ backend exposes a seeded keygen, and ML-DSA signing /
  ML-KEM encapsulation are randomized besides — so the PQ keypairs
  and every randomized output (signatures' PQ half, KEM ciphertexts,
  SecretBox nonces) are RECORDED INSTANCES: generated once by this
  script and stored in full in the vector file, KAT-style. A checker
  verifies / decapsulates / decrypts the recorded values; it is never
  asked to reproduce a randomized output byte-for-byte. The one
  exception is Ed25519, which is deterministic: its recorded
  signature must match byte-for-byte.

These are TEST keys. They are published on purpose and must never be
used as a real account.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import nacl.public  # noqa: E402
import nacl.signing  # noqa: E402

from hermes_relay import pq  # noqa: E402
from hermes_relay.crypto import (Identity, _hybrid_key,  # noqa: E402
                                 _hybrid_key_v2, b64e, canonical_json,
                                 generate_prekey_pair)
from hermes_relay.discovery import (build_endpoint_record,  # noqa: E402
                                    identity_relay_id)
from hermes_relay.protocol import (build_contact_request,  # noqa: E402
                                   build_message_envelope,
                                   build_prekey_bundle, build_prekey_fetch,
                                   build_receipt, make_invite)

OUT = Path(__file__).resolve().parent.parent / "docs" / "test-vectors.json"

ALICE_ADDRS = ["192.0.2.10:8799", "198.51.100.3:8799"]  # RFC 5737 TEST-NET
BOB_ADDRS = ["192.0.2.20:8799"]
FIXED_TS = 1734044400.0
FIXED_MSG_ID = "0123456789abcdeffedcba9876543210"
FIXED_MSG_ID_V2 = "fedcba98765432100123456789abcdef"
FIXED_MSG_ID_V2_SPK = "00112233445566778899aabbccddeeff"
# The vector SPK lives 7 days, NOT the production 30 (PREKEYS):
# deliberately shorter than the 30-day bundle max age, so the
# expired-SPK negative isolates the SPK-expiry check — at 30 days
# the bundle would be rejected for staleness first and the negative
# would prove nothing about expiry.
VECTOR_SPK_LIFETIME = 7 * 86400.0
BOB_SPK_ID = "spk-bob-test-vector"
BOB_OPK_ID = "opk-bob-test-vector"


def _seed(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()


def _identity(name: str, label: str) -> Identity:
    mlkem_pk, mlkem_sk = pq.mlkem_keygen()
    mldsa_pk, mldsa_sk = pq.mldsa_keygen()
    return Identity(
        sign_key=nacl.signing.SigningKey(_seed(f"hermes-relay test {label} sign")),
        box_key=nacl.public.PrivateKey(_seed(f"hermes-relay test {label} box")),
        mlkem_pk=mlkem_pk, mlkem_sk=mlkem_sk,
        mldsa_pk=mldsa_pk, mldsa_sk=mldsa_sk,
        name=name,
    )


def _identity_block(ident: Identity, label: str, addresses: list) -> dict:
    return {
        "name": ident.name,
        "sign_seed": b64e(bytes(ident.sign_key)),
        "box_seed": b64e(bytes(ident.box_key)),
        "mlkem_pub": ident.mlkem_pub_b64,
        "mlkem_secret": b64e(ident.mlkem_sk),
        "mldsa_pub": ident.mldsa_pub_b64,
        "mldsa_secret": b64e(ident.mldsa_sk),
        "sign_pub": ident.sign_pub_b64,
        "box_pub": ident.box_pub_b64,
        "fingerprint": ident.fingerprint,
        "relay_id": identity_relay_id(ident),
        "addresses": addresses,
        "public_card": ident.public_card(addresses),
        "invite": make_invite(ident, addresses),
        "_seed_labels": {
            "sign": f"hermes-relay test {label} sign",
            "box": f"hermes-relay test {label} box",
            "note": "classical seeds are SHA-256 of these labels; "
                    "PQ keys are recorded instances (no seeded keygen)",
        },
    }


def main() -> None:
    alice = _identity("Alice (test vector)", "alice")
    bob = _identity("Bob (test vector)", "bob")
    alice_card = alice.public_card(ALICE_ADDRS)
    bob_card = bob.public_card(BOB_ADDRS)

    # -- canonical JSON (PROTOCOL §2) ------------------------------------
    canon_cases = []
    canon_inputs = [
        ("simple", {"b": 1, "a": "x"}),
        ("unicode", {"body": "héllo 🦆 — agent-to-agent", "n": 3}),
        ("nested", {"outer": {"z": [1, 2], "a": {"deep": True}}, "v": 1}),
        ("float_ts", {"ts": FIXED_TS, "type": "ping"}),
    ]
    for name, obj in canon_inputs:
        raw = canonical_json(obj)
        canon_cases.append({
            "name": name, "object": obj,
            "canonical_utf8": raw.decode("utf-8"),
            "canonical_sha256": hashlib.sha256(raw).hexdigest(),
        })
    signed_obj = {"type": "vector", "n": 7}
    sigs = alice.sign_dual(signed_obj)
    with_sigs = dict(signed_obj, **sigs)
    canon_cases.append({
        "name": "sig_fields_excluded",
        "object": with_sigs,
        "canonical_utf8": canonical_json(signed_obj).decode("utf-8"),
        "canonical_sha256": hashlib.sha256(
            canonical_json(signed_obj)).hexdigest(),
        "note": "canonical form excludes the sig and pq_sig fields (§2)",
    })

    # -- HKDF hybrid key (PROTOCOL §3 step 3) -----------------------------
    ss_x = bytes(range(32))
    ss_pq = bytes(range(32, 64))
    hkdf_case = {
        "ss_x25519_hex": ss_x.hex(),
        "ss_mlkem_hex": ss_pq.hex(),
        "info": "hermes-relay/hybrid-kem/v1",
        "salt": "32 zero bytes",
        "derived_key_hex": _hybrid_key(ss_x, ss_pq).hex(),
    }

    # -- ML-KEM recorded instance (§3 step 2) ------------------------------
    kem_ct, ss_pq_live = pq.mlkem_encaps(bob.mlkem_pk)
    mlkem_case = {
        "pk": bob.mlkem_pub_b64, "sk": b64e(bob.mlkem_sk),
        "kem_ct": b64e(kem_ct), "shared_secret": b64e(ss_pq_live),
        "note": "decaps(sk, kem_ct) must equal shared_secret; encaps is "
                "randomized, so no byte-exact encaps vector exists",
    }

    # -- hybrid encryption recorded instance (§3) --------------------------
    plaintext = "meet at the relay point 🦆".encode("utf-8")
    blob = alice.encrypt_for(bob_card, plaintext)
    hybrid_case = {
        "from": "alice", "to": "bob",
        "plaintext_utf8": plaintext.decode("utf-8"),
        "plaintext_hex": plaintext.hex(),
        "kem_ct": blob["kem_ct"], "ct": blob["ct"],
    }

    # -- dual signature object (§2) ----------------------------------------
    dual_obj = {"v": 1, "type": "vector_check", "ts": FIXED_TS,
                "body": "dual-signed"}
    dual_case = {"object": dual_obj, "signer": "alice",
                 **alice.sign_dual(dual_obj),
                 "ed25519_note": "sig is deterministic: a conforming "
                                 "implementation must reproduce it exactly",
                 "mldsa_note": "pq_sig is randomized: verify-only"}

    # -- full protocol objects ---------------------------------------------
    request = build_contact_request(alice, ALICE_ADDRS, bob_card,
                                    "hi bob — test vector intro")
    envelope, inner = build_message_envelope(
        alice, bob_card, "hello from the test vectors 🦆",
        msg_id=FIXED_MSG_ID, ts=FIXED_TS)
    receipt = build_receipt(bob, FIXED_MSG_ID)
    record = build_endpoint_record(alice, ALICE_ADDRS,
                                   seq=int(FIXED_TS), now=FIXED_TS)

    # -- v2 prekeys (PROTOCOL §3.1 / §5.6) ---------------------------------
    # Bob's SPK + one OPK. Recorded instances (see the module
    # docstring): the pairs are drawn at random by this script and
    # published in full — secrets included — as test material.
    bob_spk = generate_prekey_pair()
    bob_opk = generate_prekey_pair()
    bob_spk_public = {"id": BOB_SPK_ID, "x_pub": bob_spk.x_pub_b64,
                      "pq_pub": bob_spk.pq_pub_b64,
                      "expires": FIXED_TS + VECTOR_SPK_LIFETIME}
    bob_opk_public = {"id": BOB_OPK_ID, "x_pub": bob_opk.x_pub_b64,
                      "pq_pub": bob_opk.pq_pub_b64}
    bob_prekeys_case = {
        "spk": {**bob_spk_public,
                "x_secret": b64e(bob_spk.x_secret),
                "pq_secret": b64e(bob_spk.pq_sk)},
        "opk": {**bob_opk_public,
                "x_secret": b64e(bob_opk.x_secret),
                "pq_secret": b64e(bob_opk.pq_sk)},
        "note": "TEST prekeys, published on purpose like the identity "
                "secrets above. A checker plays the recipient with "
                "these private halves via its prekey lookup (§5.6).",
    }
    # v2 HKDF step (§3.1 step 5): ss3 present in OPK mode, omitted in
    # SPK-only mode — the two derived keys must differ.
    v2_ss = [bytes(range(32 * i, 32 * i + 32)) for i in range(4)]
    hkdf_v2_case = {
        "ss1_eph_x_spk_hex": v2_ss[0].hex(),
        "ss2_sender_x_spk_hex": v2_ss[1].hex(),
        "ss3_eph_x_opk_hex": v2_ss[2].hex(),
        "ss_mlkem_hex": v2_ss[3].hex(),
        "info": "hermes-relay/hybrid-kem/v2",
        "salt": "32 zero bytes",
        "derived_key_opk_mode_hex":
            _hybrid_key_v2(v2_ss[0], v2_ss[1], v2_ss[2], v2_ss[3]).hex(),
        "derived_key_spk_only_hex":
            _hybrid_key_v2(v2_ss[0], v2_ss[1], None, v2_ss[3]).hex(),
    }
    bundle = build_prekey_bundle(bob, bob_spk_public, [bob_opk_public],
                                 ts=FIXED_TS)
    fetch = build_prekey_fetch(alice, ALICE_ADDRS, ts=FIXED_TS)
    v2_prekey_arg = {"spk_id": BOB_SPK_ID,
                     "spk_x_pub": bob_spk.x_pub_b64,
                     "spk_pq_pub": bob_spk.pq_pub_b64,
                     "opk": {"id": BOB_OPK_ID,
                             "x_pub": bob_opk.x_pub_b64,
                             "pq_pub": bob_opk.pq_pub_b64}}
    envelope_v2, inner_v2 = build_message_envelope(
        alice, bob_card, "hello over v2, with a one-time prekey 🦆",
        msg_id=FIXED_MSG_ID_V2, ts=FIXED_TS, prekey=v2_prekey_arg)
    envelope_v2_spk, inner_v2_spk = build_message_envelope(
        alice, bob_card, "hello over v2, SPK-only (pool drained)",
        msg_id=FIXED_MSG_ID_V2_SPK, ts=FIXED_TS,
        prekey={**v2_prekey_arg, "opk": None})

    vectors = {
        "format": "hermes-relay-test-vectors",
        "version": 1,
        "protocol_version": 1,
        "pq_backend_at_generation": pq.BACKEND,
        "warning": "TEST KEYS ONLY — published on purpose, never use "
                   "as a real account.",
        "how_to_check": "docs/PROTOCOL.md §13 lists every check these "
                        "vectors support, item by item.",
        "canonical_json": canon_cases,
        "hkdf_hybrid_key": hkdf_case,
        "alice": _identity_block(alice, "alice", ALICE_ADDRS),
        "bob": _identity_block(bob, "bob", BOB_ADDRS),
        "mlkem_decaps": mlkem_case,
        "hybrid_encryption": hybrid_case,
        "dual_signature": dual_case,
        "contact_request": {
            "object": request, "from": "alice", "to": "bob",
            "expected_intro_text": "hi bob — test vector intro",
        },
        "message_envelope": {
            "envelope": envelope, "from": "alice", "to": "bob",
            "expected_inner_payload": inner,
        },
        "receipt": {"object": receipt, "msg_id": FIXED_MSG_ID,
                    "by": "bob"},
        "endpoint_record": {
            "object": record, "relay_id": identity_relay_id(alice),
            "verify_now": FIXED_TS + 60,
        },
        "hkdf_hybrid_key_v2": hkdf_v2_case,
        "bob_prekeys": bob_prekeys_case,
        "prekey_bundle": {
            "object": bundle, "from": "bob",
            "verify_now": FIXED_TS + 60,
            "note": "verify against Bob's pinned card (§5.6): both "
                    "signature halves, from == card sign_pub, SPK "
                    "unexpired at verify_now",
        },
        "prekey_fetch": {
            "object": fetch, "from": "alice",
            "verify_now": FIXED_TS,
            "note": "dual-signed request (§5.6); ts must be within "
                    "900 s of the verifier's clock",
        },
        "message_envelope_v2": {
            "envelope": envelope_v2, "from": "alice", "to": "bob",
            "mode": "opk",
            "expected_inner_payload": inner_v2,
            "note": "open with a prekey lookup returning Bob's SPK "
                    "and the named OPK's private halves (§3.1); a "
                    "successful open consumes the OPK",
        },
        "message_envelope_v2_spk_only": {
            "envelope": envelope_v2_spk, "from": "alice", "to": "bob",
            "mode": "spk_only",
            "expected_inner_payload": inner_v2_spk,
            "note": "no opk_id: open with the SPK halves only; "
                    "nothing is consumed",
        },
        "negative_vectors": [
            {"kind": "dual_signature_stripped_pq",
             "description": "dual_signature object with pq_sig removed "
                            "or emptied must FAIL verification (§2: no "
                            "classical-only fallback)"},
            {"kind": "dual_signature_stripped_classical",
             "description": "dual_signature object with sig removed or "
                            "emptied must FAIL verification (§2)"},
            {"kind": "dual_signature_tampered_object",
             "description": "dual_signature object with any field "
                            "changed after signing must FAIL (§2)"},
            {"kind": "invite_missing_pq",
             "description": "an invite whose card lacks mlkem_pub "
                            "must be rejected (§4)"},
            {"kind": "envelope_wrong_version",
             "description": "message envelope with v != 1 must be "
                            "rejected, not decrypted (§10)"},
            {"kind": "envelope_tampered_ciphertext",
             "description": "message envelope with a flipped "
                            "ciphertext character must fail to open "
                            "(§3/§5.3)"},
            {"kind": "receipt_wrong_msg_id",
             "description": "receipt verified against a different "
                            "msg_id must FAIL (§5.3)"},
            {"kind": "endpoint_record_expired",
             "description": "endpoint record verified after its exp "
                            "must be rejected (§12.3)"},
            {"kind": "endpoint_record_wrong_id",
             "description": "endpoint record verified against a "
                            "different Relay ID must be rejected "
                            "(§12.3)"},
            {"kind": "prekey_bundle_stripped_pq",
             "description": "prekey bundle with pq_sig removed or "
                            "emptied must FAIL verification (§5.6: "
                            "both halves required, as everywhere)"},
            {"kind": "prekey_bundle_expired_spk",
             "description": "prekey bundle verified after its SPK "
                            "expires must be rejected entire (§5.6)"},
            {"kind": "prekey_fetch_stale",
             "description": "prekey fetch verified more than 900 s "
                            "from its signed ts must be rejected "
                            "(§5.6)"},
            {"kind": "v2_envelope_stripped_opk_id",
             "description": "OPK-mode v2 envelope with opk_id "
                            "removed must fail to open — no silent "
                            "SPK-only downgrade of an OPK envelope "
                            "(§3.1)"},
            {"kind": "v2_envelope_no_v1_fallback",
             "description": "a v2 envelope (eph_pub present) opened "
                            "without a prekey lookup must fail — "
                            "never fall back to the v1 static path "
                            "(§3.1)"},
            {"kind": "v2_envelope_consumed_opk",
             "description": "OPK-mode v2 envelope whose lookup no "
                            "longer holds the named OPK must fail to "
                            "open (§3.1). The vector proves the "
                            "lookup-miss rejection; that consumption "
                            "itself is a hard DELETE is proven by "
                            "the reference suite (test_prekeys_*)"},
            {"kind": "v2_envelope_injected_opk_id",
             "description": "an opk_id injected onto a captured "
                            "SPK-only v2 envelope must fail to open "
                            "and must NOT consume the named OPK — "
                            "the outer fields are unsigned (§3.1)"},
        ],
    }
    OUT.write_text(json.dumps(vectors, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
