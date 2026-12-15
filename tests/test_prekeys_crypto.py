"""Prekey v2 key agreement (docs/PREKEYS.md, implementation step 1).

The security claims under test:
  * OPK-mode and SPK-only round trips work.
  * A wrong OPK, a tampered ephemeral, or the wrong sender all fail.
  * Stripping the OPK (decapsulating with the SPK PQ half instead)
    fails — no silent downgrade path exists at the crypto layer.
  * v1 and v2 are domain-separated: neither opens the other's blobs.
"""

import nacl.exceptions
import pytest

from hermes_relay.crypto import (decrypt_from_v2, encrypt_for_v2,
                                 generate_prekey_pair, new_identity)


@pytest.fixture()
def parties():
    sender = new_identity("Sender")
    spk = generate_prekey_pair()
    opk = generate_prekey_pair()
    return sender, spk, opk


def _opk_view(opk):
    return {"x_pub": opk.x_pub_b64, "pq_pub": opk.pq_pub_b64}


def test_v2_opk_mode_round_trip(parties):
    sender, spk, opk = parties
    blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64,
                          b"secret plans", opk=_opk_view(opk))
    assert blob["eph_pub"]
    out = decrypt_from_v2(sender.box_pub_b64, blob,
                          spk_x_secret=spk.x_secret,
                          spk_pq_secret=spk.pq_sk,
                          opk_x_secret=opk.x_secret,
                          opk_pq_secret=opk.pq_sk)
    assert out == b"secret plans"


def test_v2_spk_only_round_trip(parties):
    sender, spk, _ = parties
    blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64,
                          b"spk only")
    out = decrypt_from_v2(sender.box_pub_b64, blob,
                          spk_x_secret=spk.x_secret,
                          spk_pq_secret=spk.pq_sk)
    assert out == b"spk only"


def test_v2_wrong_opk_fails(parties):
    sender, spk, opk = parties
    other = generate_prekey_pair()
    blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64,
                          b"for the real opk", opk=_opk_view(opk))
    with pytest.raises(nacl.exceptions.CryptoError):
        decrypt_from_v2(sender.box_pub_b64, blob,
                        spk_x_secret=spk.x_secret,
                        spk_pq_secret=spk.pq_sk,
                        opk_x_secret=other.x_secret,
                        opk_pq_secret=other.pq_sk)


def test_v2_stripped_opk_fails(parties):
    """An OPK-mode envelope opened as if it were SPK-only (the
    downgrade/strip attack) must fail, not fall back."""
    sender, spk, opk = parties
    blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64,
                          b"opk bound", opk=_opk_view(opk))
    with pytest.raises(nacl.exceptions.CryptoError):
        decrypt_from_v2(sender.box_pub_b64, blob,
                        spk_x_secret=spk.x_secret,
                        spk_pq_secret=spk.pq_sk)


def test_v2_spk_only_envelope_with_opk_supplied_fails(parties):
    """The mirror image: an SPK-only envelope must not open when the
    caller wrongly supplies an OPK — modes never blur."""
    sender, spk, opk = parties
    blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64,
                          b"spk bound")
    with pytest.raises(nacl.exceptions.CryptoError):
        decrypt_from_v2(sender.box_pub_b64, blob,
                        spk_x_secret=spk.x_secret,
                        spk_pq_secret=spk.pq_sk,
                        opk_x_secret=opk.x_secret,
                        opk_pq_secret=opk.pq_sk)


def test_v2_wrong_sender_fails(parties):
    """ss2 binds the sender's long-term box key: naming a different
    sender makes the key wrong."""
    sender, spk, opk = parties
    impostor = new_identity("Impostor")
    blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64,
                          b"authenticated", opk=_opk_view(opk))
    with pytest.raises(nacl.exceptions.CryptoError):
        decrypt_from_v2(impostor.box_pub_b64, blob,
                        spk_x_secret=spk.x_secret,
                        spk_pq_secret=spk.pq_sk,
                        opk_x_secret=opk.x_secret,
                        opk_pq_secret=opk.pq_sk)


def test_v2_tampered_ephemeral_fails(parties):
    sender, spk, opk = parties
    blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64,
                          b"integrity", opk=_opk_view(opk))
    attacker_eph = generate_prekey_pair()
    blob = dict(blob, eph_pub=attacker_eph.x_pub_b64)
    with pytest.raises(nacl.exceptions.CryptoError):
        decrypt_from_v2(sender.box_pub_b64, blob,
                        spk_x_secret=spk.x_secret,
                        spk_pq_secret=spk.pq_sk,
                        opk_x_secret=opk.x_secret,
                        opk_pq_secret=opk.pq_sk)


def test_v2_ephemeral_is_fresh_per_message(parties):
    sender, spk, opk = parties
    a = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64, b"same",
                       opk=_opk_view(opk))
    b = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64, b"same",
                       opk=_opk_view(opk))
    assert a["eph_pub"] != b["eph_pub"]
    assert a["ct"] != b["ct"]


def test_v2_half_opk_is_a_programming_error(parties):
    sender, spk, opk = parties
    blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64, b"x",
                          opk=_opk_view(opk))
    with pytest.raises(ValueError):
        decrypt_from_v2(sender.box_pub_b64, blob,
                        spk_x_secret=spk.x_secret,
                        spk_pq_secret=spk.pq_sk,
                        opk_x_secret=opk.x_secret)


def test_hkdf_labels_are_domain_separated():
    """Direct check (Codex review): identical inputs under the v1
    and v2 labels must give different keys — if the v2 label ever
    regressed to the v1 string this fails by construction."""
    from hermes_relay.crypto import _hybrid_key, _hybrid_key_v2
    ss = b"\x01" * 32
    assert _hybrid_key(ss, ss) != _hybrid_key_v2(ss, ss, ss, ss)
    assert _hybrid_key(ss, ss) != _hybrid_key_v2(ss, ss, None, ss)


def test_v1_and_v2_are_domain_separated(parties):
    """A v2 blob must not open through the v1 path and vice versa —
    the HKDF info strings differ, so keys can never coincide."""
    sender, spk, opk = parties
    recipient = new_identity("Recipient")
    card = {"box_pub": recipient.box_pub_b64,
            "mlkem_pub": recipient.mlkem_pub_b64}
    v1_blob = sender.encrypt_for(card, b"v1 body")
    with pytest.raises(Exception):
        decrypt_from_v2(sender.box_pub_b64,
                        {"eph_pub": spk.x_pub_b64,
                         "kem_ct": v1_blob["kem_ct"], "ct": v1_blob["ct"]},
                        spk_x_secret=spk.x_secret,
                        spk_pq_secret=spk.pq_sk)
    v2_blob = encrypt_for_v2(sender, spk.x_pub_b64, spk.pq_pub_b64,
                             b"v2 body", opk=_opk_view(opk))
    with pytest.raises(Exception):
        recipient.decrypt_from(sender.box_pub_b64, v2_blob)
