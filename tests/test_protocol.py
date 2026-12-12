from hermes_relay.crypto import new_identity
from hermes_relay.protocol import (build_message_envelope, build_receipt,
                                   delivery_addresses,
                                   open_message_envelope, verify_receipt)


def test_envelope_roundtrip_and_tamper():
    alice, bob = new_identity("Alice"), new_identity("Bob")
    envelope, inner = build_message_envelope(
        alice, bob.public_card(), "meet at noon")
    opened = open_message_envelope(bob, envelope, alice.public_card())
    assert opened["body"] == "meet at noon"
    assert opened["id"] == inner["id"]
    # envelope carries the hybrid KEM ciphertext, not a bare Box blob
    assert envelope["kem_ct"] and envelope["ct"]
    # tampered ciphertext fails
    bad = dict(envelope, ct=envelope["ct"][:-4] + "AAAA")
    assert open_message_envelope(bob, bad, alice.public_card()) is None
    # tampered KEM ciphertext fails (PQ half is load-bearing)
    bad = dict(envelope, kem_ct=envelope["kem_ct"][:-4] + "AAAA")
    assert open_message_envelope(bob, bad, alice.public_card()) is None
    # wrong recipient cannot open
    eve = new_identity("Eve")
    assert open_message_envelope(eve, envelope, alice.public_card()) is None


def test_envelope_rejects_stripped_pq_signature():
    """Downgrade resistance: an envelope whose inner packet lost its
    ML-DSA signature (simulating a classical-only sender or a stripping
    relay) must not verify, even with a valid Ed25519 signature."""
    import json

    from hermes_relay.crypto import canonical_json

    alice, bob = new_identity("Alice"), new_identity("Bob")
    inner = {"id": "x1", "ts": 1.0, "body": "hi", "from_name": "Alice"}
    packet = {"payload": inner, "sig": alice.sign(inner)}  # no pq_sig!
    envelope = {"v": 1, "type": "message", "from": alice.sign_pub_b64,
                "to": bob.sign_pub_b64}
    envelope.update(alice.encrypt_for(bob.public_card(),
                                      canonical_json(packet)))
    assert open_message_envelope(bob, envelope, alice.public_card()) is None


def test_receipt_signing():
    alice, bob = new_identity("Alice"), new_identity("Bob")
    receipt = build_receipt(bob, "msg-123")
    assert verify_receipt(receipt, bob.sign_pub_b64, bob.mldsa_pub_b64,
                          "msg-123")
    assert not verify_receipt(receipt, alice.sign_pub_b64,
                              alice.mldsa_pub_b64, "msg-123")
    assert not verify_receipt(receipt, bob.sign_pub_b64, bob.mldsa_pub_b64,
                              "msg-999")
    # a receipt with the PQ half stripped does not verify
    stripped = {k: v for k, v in receipt.items() if k != "pq_sig"}
    assert not verify_receipt(stripped, bob.sign_pub_b64, bob.mldsa_pub_b64,
                              "msg-123")


def test_delivery_addresses_pin_semantics():
    contact = {"addresses": ["a:1", "b:2"], "pinned": 0}
    assert delivery_addresses(contact) == ["a:1", "b:2"]
    contact["pinned"] = 1
    assert delivery_addresses(contact) == ["a:1"]
    legacy = {"address": "only:1"}
    assert delivery_addresses(legacy) == ["only:1"]
