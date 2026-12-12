"""Add-by-ID discovery: Relay IDs, endpoint records, DHT backends.

Hermetic by construction: the network is a shared in-memory FakeDHT
implementing the same publish/lookup contract as the Mainline backend.
"""

import time

import pytest

from hermes_relay.client import RelayClient, RelayError
from hermes_relay.crypto import canonical_json, new_identity
from hermes_relay.discovery import (FakeDHT, MainlineDHT, NullDiscovery,
                                    build_endpoint_record,
                                    identity_relay_id, is_relay_id,
                                    normalize_relay_id, parse_relay_id,
                                    relay_id_from_pubs, resolve_card,
                                    verify_endpoint_record)
from hermes_relay.mcp_server import RelayMCPServer

from helpers import Peer, make_peers


# ---------------------------------------------------------------------------
# Relay ID format + binding
# ---------------------------------------------------------------------------

def test_relay_id_format_and_parse():
    ident = new_identity("Alice")
    rid = identity_relay_id(ident)
    assert rid.startswith("hr_")
    target, commit = parse_relay_id(rid)
    import hashlib
    assert target == hashlib.sha1(ident.sign_pub).digest()
    digest = hashlib.sha256(ident.sign_pub + ident.box_pub
                            + ident.mlkem_pk + ident.mldsa_pk).digest()
    assert commit == digest[:20]
    # parse is tolerant of case/dashes/whitespace, output is canonical
    assert normalize_relay_id("  " + rid.upper().replace("-", "") + " ") \
        == rid
    assert is_relay_id(rid)
    assert not is_relay_id("hr1_not-an-id")
    assert not is_relay_id("hello")
    with pytest.raises(ValueError):
        parse_relay_id("hr_tooshort")


def test_relay_id_unique_per_identity():
    a, b = new_identity("A"), new_identity("B")
    assert identity_relay_id(a) != identity_relay_id(b)
    # the ID is derivable from the public card alone
    card = a.public_card(["127.0.0.1:1"])
    from hermes_relay.discovery import card_relay_id
    assert card_relay_id(card) == identity_relay_id(a)


# ---------------------------------------------------------------------------
# Endpoint records: verify rules
# ---------------------------------------------------------------------------

def test_record_roundtrip_via_fake_dht():
    dht = FakeDHT()
    ident = new_identity("Alice")
    record = build_endpoint_record(ident, ["192.0.2.10:8799",
                                           "198.51.100.3:8799"])
    assert dht.publish(ident, record)
    card = resolve_card(dht, identity_relay_id(ident))
    assert card is not None
    assert card["sign_pub"] == ident.sign_pub_b64
    assert card["addresses"] == ["192.0.2.10:8799", "198.51.100.3:8799"]


def test_record_tampered_addresses_rejected():
    ident = new_identity("Alice")
    record = build_endpoint_record(ident, ["192.0.2.10:8799"])
    record["addresses"] = ["203.0.113.99:8799"]  # attacker redirect
    with pytest.raises(ValueError):
        verify_endpoint_record(record, identity_relay_id(ident))


def test_record_stripped_pq_signature_rejected():
    ident = new_identity("Alice")
    record = build_endpoint_record(ident, ["192.0.2.10:8799"])
    record["pq_sig"] = ""
    with pytest.raises(ValueError):
        verify_endpoint_record(record, identity_relay_id(ident))
    record = build_endpoint_record(ident, ["192.0.2.10:8799"])
    del record["pq_sig"]
    with pytest.raises(ValueError):
        verify_endpoint_record(record, identity_relay_id(ident))


def test_record_expired_rejected():
    ident = new_identity("Alice")
    old = time.time() - 7200
    record = build_endpoint_record(ident, ["192.0.2.10:8799"], now=old)
    with pytest.raises(ValueError):
        verify_endpoint_record(record, identity_relay_id(ident))
    dht = FakeDHT()
    dht.publish(ident, record)
    assert resolve_card(dht, identity_relay_id(ident)) is None


def test_record_for_different_key_never_resolves():
    """Mallory's record planted under Alice's ID target must not
    resolve for Alice's ID — the ID commits to Alice's keys."""
    dht = FakeDHT()
    alice, mallory = new_identity("Alice"), new_identity("Mallory")
    forged = build_endpoint_record(mallory, ["203.0.113.66:8799"])
    dht.inject(identity_relay_id(alice), forged)
    assert resolve_card(dht, identity_relay_id(alice)) is None
    # ...while Mallory's own ID resolves her record just fine
    dht.publish(mallory, forged)
    assert resolve_card(dht, identity_relay_id(mallory)) is not None


def test_record_with_swapped_pq_keys_rejected():
    """Same signing key, someone else's PQ keys: the commitment in the
    ID covers all four keys, so this must fail even with both
    signatures individually valid."""
    alice, mallory = new_identity("Alice"), new_identity("Mallory")
    record = build_endpoint_record(alice, ["192.0.2.10:8799"])
    record["mlkem_pub"] = mallory.mlkem_pub_b64
    record["mldsa_pub"] = mallory.mldsa_pub_b64
    record["relay_id"] = identity_relay_id(alice)
    record.update({"sig": alice.sign(record),
                   "pq_sig": mallory.sign_pq(record)})
    with pytest.raises(ValueError):
        verify_endpoint_record(record, identity_relay_id(alice))


def test_fake_dht_seq_rollback_rejected():
    dht = FakeDHT()
    ident = new_identity("Alice")
    newer = build_endpoint_record(ident, ["192.0.2.10:8799"], seq=2000)
    older = build_endpoint_record(ident, ["203.0.113.1:8799"], seq=1000)
    assert dht.publish(ident, newer)
    assert not dht.publish(ident, older)
    card = resolve_card(dht, identity_relay_id(ident))
    assert card["addresses"] == ["192.0.2.10:8799"]


def test_record_is_too_big_for_one_bep44_value():
    """Why the Mainline backend chunks: a dual-signed record with PQ
    keys is ~9 KB; BEP 44 values cap at 1000 bytes."""
    ident = new_identity("Alice")
    record = build_endpoint_record(ident, ["192.0.2.10:8799"])
    assert len(canonical_json(record)) > 5000


def test_mainline_lookup_of_malformed_id_is_none_without_network():
    backend = MainlineDHT()
    assert backend.lookup("not an id") is None
    assert resolve_card(NullDiscovery(), "hr_whatever") is None


def test_immutable_target_is_bencode_hash():
    """BEP 44 hashes the BENCODED value for immutable targets — the
    raw-bytes hash stores chunks where no lookup finds them (Codex
    review catch, verified against the spec)."""
    import hashlib
    from hermes_relay.discovery import _bencode, _immutable_target
    chunk = b"x" * 900
    assert _immutable_target(chunk) == \
        hashlib.sha1(_bencode(chunk)).digest()
    assert _immutable_target(chunk) != hashlib.sha1(chunk).digest()
    assert _bencode(chunk) == b"900:" + chunk


def test_mainline_manifest_uses_bencode_targets(monkeypatch):
    """publish() must point the manifest at the same targets the chunk
    puts used — captured hermetically by stubbing the network puts."""
    from hermes_relay.discovery import _immutable_target
    backend = MainlineDHT()
    stored, manifest_seen = [], {}

    def fake_put_immutable(chunk):
        stored.append(chunk)
        return True

    def fake_put_mutable(identity, manifest, seq):
        manifest_seen.update(manifest)
        return True

    monkeypatch.setattr(backend, "_put_immutable", fake_put_immutable)
    monkeypatch.setattr(backend, "_put_mutable", fake_put_mutable)
    ident = new_identity("Alice")
    record = build_endpoint_record(ident, ["192.0.2.10:8799"])
    assert backend.publish(ident, record)
    raw = canonical_json(record)
    chunks = [raw[i:i + 900] for i in range(0, len(raw), 900)]
    assert b"".join(stored) == raw
    assert manifest_seen[b"h"] == b"".join(
        _immutable_target(c) for c in chunks)
    assert manifest_seen[b"n"] == len(chunks)


def test_record_overlong_lifetime_rejected():
    """A record claiming a lifetime beyond the protocol maximum is
    non-conformant even when its owner signed it."""
    ident = new_identity("Alice")
    record = build_endpoint_record(ident, ["192.0.2.10:8799"])
    record["exp"] = record["ts"] + 86400 * 30
    record.update(ident.sign_dual(record))
    with pytest.raises(ValueError):
        verify_endpoint_record(record, identity_relay_id(ident))


# ---------------------------------------------------------------------------
# Add-by-ID end to end (two daemons, one fake DHT, ID only)
# ---------------------------------------------------------------------------

def test_add_by_id_end_to_end(tmp_path):
    alice, bob = make_peers(tmp_path)
    try:
        assert alice.publish_discovery()
        # Bob knows NOTHING about Alice except her Relay ID.
        result = bob.client.add_contact_by_id(alice.relay_id(),
                                              intro="hi via id")
        assert result["request_sent"] is True
        assert result["via"] == "dht"
        assert result["status"] == "pending_out"
        requests = alice.client.list_requests()
        assert len(requests) == 1
        assert requests[0]["intro"] == "hi via id"
        alice.client.accept_request(requests[0]["id"])
        assert bob.client.list_contacts()[0]["status"] == "accepted"
        sent = bob.client.send("Alice", "found you by ID only")
        assert sent["status"] == "delivered"
        inbox = alice.client.inbox()
        assert [m["body"] for m in inbox] == ["found you by ID only"]
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_add_by_id_queued_when_dht_down_then_completes(tmp_path):
    alice, bob = make_peers(tmp_path)
    try:
        bob.dht.down = True
        result = bob.client.add_contact_by_id(alice.relay_id(),
                                              intro="queued hello")
        assert result["queued"] is True
        assert result["status"] == "pending_resolution"
        assert bob.client.list_contacts() == []
        assert len(bob.client.pending_lookups()) == 1
        # DHT recovers; Alice publishes; Bob's daemon flush resolves
        # the queued lookup and sends the request on its own.
        bob.dht.down = False
        assert alice.publish_discovery()
        bob.daemon.flush_outbox_once()
        assert bob.client.pending_lookups() == []
        contacts = bob.client.list_contacts()
        assert len(contacts) == 1
        assert contacts[0]["status"] == "pending_out"
        requests = alice.client.list_requests()
        assert len(requests) == 1
        assert requests[0]["intro"] == "queued hello"
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_dht_down_invite_flow_unaffected(tmp_path):
    """Discovery failing must never break v1 behavior."""
    alice, bob = make_peers(tmp_path)
    try:
        alice.dht.down = bob.dht.down = True
        from helpers import befriend
        befriend(alice, bob)
        sent = bob.client.send("Alice", "invites still work")
        assert sent["status"] == "delivered"
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_add_by_id_rejects_own_and_malformed(tmp_path):
    alice, bob = make_peers(tmp_path)
    try:
        with pytest.raises(RelayError):
            bob.client.add_contact_by_id(bob.relay_id())
        with pytest.raises(RelayError):
            bob.client.add_contact_by_id("hr_nonsense")
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_add_contact_any_autodetect(tmp_path):
    alice, bob = make_peers(tmp_path)
    try:
        alice.publish_discovery()
        by_id = bob.client.add_contact_any(alice.relay_id())
        assert by_id["via"] == "dht"
        with pytest.raises(RelayError):
            bob.client.add_contact_any("definitely not anything")
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_add_by_address_completes_on_accept(tmp_path):
    """Bare host:port add: no keys known up front; the peer's signed
    accept completes the contact with their real card."""
    alice, bob = make_peers(tmp_path)
    try:
        result = bob.client.add_by_address(f"127.0.0.1:{alice.port}")
        assert result["request_sent"] is True
        requests = alice.client.list_requests()
        assert len(requests) == 1
        alice.client.accept_request(requests[0]["id"])
        contacts = bob.client.list_contacts()
        assert len(contacts) == 1
        assert contacts[0]["status"] == "accepted"
        assert bob.client.pending_lookups() == []
        sent = bob.client.send("Alice", "added by raw address")
        assert sent["status"] == "delivered"
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_unrelated_accept_cannot_complete_address_lookup(tmp_path):
    """While Bob has an address lookup pending for Alice's address, a
    perfectly valid accept from MALLORY (whose card does not advertise
    that address) must change nothing — otherwise any signer could
    become an accepted contact uninvited (Codex review catch)."""
    from hermes_relay.protocol import build_contact_accept
    from helpers import Peer
    dht = FakeDHT()
    alice = Peer(tmp_path / "alice", "Alice", dht=dht)
    bob = Peer(tmp_path / "bob", "Bob", dht=dht)
    mallory = Peer(tmp_path / "mallory", "Mallory", dht=dht)
    try:
        bob.client.add_by_address(f"127.0.0.1:{alice.port}")
        assert len(bob.client.pending_lookups()) == 1
        # Mallory fires a valid dual-signed accept at Bob's daemon.
        accept = build_contact_accept(mallory.client.identity,
                                      mallory.client.my_addresses)
        status, _ = bob.daemon.handle_contact_accept(accept, "127.0.0.1")
        assert status == 202  # same generic response as always
        assert bob.client.list_contacts() == []        # NOT accepted
        assert len(bob.client.pending_lookups()) == 1  # lookup intact
        # Alice's own accept (her card advertises the address) completes.
        requests = alice.client.list_requests()
        alice.client.accept_request(requests[0]["id"])
        contacts = bob.client.list_contacts()
        assert len(contacts) == 1
        assert contacts[0]["name"] == "Alice"
        assert contacts[0]["status"] == "accepted"
    finally:
        alice.stop_daemon()
        bob.stop_daemon()
        mallory.stop_daemon()


def test_discovery_off_setting_honored_by_client(tmp_path):
    solo = Peer(tmp_path / "solo", "Solo", start_daemon=False)
    solo.client.update_settings(discovery="off")
    fresh = RelayClient(solo.home)
    assert isinstance(fresh.discovery, NullDiscovery)
    other_id = identity_relay_id(new_identity("Other"))
    result = fresh.add_contact_by_id(other_id)
    assert result["queued"] is True


def test_mcp_add_by_id(tmp_path):
    alice, bob = make_peers(tmp_path)
    try:
        alice.publish_discovery()
        server = RelayMCPServer(bob.home, discovery=bob.dht)
        out = server.call_tool("add_contact_by_id",
                               {"relay_id": alice.relay_id()})
        assert out["via"] == "dht"
        info = server.call_tool("my_invite", {})
        assert info["relay_id"] == bob.relay_id()
    finally:
        alice.stop_daemon()
        bob.stop_daemon()


def test_daemon_owner_api_add_by_id(tmp_path):
    alice, bob = make_peers(tmp_path)
    try:
        alice.publish_discovery()
        status, body = bob.daemon.handle_api(
            "POST", "/api/add", {}, {"invite": alice.relay_id()})
        assert status == 200
        assert body["via"] == "dht"
        state_status, state = bob.daemon.handle_api(
            "GET", "/api/state", {}, {})
        assert state_status == 200
        assert state["account"]["relay_id"] == bob.relay_id()
    finally:
        alice.stop_daemon()
        bob.stop_daemon()
