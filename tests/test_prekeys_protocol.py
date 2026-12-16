"""Prekey protocol objects + v2 envelope path (docs/PREKEYS.md, step 3).

The claims under test:
  * Bundles and fetches are dual-signed over the whole object: either
    half stripped/tampered, a bundle naming a different sender than
    the pinned card, malformed key material, duplicate OPK ids, or
    an expired SPK all fail verification entire.
  * A v2 envelope opens only through the prekey path — never by
    falling back to the v1 static keys — and a stripped ``opk_id``
    (SPK-decaps downgrade) fails to open.
  * Consumption semantics: a successful SecretBox open of an OPK
    envelope consumes the OPK (callback fires BEFORE payload
    verification, so even a junk-payload envelope spends it), while
    an envelope that fails to open consumes nothing. After
    consumption, a verbatim replay of the captured envelope fails —
    there is no private half left to open it with.
"""

import copy
import time

import nacl.secret
import nacl.utils
import pytest

from hermes_relay.crypto import (b64e, canonical_json, encrypt_for_v2,
                                 generate_prekey_pair, new_identity)
from hermes_relay.protocol import (build_message_envelope,
                                   build_prekey_bundle, build_prekey_fetch,
                                   open_message_envelope,
                                   verify_prekey_bundle, verify_prekey_fetch)
from hermes_relay.store import Store


@pytest.fixture()
def pair():
    return new_identity("Alice"), new_identity("Bob")


def _prekeys():
    """A recipient SPK + two OPKs, as (spk_pair, [opk_pairs])."""
    return generate_prekey_pair(), [generate_prekey_pair(),
                                    generate_prekey_pair()]


def _bundle_view(spk, opks, spk_expires=None):
    view = {"spk_id": "spk-1", "spk_x_pub": spk.x_pub_b64,
            "spk_pq_pub": spk.pq_pub_b64,
            "opk": None}
    return view


def _send_prekey(spk, opk=None):
    view = {"spk_id": "spk-1", "spk_x_pub": spk.x_pub_b64,
            "spk_pq_pub": spk.pq_pub_b64, "opk": None}
    if opk is not None:
        view["opk"] = {"id": "opk-1", "x_pub": opk.x_pub_b64,
                       "pq_pub": opk.pq_pub_b64}
    return view


class _Lookup:
    """In-memory prekey_lookup: spk always held; OPK held until the
    consumed callback deletes it (mirrors the store's hard DELETE)."""

    def __init__(self, spk, opks=None):
        self.spk = spk
        self.opks = dict(opks or {})
        self.consumed = []

    def __call__(self, spk_id, opk_id):
        if spk_id != "spk-1":
            return None
        out = {"spk_x_secret": self.spk.x_secret,
               "spk_pq_secret": self.spk.pq_sk}
        if opk_id is not None:
            opk = self.opks.get(opk_id)
            if opk is None:
                return None
            out["opk_x_secret"] = opk.x_secret
            out["opk_pq_secret"] = opk.pq_sk
        return out

    def consume(self, opk_id):
        self.consumed.append(opk_id)
        self.opks.pop(opk_id, None)


# ----------------------------------------------------------------------
# Bundles
# ----------------------------------------------------------------------

def _bundle(bob, spk, opks, expires="future"):
    if expires == "future":
        expires = time.time() + 3600
    return build_prekey_bundle(
        bob,
        {"id": "spk-1", "x_pub": spk.x_pub_b64, "pq_pub": spk.pq_pub_b64,
         "expires": expires},
        [{"id": f"opk-{i}", "x_pub": o.x_pub_b64, "pq_pub": o.pq_pub_b64}
         for i, o in enumerate(opks)])


def test_bundle_round_trip(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    bundle = _bundle(bob, spk, opks, expires=time.time() + 3600)
    assert verify_prekey_bundle(bundle, bob.public_card()) is True


def test_bundle_tamper_and_strip_fail(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    bundle = _bundle(bob, spk, opks)
    bad = copy.deepcopy(bundle)
    bad["opks"][0]["x_pub"] = generate_prekey_pair().x_pub_b64
    assert verify_prekey_bundle(bad, bob.public_card()) is False
    for field in ("sig", "pq_sig"):
        bad = copy.deepcopy(bundle)
        bad[field] = ""
        assert verify_prekey_bundle(bad, bob.public_card()) is False


def test_bundle_wrong_sender_and_expired_spk_fail(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    bundle = _bundle(bob, spk, opks)
    # A bundle from Bob presented against Alice's pinned card.
    assert verify_prekey_bundle(bundle, alice.public_card()) is False
    expired = _bundle(bob, spk, opks, expires=time.time() - 1)
    assert verify_prekey_bundle(expired, bob.public_card()) is False


def test_bundle_malformed_keys_and_duplicate_opks_fail(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    bad = _bundle(bob, spk, opks)
    bad["spk"]["x_pub"] = b64e(b"short")
    # Re-sign so only the shape check can reject it.
    bad.update(bob.sign_dual(bad))
    assert verify_prekey_bundle(bad, bob.public_card()) is False
    dup = build_prekey_bundle(
        bob,
        {"id": "spk-1", "x_pub": spk.x_pub_b64, "pq_pub": spk.pq_pub_b64,
         "expires": time.time() + 3600},
        [{"id": "opk-0", "x_pub": opks[0].x_pub_b64,
          "pq_pub": opks[0].pq_pub_b64}] * 2)
    assert verify_prekey_bundle(dup, bob.public_card()) is False


def test_bundle_missing_nan_expiry_stale_ts_and_aliased_keys_fail(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    # No expiry at all, and a NaN expiry: the SPK must not be immortal.
    for expires in (None, float("nan")):
        bundle = _bundle(bob, spk, opks, expires=expires)
        assert verify_prekey_bundle(bundle, bob.public_card()) is False
    # A year-old signed ts is stale even with a live SPK expiry.
    stale = build_prekey_bundle(
        bob,
        {"id": "spk-1", "x_pub": spk.x_pub_b64, "pq_pub": spk.pq_pub_b64,
         "expires": time.time() + 3600},
        [], ts=time.time() - 365 * 86400)
    assert verify_prekey_bundle(stale, bob.public_card()) is False
    # The same key material under two OPK ids aliases one private
    # half — "consuming" one id would leave the key live under the
    # other, so the bundle is rejected entire.
    aliased = build_prekey_bundle(
        bob,
        {"id": "spk-1", "x_pub": spk.x_pub_b64, "pq_pub": spk.pq_pub_b64,
         "expires": time.time() + 3600},
        [{"id": "opk-a", "x_pub": opks[0].x_pub_b64,
          "pq_pub": opks[0].pq_pub_b64},
         {"id": "opk-b", "x_pub": opks[0].x_pub_b64,
          "pq_pub": opks[0].pq_pub_b64}])
    assert verify_prekey_bundle(aliased, bob.public_card()) is False


# ----------------------------------------------------------------------
# Fetch
# ----------------------------------------------------------------------

def test_fetch_round_trip_and_failures(pair):
    alice, bob = pair
    req = build_prekey_fetch(alice, ["127.0.0.1:8799"])
    assert verify_prekey_fetch(req) is True
    bad = copy.deepcopy(req)
    bad["pq_sig"] = ""
    assert verify_prekey_fetch(bad) is False
    stale = build_prekey_fetch(alice, ["127.0.0.1:8799"],
                               ts=time.time() - 7200)
    assert verify_prekey_fetch(stale) is False
    nan_ts = build_prekey_fetch(alice, ["127.0.0.1:8799"],
                                ts=float("nan"))
    assert verify_prekey_fetch(nan_ts) is False
    bad = copy.deepcopy(req)
    bad["sig"] = ""
    assert verify_prekey_fetch(bad) is False


# ----------------------------------------------------------------------
# v2 envelopes
# ----------------------------------------------------------------------

def test_v2_opk_envelope_round_trip_and_consumption(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    opk = opks[0]
    envelope, inner = build_message_envelope(
        alice, bob.public_card(), "hello v2",
        prekey=_send_prekey(spk, opk))
    assert envelope["eph_pub"] and envelope["spk_id"] == "spk-1"
    assert envelope["opk_id"] == "opk-1"
    lookup = _Lookup(spk, {"opk-1": opk})
    opened = open_message_envelope(bob, envelope, alice.public_card(),
                                   prekey_lookup=lookup,
                                   on_prekey_consumed=lookup.consume)
    assert opened == inner and opened["body"] == "hello v2"
    assert lookup.consumed == ["opk-1"]
    # Verbatim replay after consumption: no private half left.
    assert open_message_envelope(bob, envelope, alice.public_card(),
                                 prekey_lookup=lookup,
                                 on_prekey_consumed=lookup.consume) is None


def test_v2_injected_opk_id_on_spk_only_envelope_cannot_burn_opk(pair):
    """Outer envelope fields are unsigned: replaying a captured
    SPK-only envelope with an injected opk_id must fail closed at
    the protocol layer (the lookup holds no OPK halves for it), and
    must NOT fire the consumption callback."""
    alice, bob = pair
    spk, opks = _prekeys()
    envelope, _ = build_message_envelope(
        alice, bob.public_card(), "spk only", prekey=_send_prekey(spk))
    injected = dict(envelope, opk_id="opk-1")

    def spk_only_lookup(spk_id, opk_id):
        return {"spk_x_secret": spk.x_secret, "spk_pq_secret": spk.pq_sk}

    consumed = []
    assert open_message_envelope(bob, injected, alice.public_card(),
                                 prekey_lookup=spk_only_lookup,
                                 on_prekey_consumed=consumed.append) is None
    assert consumed == []


def test_v2_spk_only_round_trip(pair):
    alice, bob = pair
    spk, _ = _prekeys()
    envelope, inner = build_message_envelope(
        alice, bob.public_card(), "spk only", prekey=_send_prekey(spk))
    assert "opk_id" not in envelope
    lookup = _Lookup(spk)
    opened = open_message_envelope(bob, envelope, alice.public_card(),
                                   prekey_lookup=lookup,
                                   on_prekey_consumed=lookup.consume)
    assert opened == inner
    assert lookup.consumed == []  # nothing one-time to consume


def test_v2_envelope_never_falls_back_to_v1(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    envelope, _ = build_message_envelope(
        alice, bob.public_card(), "no fallback",
        prekey=_send_prekey(spk, opks[0]))
    # No lookup supplied: the static v1 keys must NOT open it.
    assert open_message_envelope(bob, envelope,
                                 alice.public_card()) is None
    # Unknown spk_id: lookup declines, envelope drops.
    lookup = _Lookup(spk, {"opk-1": opks[0]})
    bad = dict(envelope, spk_id="spk-unknown")
    assert open_message_envelope(bob, bad, alice.public_card(),
                                 prekey_lookup=lookup) is None


def test_v2_stripped_opk_id_downgrade_fails_and_consumes_nothing(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    envelope, _ = build_message_envelope(
        alice, bob.public_card(), "downgrade attempt",
        prekey=_send_prekey(spk, opks[0]))
    stripped = {k: v for k, v in envelope.items() if k != "opk_id"}
    lookup = _Lookup(spk, {"opk-1": opks[0]})
    assert open_message_envelope(bob, stripped, alice.public_card(),
                                 prekey_lookup=lookup,
                                 on_prekey_consumed=lookup.consume) is None
    assert lookup.consumed == []


def test_v2_failed_open_consumes_nothing(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    envelope, _ = build_message_envelope(
        alice, bob.public_card(), "tampered",
        prekey=_send_prekey(spk, opks[0]))
    bad = dict(envelope, ct=envelope["ct"][:-4] + "AAAA")
    lookup = _Lookup(spk, {"opk-1": opks[0]})
    assert open_message_envelope(bob, bad, alice.public_card(),
                                 prekey_lookup=lookup,
                                 on_prekey_consumed=lookup.consume) is None
    assert lookup.consumed == [] and "opk-1" in lookup.opks


def test_v2_successful_open_consumes_even_when_payload_is_junk(pair):
    alice, bob = pair
    spk, opks = _prekeys()
    opk = opks[0]
    # An envelope that decrypts fine but whose inner payload carries
    # no valid signature: the OPK is spent the moment the box opens,
    # before payload verification (docs/PREKEYS.md rationale).
    packet = {"payload": {"id": "x", "ts": time.time(), "body": "junk",
                          "from_name": "Alice"},
              "sig": "", "pq_sig": ""}
    blob = encrypt_for_v2(alice, spk.x_pub_b64, spk.pq_pub_b64,
                          canonical_json(packet),
                          opk={"x_pub": opk.x_pub_b64,
                               "pq_pub": opk.pq_pub_b64})
    envelope = {"v": 1, "type": "message", "from": alice.sign_pub_b64,
                "to": bob.sign_pub_b64, "spk_id": "spk-1",
                "opk_id": "opk-1", **blob}
    lookup = _Lookup(spk, {"opk-1": opk})
    assert open_message_envelope(bob, envelope, alice.public_card(),
                                 prekey_lookup=lookup,
                                 on_prekey_consumed=lookup.consume) is None
    assert lookup.consumed == ["opk-1"]


def test_v2_envelope_with_store_backed_lookup(pair, tmp_path):
    """Protocol + store compose: the lookup unwraps our own prekeys
    from the store, and the consumed callback is the store's hard
    DELETE — after opening, the OPK row is gone from the DB."""
    alice, bob = pair
    spk, opks = _prekeys()
    opk = opks[0]
    box = nacl.secret.SecretBox(nacl.utils.random(32))
    store = Store(tmp_path / "relay.db")
    store.add_own_prekey(box=box, prekey_id="spk-1", kind="spk",
                         x_pub=spk.x_pub_b64, x_secret=spk.x_secret,
                         pq_pub=spk.pq_pub_b64, pq_secret=spk.pq_sk)
    store.add_own_prekey(box=box, prekey_id="opk-1", kind="opk",
                         x_pub=opk.x_pub_b64, x_secret=opk.x_secret,
                         pq_pub=opk.pq_pub_b64, pq_secret=opk.pq_sk)

    def lookup(spk_id, opk_id):
        out = {}
        for pid, prefix in ((spk_id, "spk"), (opk_id, "opk")):
            if pid is None:
                continue
            row = store.get_own_prekey(pid)
            if row is None:
                return None
            secrets = store.unwrap_own_prekey(row, box)
            out[f"{prefix}_x_secret"] = secrets["x_secret"]
            out[f"{prefix}_pq_secret"] = secrets["pq_secret"]
        return out

    envelope, inner = build_message_envelope(
        alice, bob.public_card(), "store-backed",
        prekey=_send_prekey(spk, opk))
    opened = open_message_envelope(
        bob, envelope, alice.public_card(), prekey_lookup=lookup,
        on_prekey_consumed=store.delete_own_prekey)
    assert opened == inner
    assert store.get_own_prekey("opk-1") is None       # hard-deleted
    assert store.get_own_prekey("spk-1") is not None   # SPK survives
    store.close()
