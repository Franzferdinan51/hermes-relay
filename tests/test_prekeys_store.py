"""Prekey store tables (docs/PREKEYS.md, implementation step 2).

The claims under test:
  * The store wraps own prekey secrets itself — no API path persists
    a plaintext prekey secret — and consumption is a HARD delete:
    the row (and its wrapped secret) is gone, not flagged. There is
    no 'consumed' state.
  * Peer bundles: a fresh bundle replaces the old one, but re-saving
    a bundle never resurrects a spent OPK; a failed replacement
    rolls back whole. Sender-side OPKs are spent oldest-first,
    exactly once each, via an atomic take.
  * contacts.prekey_capable is a one-way pin (no silent downgrade)
    and migrates onto pre-existing databases.
"""

import sqlite3

import nacl.secret
import nacl.utils
import pytest

from hermes_relay import pq
from hermes_relay.crypto import b64d
from hermes_relay.store import Store


def _box():
    return nacl.secret.SecretBox(nacl.utils.random(32))


def _add_own(store, box, prekey_id, kind="opk"):
    return store.add_own_prekey(
        box=box, prekey_id=prekey_id, kind=kind,
        x_pub="xpub-" + prekey_id,
        x_secret=b"x" * 32,
        pq_pub="pqpub-" + prekey_id,
        pq_secret=b"p" * pq.MLKEM_SK_LEN)


def test_own_prekey_wrapped_at_rest_and_unwrap_round_trip(tmp_path):
    box = _box()
    store = Store(tmp_path / "relay.db")
    row = _add_own(store, box, "opk-1")
    # At rest the columns are SecretBox ciphertext under the local
    # key: not the raw secret, and undecryptable without the box.
    assert b64d(row["x_secret_wrapped"]) != b"x" * 32
    with pytest.raises(Exception):
        _box().decrypt(b64d(row["x_secret_wrapped"]))
    out = store.unwrap_own_prekey(row, box)
    assert out == {"x_secret": b"x" * 32,
                   "pq_secret": b"p" * pq.MLKEM_SK_LEN}
    store.close()


def test_own_prekey_rejects_wrong_length_secrets(tmp_path):
    store = Store(tmp_path / "relay.db")
    with pytest.raises(ValueError):
        store.add_own_prekey(
            box=_box(), prekey_id="bad", kind="opk", x_pub="x",
            x_secret=b"short", pq_pub="p",
            pq_secret=b"p" * pq.MLKEM_SK_LEN)
    assert store.count_own_prekeys() == 0
    store.close()


def test_own_prekey_hard_delete_on_consumption(tmp_path):
    box = _box()
    store = Store(tmp_path / "relay.db")
    _add_own(store, box, "opk-1")
    assert store.count_own_prekeys(kind="opk") == 1
    assert store.delete_own_prekey("opk-1") is True
    assert store.get_own_prekey("opk-1") is None
    raw = sqlite3.connect(str(tmp_path / "relay.db"))
    assert raw.execute("SELECT COUNT(*) FROM prekeys_own").fetchone()[0] == 0
    store.close()


def test_own_prekey_issuance_is_once_only_and_stamps_expiry(tmp_path):
    box = _box()
    store = Store(tmp_path / "relay.db")
    _add_own(store, box, "opk-1")
    assert store.mark_own_prekey_issued("opk-1", expires_at=1234.5) is True
    row = store.get_own_prekey("opk-1")
    assert row["state"] == "issued" and row["expires_at"] == 1234.5
    # A second issuer loses: the row is no longer fresh.
    assert store.mark_own_prekey_issued("opk-1") is False
    assert store.list_own_prekeys(state="issued")[0]["id"] == "opk-1"
    store.close()


def test_current_own_spk_is_the_newest(tmp_path):
    box = _box()
    store = Store(tmp_path / "relay.db")
    _add_own(store, box, "spk-old", kind="spk")
    _add_own(store, box, "spk-new", kind="spk")
    _add_own(store, box, "opk-1", kind="opk")
    assert store.current_own_spk()["id"] == "spk-new"
    assert [r["id"] for r in store.list_own_prekeys(kind="opk")] == ["opk-1"]
    store.close()


def _bundle(store, peer, n_opks, tag="a"):
    store.save_peer_prekeys(
        peer, spk_id=f"spk-{tag}", spk_x_pub=f"sx-{tag}",
        spk_pq_pub=f"spq-{tag}", spk_expires_at=9999.0,
        opks=[{"id": f"opk-{tag}-{i}", "x_pub": f"x{i}",
               "pq_pub": f"pq{i}"} for i in range(n_opks)])


def test_peer_take_spends_oldest_first_once_each(tmp_path):
    store = Store(tmp_path / "relay.db")
    _bundle(store, "PEER", 3)
    spk = store.get_peer_spk("PEER")
    assert spk["spk_id"] == "spk-a" and spk["spk_x_pub"] == "sx-a"
    seen = []
    while True:
        opk = store.take_peer_opk("PEER")
        if opk is None:
            break
        seen.append(opk["opk_id"])
    assert seen == ["opk-a-0", "opk-a-1", "opk-a-2"]
    assert store.count_peer_opks("PEER") == 3
    assert store.count_peer_opks("PEER", unused_only=True) == 0
    # Spending the same OPK twice is refused at the SQL level.
    assert store.mark_peer_opk_used("PEER", "opk-a-0") is False
    store.close()


def test_peer_bundle_replacement_discards_stale_opks(tmp_path):
    store = Store(tmp_path / "relay.db")
    _bundle(store, "PEER", 2, tag="a")
    store.mark_peer_opk_used("PEER", "opk-a-0")
    _bundle(store, "PEER", 1, tag="b")
    assert store.get_peer_spk("PEER")["spk_id"] == "spk-b"
    assert store.count_peer_opks("PEER") == 1
    assert store.next_peer_opk("PEER")["opk_id"] == "opk-b-0"
    store.clear_peer_prekeys("PEER")
    assert store.get_peer_spk("PEER") is None
    store.close()


def test_peer_bundle_resave_never_resurrects_spent_opks(tmp_path):
    store = Store(tmp_path / "relay.db")
    _bundle(store, "PEER", 2, tag="a")
    assert store.take_peer_opk("PEER")["opk_id"] == "opk-a-0"
    _bundle(store, "PEER", 2, tag="a")  # same bundle fetched again
    assert store.count_peer_opks("PEER", unused_only=True) == 1
    assert store.next_peer_opk("PEER")["opk_id"] == "opk-a-1"
    store.close()


def test_peer_bundle_failed_replacement_rolls_back(tmp_path):
    store = Store(tmp_path / "relay.db")
    _bundle(store, "PEER", 2, tag="a")
    with pytest.raises(ValueError):
        store.save_peer_prekeys(
            "PEER", spk_id="spk-b", spk_x_pub="sx-b", spk_pq_pub="spq-b",
            opks=[{"id": "opk-b-0", "x_pub": "x"}])  # missing pq_pub
    assert store.get_peer_spk("PEER")["spk_id"] == "spk-a"
    assert store.count_peer_opks("PEER", unused_only=True) == 2
    store.close()


def test_peer_bundle_without_opks_still_records_spk(tmp_path):
    store = Store(tmp_path / "relay.db")
    _bundle(store, "PEER", 0)
    assert store.get_peer_spk("PEER")["spk_id"] == "spk-a"
    assert store.next_peer_opk("PEER") is None
    store.close()


def test_prekey_capable_one_way_pin_and_migration(tmp_path):
    # A database created by a pre-prekey build: contacts table
    # WITHOUT the column, opened by the new Store.
    path = tmp_path / "relay.db"
    raw = sqlite3.connect(str(path))
    raw.execute(
        "CREATE TABLE contacts (sign_pub TEXT PRIMARY KEY,"
        " box_pub TEXT NOT NULL, mlkem_pub TEXT NOT NULL DEFAULT '',"
        " mldsa_pub TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',"
        " label TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '',"
        " addresses TEXT NOT NULL DEFAULT '[]',"
        " pinned INTEGER NOT NULL DEFAULT 0,"
        " status TEXT NOT NULL DEFAULT 'accepted',"
        " created_at REAL NOT NULL, updated_at REAL NOT NULL)")
    raw.commit()
    raw.close()
    store = Store(path)
    contact = store.upsert_contact(sign_pub="PEER", box_pub="BOX",
                                   name="Peer")
    assert contact["prekey_capable"] == 0
    assert store.set_prekey_capable("PEER") is True
    assert store.get_contact("PEER")["prekey_capable"] == 1
    # One-way: setting it again can never clear the pin.
    assert store.set_prekey_capable("PEER") is True
    assert store.get_contact("PEER")["prekey_capable"] == 1
    assert store.set_prekey_capable("NOBODY") is False
    store.close()
