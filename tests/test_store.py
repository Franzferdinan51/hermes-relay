import sqlite3

from hermes_relay.crypto import new_identity
from hermes_relay.store import Store


def _store(tmp_path):
    return Store(tmp_path / "relay.db")


def _card(name="Bob"):
    ident = new_identity(name)
    return ident.sign_pub_b64, ident.box_pub_b64


def test_contact_lifecycle_and_search(tmp_path):
    store = _store(tmp_path)
    sign_pub, box_pub = _card()
    store.upsert_contact(sign_pub=sign_pub, box_pub=box_pub, name="Bob",
                         addresses=["192.168.1.5:8799", "203.0.113.9:8799"],
                         status="pending_out")
    contacts = store.list_contacts()
    assert len(contacts) == 1
    assert contacts[0]["status"] == "pending_out"
    assert contacts[0]["addresses"] == ["192.168.1.5:8799", "203.0.113.9:8799"]
    assert contacts[0]["address"] == "192.168.1.5:8799"
    # search by name, fingerprint fragment, and status filter
    assert store.list_contacts(search="bob")
    assert store.list_contacts(search=contacts[0]["fingerprint"][:5])
    assert store.list_contacts(status="accepted") == []
    assert store.resolve_contact("Bob")["sign_pub"] == sign_pub
    store.upsert_contact(sign_pub=sign_pub, box_pub=box_pub, status="accepted")
    assert store.list_contacts(status="accepted")


def test_rename_and_remove(tmp_path):
    store = _store(tmp_path)
    sign_pub, box_pub = _card()
    store.upsert_contact(sign_pub=sign_pub, box_pub=box_pub, name="Bob")
    assert store.rename_contact(sign_pub, "Bobby Tables")
    assert store.resolve_contact("Bobby")["label"] == "Bobby Tables"
    assert store.list_contacts(search="bobby tables")
    assert store.remove_contact(sign_pub)
    assert store.list_contacts() == []


def test_preferred_address_and_pin(tmp_path):
    store = _store(tmp_path)
    sign_pub, box_pub = _card()
    store.upsert_contact(sign_pub=sign_pub, box_pub=box_pub, name="Bob",
                         addresses=["a:1", "b:2", "c:3"])
    updated = store.set_preferred_address(sign_pub, "c:3")
    assert updated["addresses"] == ["c:3", "a:1", "b:2"]
    assert not updated["pinned"]
    updated = store.set_preferred_address(sign_pub, "b:2", strict=True)
    assert updated["addresses"][0] == "b:2"
    assert updated["pinned"] == 1


def test_block_severs_everything_and_unblock_does_not_restore(tmp_path):
    store = _store(tmp_path)
    sign_pub, box_pub = _card()
    store.upsert_contact(sign_pub=sign_pub, box_pub=box_pub, name="Bob")
    store.add_request(sign_pub=sign_pub, box_pub=box_pub, name="Bob")
    store.block(sign_pub)
    assert store.is_blocked(sign_pub)
    assert store.list_contacts() == []          # contact severed
    assert store.list_requests() == []          # pending request dropped
    assert len(store.list_blocked()) == 1
    assert store.unblock(sign_pub)
    assert not store.is_blocked(sign_pub)
    assert store.list_contacts() == []          # NOT restored by unblock


def test_get_contact_is_enriched_like_list_contacts(tmp_path):
    # Regression (docs-run 2026-12-12): get_contact returned a bare row
    # with no display/fingerprint, so the CLI crashed with KeyError
    # after a successful requests accept / contacts rename / prefer.
    store = _store(tmp_path)
    sign_pub, box_pub = _card()
    store.upsert_contact(sign_pub=sign_pub, box_pub=box_pub, name="Bob")
    contact = store.get_contact(sign_pub)
    assert contact["display"] == "Bob"
    assert contact["fingerprint"] == store.list_contacts()[0]["fingerprint"]
    updated = store.set_preferred_address(sign_pub, "192.168.1.5:8799")
    assert updated["display"] == "Bob" and updated["fingerprint"]


def test_get_request_accepts_the_short_id_list_shows(tmp_path):
    # `requests list` prints only id[:8]; that prefix must resolve.
    store = _store(tmp_path)
    sign_pub, box_pub = _card()
    rid = store.add_request(sign_pub=sign_pub, box_pub=box_pub, name="Bob")
    assert store.get_request(rid)["id"] == rid
    assert store.get_request(rid[:8])["id"] == rid
    assert store.get_request("deadbeef") is None


def test_messages_stored_as_ciphertext_only(tmp_path):
    store = _store(tmp_path)
    store.add_message(msg_id="m1", peer="peerpub", direction="in",
                      ts=1.0, status="unread", wire_ct="Q0lQSEVSVEVYVA",
                      peer_box="boxpub")
    # duplicate ids are rejected (replay guard)
    assert not store.add_message(msg_id="m1", peer="peerpub",
                                 direction="in", ts=1.0, status="unread",
                                 wire_ct="Q0lQSEVSVEVYVA", peer_box="boxpub")
    store.close()  # closing checkpoints the WAL into the main file
    raw = (tmp_path / "relay.db").read_bytes()
    assert b"Q0lQSEVSVEVYVA" in raw  # the ciphertext blob itself is fine
    con = sqlite3.connect(tmp_path / "relay.db")
    cols = [r[1] for r in con.execute("PRAGMA table_info(messages)")]
    assert "body" not in cols and "plaintext" not in cols


def test_list_messages_returns_newest_in_order(tmp_path):
    store = _store(tmp_path)
    for i in range(5):
        store.add_message(msg_id=f"m{i}", peer="peerpub", direction="in",
                          ts=float(i), status="read", wire_ct="Q0lQ",
                          peer_box="boxpub")
    msgs = store.list_messages(peer="peerpub", limit=3)
    assert [m["ts"] for m in msgs] == [2.0, 3.0, 4.0]
