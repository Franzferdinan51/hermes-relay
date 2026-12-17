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


def test_group_scanned_migration_and_lifecycle(tmp_path):
    """group_scanned migration on a pre-column DB + flag lifecycle.

    Pre-existing rows must start unscanned (0), reopening must be a
    no-op, a completed scan marks scanned, and both a new incoming
    message and a group change invalidate the flag again (outgoing
    messages must not). The flag never leaks into get/list shapes."""
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.execute(
        "CREATE TABLE groups (id TEXT PRIMARY KEY,"
        " name TEXT NOT NULL DEFAULT '',"
        " members TEXT NOT NULL DEFAULT '[]',"
        " created_at REAL NOT NULL, updated_at REAL NOT NULL)")
    con.execute(
        "INSERT INTO groups(id, name, members, created_at, updated_at)"
        " VALUES ('g1', 'Old', '[]', 1, 1)")
    con.commit()
    con.close()

    store = Store(db)
    cols = [r[1] for r in store.conn.execute("PRAGMA table_info(groups)")]
    assert "group_scanned" in cols and "left" in cols
    row = store.conn.execute(
        "SELECT group_scanned FROM groups WHERE id='g1'").fetchone()
    assert row[0] == 0  # pre-existing rows start unscanned
    store.close()

    store = Store(db)  # second open: idempotent, values kept
    store.upsert_group(group_id="g2", name="Two", members=["a"], ts=2)
    assert store.group_scan_pending()

    assert store.mark_groups_scanned(store.count_messages())
    assert not store.group_scan_pending()

    # Outgoing mail is not a scan input: flag stays clean.
    store.add_message(msg_id="out1", peer="p", direction="out", ts=3,
                      status="queued")
    assert not store.group_scan_pending()

    # A new incoming message invalidates; a stale snapshot must not
    # be able to mark the groups scanned again.
    snap = store.count_messages()
    store.add_message(msg_id="in1", peer="p", direction="in", ts=4,
                      status="unread")
    assert store.group_scan_pending()
    assert not store.mark_groups_scanned(snap)
    assert store.group_scan_pending()
    assert store.mark_groups_scanned(store.count_messages())
    assert not store.group_scan_pending()

    # A group contents change invalidates too.
    store.upsert_group(group_id="g2", name="Two renamed", members=["a"],
                       ts=6)
    assert store.group_scan_pending()

    # Returned shapes are unchanged: no flag leak.
    g2 = store.get_group("g2")
    assert g2["name"] == "Two renamed"
    assert "group_scanned" not in g2
    assert all("group_scanned" not in g for g in store.list_groups())
