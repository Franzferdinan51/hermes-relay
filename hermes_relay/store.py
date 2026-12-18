"""Local SQLite store.

Security invariant: **message bodies are only ever stored as ciphertext.**
Received messages keep their wire ciphertext (hybrid X25519 + ML-KEM,
decryptable only with our private keys). Sent messages keep a local ciphertext
(SecretBox under the local data key from the keyfile). Plaintext exists only
in memory at send/read time and in exports the user explicitly requests.

Contact lifecycle:
  pending_out  — we sent a contact request, awaiting their accept
  (requests table) pending_in — they asked us, awaiting our decision
  accepted     — both sides hold each other's keys; messaging allowed
  blocked      — blocklist row; relationship severed, everything dropped
"""

from __future__ import annotations

import functools
import inspect
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from . import pq as _pq
from .crypto import b64d, b64e, fingerprint_of

SCHEMA = """
CREATE TABLE IF NOT EXISTS contacts (
    sign_pub   TEXT PRIMARY KEY,
    box_pub    TEXT NOT NULL,
    mlkem_pub  TEXT NOT NULL DEFAULT '',   -- ML-KEM-768 public (PQ KEM half)
    mldsa_pub  TEXT NOT NULL DEFAULT '',   -- ML-DSA-65 public (PQ sig half)
    name       TEXT NOT NULL DEFAULT '',
    label      TEXT NOT NULL DEFAULT '',
    address    TEXT NOT NULL DEFAULT '',   -- primary (first candidate)
    addresses  TEXT NOT NULL DEFAULT '[]', -- JSON list, tried in order
    pinned     INTEGER NOT NULL DEFAULT 0, -- 1 = strict: only addresses[0]
    status     TEXT NOT NULL DEFAULT 'accepted',  -- accepted | pending_out
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    id         TEXT PRIMARY KEY,
    sign_pub   TEXT NOT NULL,
    box_pub    TEXT NOT NULL,
    mlkem_pub  TEXT NOT NULL DEFAULT '',
    mldsa_pub  TEXT NOT NULL DEFAULT '',
    name       TEXT NOT NULL DEFAULT '',
    address    TEXT NOT NULL DEFAULT '',
    addresses  TEXT NOT NULL DEFAULT '[]',
    intro_ct   TEXT,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS blocklist (
    sign_pub   TEXT PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    label      TEXT NOT NULL DEFAULT '',
    blocked_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id          TEXT PRIMARY KEY,
    peer        TEXT NOT NULL,          -- peer sign_pub
    peer_box    TEXT,                   -- peer box_pub snapshot (decrypt after removal)
    direction   TEXT NOT NULL,          -- 'in' | 'out'
    wire_ct     TEXT,                   -- received: NaCl Box ciphertext
    local_ct    TEXT,                   -- sent: SecretBox ciphertext (local key)
    ts          REAL NOT NULL,
    status      TEXT NOT NULL DEFAULT 'queued',  -- in: unread|read ; out: queued|delivered
    receipt_sig TEXT
);
CREATE TABLE IF NOT EXISTS pending_accepts (
    sign_pub   TEXT PRIMARY KEY,        -- peer we accepted; notify until acked
    address    TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_requests (
    sign_pub   TEXT PRIMARY KEY,
    request    TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_lookups (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,           -- 'relay_id' | 'address'
    target     TEXT NOT NULL,           -- the Relay ID or host:port
    intro      TEXT,                    -- intro to send once resolved
    created_at REAL NOT NULL,
    UNIQUE(kind, target)
);
CREATE TABLE IF NOT EXISTS groups (
    id         TEXT PRIMARY KEY,        -- uuid hex
    name       TEXT NOT NULL DEFAULT '',
    members    TEXT NOT NULL DEFAULT '[]', -- JSON list of sign_pubs (incl. owner)
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    group_scanned INTEGER NOT NULL DEFAULT 0 -- 1 = client backfill scan is current for this group
);
CREATE TABLE IF NOT EXISTS blobs (
    blob_id    TEXT PRIMARY KEY,        -- sha256(ciphertext) hex
    msg_id     TEXT,                    -- referencing message; NULL = orphan (GC-eligible)
    peer       TEXT,                    -- sender (in) / recipient (out) sign_pub
    direction  TEXT NOT NULL,           -- 'in' | 'out'
    size       INTEGER NOT NULL DEFAULT 0,  -- ciphertext bytes on disk (0 = referenced, not arrived)
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS prekeys_own (
    id             TEXT PRIMARY KEY,     -- spk/opk id named in bundles
    kind           TEXT NOT NULL,        -- 'spk' | 'opk'
    x_pub          TEXT NOT NULL,
    x_secret_wrapped  TEXT NOT NULL,     -- SecretBox(local_key) ciphertext, b64
    pq_pub         TEXT NOT NULL,
    pq_secret_wrapped TEXT NOT NULL,     -- SecretBox(local_key) ciphertext, b64
    state          TEXT NOT NULL DEFAULT 'fresh',  -- fresh | issued
    created_at     REAL NOT NULL,
    expires_at     REAL
);
CREATE TABLE IF NOT EXISTS peer_prekeys (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    peer           TEXT NOT NULL,        -- contact sign_pub
    spk_id         TEXT NOT NULL,
    spk_x_pub      TEXT NOT NULL,
    spk_pq_pub     TEXT NOT NULL,
    spk_expires_at REAL,
    opk_id         TEXT,                 -- NULL on the SPK-only row
    opk_x_pub      TEXT,
    opk_pq_pub     TEXT,
    used           INTEGER NOT NULL DEFAULT 0,
    created_at     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_peer_prekeys_peer ON peer_prekeys(peer, used);
CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer, ts);
"""


class Store:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        # The daemon serves requests on handler threads while its flush
        # thread writes, all through this ONE connection. Serialized
        # sqlite alone does not make that safe: one thread's commit can
        # finalize another thread's in-flight statement (surfacing as
        # InterfaceError: bad parameter or other API misuse) or strand
        # its transaction holding the write lock. Every public method
        # is therefore serialized on this RLock (see the loop after the
        # class) — the lock the comment below always claimed existed.
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.db_path),
                                    check_same_thread=False, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        # The daemon and the owner's client hold separate connections to
        # the same file; WAL + a long busy timeout keep concurrent
        # writers (handler threads, flush loop, CLI) from ever surfacing
        # "database is locked".
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.executescript(SCHEMA)
        # Column migrations for DBs created before the column existed
        # (CREATE TABLE IF NOT EXISTS never alters an existing table).
        cols = {row[1] for row in
                self.conn.execute("PRAGMA table_info(messages)")}
        if "attachments" not in cols:
            # Outgoing messages only: the LOCAL attachment manifest
            # (metas with self-wrapped data keys). Never transmitted —
            # the wire copy of the manifest rides inside the encrypted
            # envelope payload. Incoming manifests are read back out
            # of the stored wire ciphertext, so they need no column.
            self.conn.execute(
                "ALTER TABLE messages ADD COLUMN attachments TEXT")
        if "group_id" not in cols:
            # Group fan-out (docs/GROUPS.md): the group this message
            # belongs to, when any. Outgoing copies carry it from
            # send time; incoming rows are backfilled by the client
            # when the decrypted payload's group block is first seen.
            self.conn.execute(
                "ALTER TABLE messages ADD COLUMN group_id TEXT")
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_group"
                " ON messages(group_id, ts)")
        ccols = {row[1] for row in
                 self.conn.execute("PRAGMA table_info(contacts)")}
        if "prekey_capable" not in ccols:
            # Forward secrecy (docs/PREKEYS.md): 1 once the peer has
            # announced prekey support via its own signed bundle or
            # contact-accept — never learned from a third party. A
            # capable contact is never silently downgraded to v1.
            self.conn.execute(
                "ALTER TABLE contacts ADD COLUMN"
                " prekey_capable INTEGER NOT NULL DEFAULT 0")
        gcols = {row[1] for row in
                 self.conn.execute("PRAGMA table_info(groups)")}
        if "left" not in gcols:
            # Leaving a group (docs/GROUPS.md) is a local flag: the
            # record — and the history filed under it — stays in the
            # store, but the group leaves every list/view and stops
            # resolving for sends.
            self.conn.execute(
                "ALTER TABLE groups ADD COLUMN"
                " left INTEGER NOT NULL DEFAULT 0")
        if "group_scanned" not in gcols:
            # Backfill-scan watermark (client._backfill_groups): 1 once
            # a scan has filed every incoming group copy currently in
            # the store, 0 = unscanned. Existing rows get 0, so the
            # first pass after the upgrade scans as before; repeat
            # list_groups() calls then skip the rescan until a new
            # incoming message or a group change clears the flag.
            self.conn.execute(
                "ALTER TABLE groups ADD COLUMN"
                " group_scanned INTEGER NOT NULL DEFAULT 0")
        self.conn.commit()

    def close(self):
        self.conn.close()

    # ------------------------------------------------------------------
    # contacts
    # ------------------------------------------------------------------
    def upsert_contact(self, *, sign_pub, box_pub, name="", label=None,
                       address="", addresses=None, status="accepted",
                       mlkem_pub="", mldsa_pub=""):
        addrs = [a for a in (addresses or []) if a]
        if not addrs and address:
            addrs = [address]
        primary = addrs[0] if addrs else ""
        now = time.time()
        row = self.conn.execute(
            "SELECT * FROM contacts WHERE sign_pub=?", (sign_pub,)).fetchone()
        if row:
            self.conn.execute(
                "UPDATE contacts SET box_pub=?, mlkem_pub=?, mldsa_pub=?,"
                " name=?, address=?, addresses=?, status=?, updated_at=?"
                " WHERE sign_pub=?",
                (box_pub, mlkem_pub or row["mlkem_pub"],
                 mldsa_pub or row["mldsa_pub"], name or row["name"],
                 primary or row["address"],
                 json.dumps(addrs) if addrs else row["addresses"],
                 status, now, sign_pub))
            if label is not None:
                self.conn.execute(
                    "UPDATE contacts SET label=? WHERE sign_pub=?",
                    (label, sign_pub))
        else:
            self.conn.execute(
                "INSERT INTO contacts(sign_pub, box_pub, mlkem_pub,"
                " mldsa_pub, name, label, address, addresses, status,"
                " created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (sign_pub, box_pub, mlkem_pub, mldsa_pub, name, label or "",
                 primary, json.dumps(addrs), status, now, now))
        self.conn.commit()
        return self.get_contact(sign_pub)

    @staticmethod
    def _with_addresses(row_dict: dict) -> dict:
        try:
            addrs = json.loads(row_dict.get("addresses") or "[]")
        except Exception:
            addrs = []
        if not addrs and row_dict.get("address"):
            addrs = [row_dict["address"]]
        row_dict["addresses"] = addrs
        return row_dict

    def get_contact(self, sign_pub: str):
        row = self.conn.execute(
            "SELECT * FROM contacts WHERE sign_pub=?", (sign_pub,)).fetchone()
        if not row:
            return None
        contact = self._with_addresses(dict(row))
        # Same enrichment as list_contacts: callers (CLI accept/rename/
        # prefer, MCP) print/return display + fingerprint directly.
        contact["fingerprint"] = fingerprint_of(
            contact["sign_pub"], contact["box_pub"],
            contact.get("mlkem_pub", ""), contact.get("mldsa_pub", ""))
        contact["display"] = contact.get("label") or contact.get("name") \
            or contact["fingerprint"]
        return contact

    def list_contacts(self, status: str | None = None, search: str | None = None):
        rows = self.conn.execute("SELECT * FROM contacts ORDER BY name, label")
        out = []
        for row in rows:
            contact = self._with_addresses(dict(row))
            contact["fingerprint"] = fingerprint_of(
                contact["sign_pub"], contact["box_pub"],
                contact.get("mlkem_pub", ""), contact.get("mldsa_pub", ""))
            contact["display"] = contact["label"] or contact["name"] or \
                contact["fingerprint"]
            if status and contact["status"] != status:
                continue
            if search:
                hay = " ".join([contact["name"], contact["label"],
                                contact["fingerprint"],
                                contact["sign_pub"]]).lower()
                if search.lower() not in hay:
                    continue
            out.append(contact)
        return out

    def resolve_contact(self, query: str):
        """Find one contact by fingerprint, name, label, or sign_pub."""
        matches = self.list_contacts(search=query)
        exact = [c for c in matches
                 if query in (c["fingerprint"], c["sign_pub"], c["label"],
                              c["name"])]
        if len(exact) == 1:
            return exact[0]
        if len(matches) == 1:
            return matches[0]
        return None

    def set_preferred_address(self, sign_pub: str, address: str,
                              strict: bool = False) -> dict | None:
        """Move *address* to the front of the contact's candidate list.
        With strict=True, delivery uses ONLY that address (no fallback)."""
        contact = self.get_contact(sign_pub)
        if not contact:
            return None
        addrs = list(contact["addresses"])
        if address not in addrs:
            addrs.insert(0, address)
        else:
            addrs.remove(address)
            addrs.insert(0, address)
        self.conn.execute(
            "UPDATE contacts SET addresses=?, address=?, pinned=?,"
            " updated_at=? WHERE sign_pub=?",
            (json.dumps(addrs), addrs[0], 1 if strict else 0, time.time(),
             sign_pub))
        self.conn.commit()
        return self.get_contact(sign_pub)

    def rename_contact(self, sign_pub: str, label: str) -> bool:
        cur = self.conn.execute(
            "UPDATE contacts SET label=?, updated_at=? WHERE sign_pub=?",
            (label, time.time(), sign_pub))
        # Labels also apply to blocked entries (display only).
        self.conn.execute(
            "UPDATE blocklist SET label=? WHERE sign_pub=?", (label, sign_pub))
        self.conn.commit()
        return cur.rowcount > 0

    def remove_contact(self, sign_pub: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM contacts WHERE sign_pub=?", (sign_pub,))
        self.conn.commit()
        return cur.rowcount > 0

    def set_prekey_capable(self, sign_pub: str) -> bool:
        """Pin a contact as prekey-capable (docs/PREKEYS.md). Set
        only from the peer's own signed bundle / contact-accept —
        callers own that provenance rule. Deliberately one-way: there
        is no un-pin, because clearing the flag would make a known-
        capable contact eligible for static v1 again — the silent
        downgrade the design forbids."""
        cur = self.conn.execute(
            "UPDATE contacts SET prekey_capable=1, updated_at=?"
            " WHERE sign_pub=?", (time.time(), sign_pub))
        self.conn.commit()
        return cur.rowcount > 0

    # ------------------------------------------------------------------
    # prekeys — forward secrecy (docs/PREKEYS.md)
    #
    # prekeys_own holds OUR SPK/OPK private halves, wrapped under
    # the keyfile's local_key BY THE STORE ITSELF (add_own_prekey
    # takes the raw secret + the SecretBox and wraps before any SQL
    # runs): no code path can persist a plaintext prekey secret, and
    # the keyfile never contains prekey material, so neither stolen
    # artifact alone decrypts a v2 envelope. Removal is a hard
    # DELETE — consumption means the bytes stop existing, which is
    # the entire point. There is likewise no 'consumed' state: a
    # spent prekey is a deleted prekey, never a flagged row that
    # still holds its private halves.
    #
    # peer_prekeys holds a contact's published bundle: SPK publics
    # repeated per row, one row per OPK (plus one opk-less row when
    # a bundle carries no OPKs). Sender-side, an OPK is marked used
    # when the envelope is BUILT — store-and-forward retries resend
    # the identical envelope and must never consume a second one.
    # ------------------------------------------------------------------
    def add_own_prekey(self, *, box, prekey_id, kind, x_pub, x_secret,
                       pq_pub, pq_secret, expires_at=None):
        """Store one of our prekey pairs. *box* is the account's
        local SecretBox (keyfile local_key); the raw secrets are
        wrapped HERE, inside the store, so the wrapped columns can
        only ever contain SecretBox ciphertext — a caller cannot
        persist a plaintext secret through this API by mistake."""
        if kind not in ("spk", "opk"):
            raise ValueError(f"bad prekey kind {kind!r}")
        if len(x_secret) != 32 or len(pq_secret) != _pq.MLKEM_SK_LEN:
            raise ValueError("prekey secret has the wrong length")
        x_wrapped = b64e(bytes(box.encrypt(bytes(x_secret))))
        pq_wrapped = b64e(bytes(box.encrypt(bytes(pq_secret))))
        now = time.time()
        self.conn.execute(
            "INSERT INTO prekeys_own(id, kind, x_pub, x_secret_wrapped,"
            " pq_pub, pq_secret_wrapped, state, created_at, expires_at)"
            " VALUES (?,?,?,?,?,?, 'fresh', ?,?)"
            " ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,"
            " x_pub=excluded.x_pub,"
            " x_secret_wrapped=excluded.x_secret_wrapped,"
            " pq_pub=excluded.pq_pub,"
            " pq_secret_wrapped=excluded.pq_secret_wrapped,"
            " expires_at=excluded.expires_at",
            (prekey_id, kind, x_pub, x_wrapped, pq_pub,
             pq_wrapped, now, expires_at))
        self.conn.commit()
        return self.get_own_prekey(prekey_id)

    @staticmethod
    def unwrap_own_prekey(row, box) -> dict:
        """Decrypt a prekeys_own row's private halves with the
        account's local SecretBox. Returns raw secret bytes."""
        return {"x_secret": box.decrypt(b64d(row["x_secret_wrapped"])),
                "pq_secret": box.decrypt(b64d(row["pq_secret_wrapped"]))}

    def get_own_prekey(self, prekey_id: str):
        row = self.conn.execute(
            "SELECT * FROM prekeys_own WHERE id=?", (prekey_id,)).fetchone()
        return dict(row) if row else None

    def list_own_prekeys(self, kind: str | None = None,
                         state: str | None = None):
        query = "SELECT * FROM prekeys_own"
        clauses, params = [], []
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if state:
            clauses.append("state=?")
            params.append(state)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at"
        return [dict(r) for r in self.conn.execute(query, params)]

    def current_own_spk(self):
        """Our newest signed prekey (the one bundles advertise)."""
        row = self.conn.execute(
            "SELECT * FROM prekeys_own WHERE kind='spk'"
            " ORDER BY created_at DESC LIMIT 1").fetchone()
        return dict(row) if row else None

    def mark_own_prekey_issued(self, prekey_id: str,
                               expires_at: float | None = None) -> bool:
        """fresh → issued, exactly once (the UPDATE only matches a
        still-fresh row, so a second issuer gets False). Issuance is
        when the design's 30-day OPK expiry starts, so it can stamp
        *expires_at* in the same write. There is deliberately no
        transition to a 'consumed' state — consumption is
        delete_own_prekey."""
        cur = self.conn.execute(
            "UPDATE prekeys_own SET state='issued',"
            " expires_at=COALESCE(?, expires_at)"
            " WHERE id=? AND state='fresh'", (expires_at, prekey_id))
        self.conn.commit()
        return cur.rowcount > 0

    def delete_own_prekey(self, prekey_id: str) -> bool:
        """Hard-delete a prekey row (consumption / expiry / rotation
        past grace). Not a flag: the wrapped secret bytes go away."""
        cur = self.conn.execute(
            "DELETE FROM prekeys_own WHERE id=?", (prekey_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def count_own_prekeys(self, kind: str | None = None,
                          state: str | None = None) -> int:
        query = "SELECT COUNT(*) FROM prekeys_own"
        clauses, params = [], []
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if state:
            clauses.append("state=?")
            params.append(state)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        return self.conn.execute(query, params).fetchone()[0]

    def save_peer_prekeys(self, peer: str, *, spk_id, spk_x_pub,
                          spk_pq_pub, spk_expires_at=None, opks=()):
        """Replace a peer's stored bundle: a fresh verified bundle
        supersedes the old one (stale OPKs from a superseded bundle
        must never be spent). *opks* is a list of dicts with
        id / x_pub / pq_pub. Two guards: OPKs that survive the
        replacement KEEP their used flag — re-saving the same
        still-valid bundle must never resurrect a spent one-time
        prekey — and a failure mid-replacement rolls the whole
        thing back, never leaving a deleted/partial bundle behind
        on the shared connection."""
        opks = list(opks)
        for opk in opks:  # validate BEFORE any write
            if not all(k in opk for k in ("id", "x_pub", "pq_pub")):
                raise ValueError("peer OPK is missing a required field")
        now = time.time()
        try:
            spent = {r[0] for r in self.conn.execute(
                "SELECT opk_id FROM peer_prekeys WHERE peer=?"
                " AND used=1 AND opk_id IS NOT NULL", (peer,))}
            self.conn.execute(
                "DELETE FROM peer_prekeys WHERE peer=?", (peer,))
            for opk in opks or [None]:
                self.conn.execute(
                    "INSERT INTO peer_prekeys(peer, spk_id, spk_x_pub,"
                    " spk_pq_pub, spk_expires_at, opk_id, opk_x_pub,"
                    " opk_pq_pub, used, created_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (peer, spk_id, spk_x_pub, spk_pq_pub, spk_expires_at,
                     opk["id"] if opk else None,
                     opk["x_pub"] if opk else None,
                     opk["pq_pub"] if opk else None,
                     1 if opk and opk["id"] in spent else 0, now))
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    def get_peer_spk(self, peer: str):
        """The peer's signed-prekey view {spk_id, spk_x_pub,
        spk_pq_pub, spk_expires_at}, or None if we hold no bundle."""
        row = self.conn.execute(
            "SELECT spk_id, spk_x_pub, spk_pq_pub, spk_expires_at"
            " FROM peer_prekeys WHERE peer=? ORDER BY id LIMIT 1",
            (peer,)).fetchone()
        return dict(row) if row else None

    def next_peer_opk(self, peer: str):
        """The oldest unused OPK we hold for *peer*, or None."""
        row = self.conn.execute(
            "SELECT * FROM peer_prekeys WHERE peer=? AND used=0"
            " AND opk_id IS NOT NULL ORDER BY id LIMIT 1",
            (peer,)).fetchone()
        return dict(row) if row else None

    def mark_peer_opk_used(self, peer: str, opk_id: str) -> bool:
        """Spend one OPK. The UPDATE matches only a still-unused row,
        so a second spender gets False — one-time means one time,
        even if two senders race."""
        cur = self.conn.execute(
            "UPDATE peer_prekeys SET used=1 WHERE peer=? AND opk_id=?"
            " AND used=0", (peer, opk_id))
        self.conn.commit()
        return cur.rowcount > 0

    def take_peer_opk(self, peer: str):
        """Atomically select AND spend the oldest unused OPK for
        *peer* (the send path's operation: select-then-mark as two
        calls would let two senders build envelopes on the same
        one-time prekey). Returns the OPK row, or None."""
        opk = self.next_peer_opk(peer)
        if opk is None:
            return None
        if not self.mark_peer_opk_used(peer, opk["opk_id"]):
            return None
        opk["used"] = 1
        return opk

    def count_peer_opks(self, peer: str, unused_only: bool = False) -> int:
        query = ("SELECT COUNT(*) FROM peer_prekeys WHERE peer=?"
                 " AND opk_id IS NOT NULL")
        if unused_only:
            query += " AND used=0"
        return self.conn.execute(query, (peer,)).fetchone()[0]

    def clear_peer_prekeys(self, peer: str):
        self.conn.execute("DELETE FROM peer_prekeys WHERE peer=?", (peer,))
        self.conn.commit()

    def list_peer_prekeys(self, peer: str):
        """Every stored bundle row for *peer* (the SPK-only row plus
        one row per OPK, used and unused alike). The client's stale-
        envelope check (docs/PREKEYS.md step 5) needs the full set of
        OPK ids we hold a view of — spent ones included — to tell a
        bundle refresh apart from the bundle we already have."""
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM peer_prekeys WHERE peer=? ORDER BY id",
            (peer,))]

    # ------------------------------------------------------------------
    # pending-in requests
    # ------------------------------------------------------------------
    def add_request(self, *, sign_pub, box_pub, name="", address="",
                    addresses=None, intro_ct=None, mlkem_pub="",
                    mldsa_pub="") -> str:
        addrs = [a for a in (addresses or []) if a]
        if not addrs and address:
            addrs = [address]
        primary = addrs[0] if addrs else ""
        existing = self.conn.execute(
            "SELECT id FROM requests WHERE sign_pub=?", (sign_pub,)).fetchone()
        if existing:  # refresh, don't duplicate
            self.conn.execute(
                "UPDATE requests SET box_pub=?, mlkem_pub=?, mldsa_pub=?,"
                " name=?, address=?, addresses=?, intro_ct=? WHERE sign_pub=?",
                (box_pub, mlkem_pub, mldsa_pub, name, primary,
                 json.dumps(addrs), intro_ct, sign_pub))
            self.conn.commit()
            return existing["id"]
        rid = uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO requests(id, sign_pub, box_pub, mlkem_pub,"
            " mldsa_pub, name, address, addresses, intro_ct, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (rid, sign_pub, box_pub, mlkem_pub, mldsa_pub, name, primary,
             json.dumps(addrs), intro_ct, time.time()))
        self.conn.commit()
        return rid

    def list_requests(self):
        out = []
        for row in self.conn.execute(
                "SELECT * FROM requests ORDER BY created_at"):
            req = self._with_addresses(dict(row))
            req["fingerprint"] = fingerprint_of(
                req["sign_pub"], req["box_pub"], req.get("mlkem_pub", ""),
                req.get("mldsa_pub", ""))
            req["display"] = req["name"] or req["fingerprint"]
            try:
                from .discovery import card_relay_id
                req["relay_id"] = card_relay_id(req)
            except Exception:
                req["relay_id"] = None
            out.append(req)
        return out

    def get_request(self, rid: str):
        row = self.conn.execute(
            "SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
        if row:
            return self._with_addresses(dict(row))
        # Allow lookup by sign_pub, fingerprint prefix, or an
        # unambiguous request-id prefix — `requests list` shows only
        # the first 8 chars of the id, so the short form a user can
        # actually see must be accepted (docs-run 2026-12-12).
        matches = []
        for req in self.list_requests():
            if req["sign_pub"] == rid or req["fingerprint"].startswith(rid):
                return req
            if len(rid) >= 4 and req["id"].startswith(rid):
                matches.append(req)
        return matches[0] if len(matches) == 1 else None

    def delete_request(self, rid: str) -> bool:
        req = self.get_request(rid)
        if not req:
            return False
        cur = self.conn.execute(
            "DELETE FROM requests WHERE id=?", (req["id"],))
        self.conn.commit()
        return cur.rowcount > 0

    # ------------------------------------------------------------------
    # blocking — severs the relationship; local-only; never notified.
    # Unblocking removes the blocklist row ONLY: it does not restore the
    # contact. A fresh invite/accept is required to message again.
    # ------------------------------------------------------------------
    def block(self, sign_pub: str, name: str = "", label: str = ""):
        contact = self.get_contact(sign_pub)
        if contact:
            name = name or contact["name"]
            label = label or contact["label"]
        self.conn.execute("DELETE FROM contacts WHERE sign_pub=?", (sign_pub,))
        self.conn.execute("DELETE FROM requests WHERE sign_pub=?", (sign_pub,))
        self.conn.execute(
            "INSERT OR REPLACE INTO blocklist(sign_pub, name, label, blocked_at)"
            " VALUES (?,?,?,?)", (sign_pub, name, label, time.time()))
        self.conn.commit()

    def unblock(self, sign_pub: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM blocklist WHERE sign_pub=?", (sign_pub,))
        self.conn.commit()
        return cur.rowcount > 0

    def is_blocked(self, sign_pub: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM blocklist WHERE sign_pub=?", (sign_pub,)).fetchone()
        return row is not None

    def list_blocked(self):
        out = []
        for row in self.conn.execute(
                "SELECT * FROM blocklist ORDER BY blocked_at"):
            entry = dict(row)
            entry["fingerprint"] = None  # box_pub unknown for pure blocks
            entry["display"] = entry["label"] or entry["name"] or entry["sign_pub"][:12]
            entry["status"] = "blocked"
            out.append(entry)
        return out

    # ------------------------------------------------------------------
    # messages (ciphertext only)
    # ------------------------------------------------------------------
    def add_pending_accept(self, sign_pub: str, address: str):
        self.conn.execute(
            "INSERT OR REPLACE INTO pending_accepts(sign_pub, address,"
            " created_at) VALUES (?,?,?)", (sign_pub, address, time.time()))
        self.conn.commit()

    def list_pending_accepts(self):
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM pending_accepts ORDER BY created_at")]

    def clear_pending_accept(self, sign_pub: str):
        self.conn.execute(
            "DELETE FROM pending_accepts WHERE sign_pub=?", (sign_pub,))
        self.conn.commit()

    def add_pending_request(self, sign_pub: str, request_dict: dict):
        # build_contact_request encrypts the intro to the peer before
        # placing it in this signed wire object, so the stored request is
        # ciphertext-safe (the intro is not plaintext at rest).
        self.conn.execute(
            "INSERT OR REPLACE INTO pending_requests(sign_pub, request,"
            " created_at) VALUES (?,?,?)",
            (sign_pub, json.dumps(request_dict), time.time()))
        self.conn.commit()

    def list_pending_requests(self):
        out = []
        for row in self.conn.execute(
                "SELECT * FROM pending_requests ORDER BY created_at"):
            item = dict(row)
            item["request"] = json.loads(item["request"])
            out.append(item)
        return out

    def clear_pending_request(self, sign_pub: str):
        self.conn.execute(
            "DELETE FROM pending_requests WHERE sign_pub=?", (sign_pub,))
        self.conn.commit()

    # ------------------------------------------------------------------
    # pending lookups — add-by-ID / add-by-address intents that could not
    # complete immediately (DHT unreachable, peer unresolved). The
    # daemon's flush loop retries them; a row is the whole state.
    # ------------------------------------------------------------------
    def add_pending_lookup(self, kind: str, target: str,
                           intro: str | None = None) -> dict:
        self.conn.execute(
            "INSERT INTO pending_lookups(kind, target, intro, created_at)"
            " VALUES (?,?,?,?)"
            " ON CONFLICT(kind, target) DO UPDATE SET intro=excluded.intro",
            (kind, target, intro, time.time()))
        self.conn.commit()
        row = self.conn.execute(
            "SELECT * FROM pending_lookups WHERE kind=? AND target=?",
            (kind, target)).fetchone()
        return dict(row)

    def encrypt_legacy_pending_intros(self, box) -> int:
        """Migrate queued lookup intros written before the
        encrypt-at-rest fix (audit 2026-12-12) from plaintext to
        ``enc1:`` SecretBox form under the account's local key.
        A row already starting with the marker counts as encrypted
        only if it actually decrypts under *box* — a legacy intro
        whose text happens to start with ``enc1:`` is encrypted
        whole. Returns the number of rows migrated."""
        migrated = 0
        for row in self.list_pending_lookups():
            intro = row.get("intro")
            if not intro:
                continue
            if intro.startswith("enc1:"):
                try:
                    box.decrypt(b64d(intro[5:]))
                    continue
                except Exception:
                    pass
            self.update_pending_lookup_intro(
                row["id"], "enc1:" + b64e(box.encrypt(intro.encode("utf-8"))))
            migrated += 1
        if migrated:
            # An UPDATE alone leaves the old plaintext in WAL/freelist
            # pages; checkpoint + VACUUM so the bytes actually leave
            # the file.
            try:
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self.conn.execute("VACUUM")
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except Exception:
                pass
        return migrated

    def update_pending_lookup_intro(self, lookup_id: int, intro):
        self.conn.execute(
            "UPDATE pending_lookups SET intro=? WHERE id=?",
            (intro, lookup_id))
        self.conn.commit()

    def list_pending_lookups(self, kind: str | None = None):
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM pending_lookups WHERE kind=?"
                " ORDER BY created_at", (kind,))
        else:
            rows = self.conn.execute(
                "SELECT * FROM pending_lookups ORDER BY created_at")
        return [dict(r) for r in rows]

    def delete_pending_lookup(self, lookup_id: int) -> bool:
        cur = self.conn.execute(
            "DELETE FROM pending_lookups WHERE id=?", (lookup_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def delete_pending_lookup_by_target(self, kind: str,
                                        target: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM pending_lookups WHERE kind=? AND target=?",
            (kind, target))
        self.conn.commit()
        return cur.rowcount > 0

    def add_message(self, *, msg_id, peer, direction, ts, status,
                    wire_ct=None, local_ct=None, receipt_sig=None,
                    peer_box=None, attachments=None, group_id=None) -> bool:
        try:
            self.conn.execute(
                "INSERT INTO messages(id, peer, peer_box, direction, wire_ct,"
                " local_ct, ts, status, receipt_sig, attachments, group_id)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (msg_id, peer, peer_box, direction, wire_ct, local_ct, ts,
                 status, receipt_sig,
                 json.dumps(attachments) if attachments else None,
                 group_id))
            if direction == "in":
                # A new incoming message may be a group copy the
                # backfill scan has not filed yet: every group's
                # scanned flag is stale until the client rescans.
                self.conn.execute(
                    "UPDATE groups SET group_scanned=0")
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            # Roll back: the failed INSERT leaves the implicit
            # transaction OPEN, and on the daemon's shared connection
            # that strands the write lock — every other connection
            # then blocks until its busy timeout ("database is
            # locked"). This was the suite's long-standing "flake":
            # any redelivered message could wedge the store.
            self.conn.rollback()
            return False  # duplicate id — already have it (replay guard)

    def get_message(self, msg_id: str):
        row = self.conn.execute(
            "SELECT * FROM messages WHERE id=?", (msg_id,)).fetchone()
        return dict(row) if row else None

    def list_messages(self, peer: str | None = None, limit: int = 200):
        """The NEWEST `limit` messages, in chronological order (a plain
        ascending LIMIT would silently drop the recent end of a long
        conversation — Codex review catch)."""
        if peer:
            rows = self.conn.execute(
                "SELECT * FROM messages WHERE peer=? ORDER BY ts DESC"
                " LIMIT ?", (peer, limit))
        else:
            rows = self.conn.execute(
                "SELECT * FROM messages ORDER BY ts DESC LIMIT ?",
                (limit,))
        return [dict(r) for r in reversed(list(rows))]

    def inbox(self, limit: int = 50):
        rows = self.conn.execute(
            "SELECT * FROM messages WHERE direction='in' AND status='unread'"
            " ORDER BY ts LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def mark_read(self, msg_id: str):
        """Mark one incoming message read; returns how many messages
        actually flipped (0 when already read / unknown)."""
        cur = self.conn.execute(
            "UPDATE messages SET status='read' WHERE id=? AND direction='in'"
            " AND status='unread'", (msg_id,))
        self.conn.commit()
        return cur.rowcount

    def list_incoming(self, limit: int = 100):
        """ALL incoming messages, newest first, read and unread (the
        inbox view; `inbox()` above is the unread-only queue). Read
        state is the existing status column — no schema change."""
        rows = self.conn.execute(
            "SELECT * FROM messages WHERE direction='in'"
            " ORDER BY ts DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def mark_peer_read(self, peer: str):
        """Mark every unread incoming message from one peer read (the
        user opened that thread). Returns how many flipped."""
        cur = self.conn.execute(
            "UPDATE messages SET status='read' WHERE peer=?"
            " AND direction='in' AND status='unread'", (peer,))
        self.conn.commit()
        return cur.rowcount

    def mark_all_read(self):
        """Mark every unread incoming message read. Returns how many
        flipped."""
        cur = self.conn.execute(
            "UPDATE messages SET status='read'"
            " WHERE direction='in' AND status='unread'")
        self.conn.commit()
        return cur.rowcount

    def queued_outbox(self):
        rows = self.conn.execute(
            "SELECT * FROM messages WHERE direction='out' AND status='queued'"
            " ORDER BY ts")
        return [dict(r) for r in rows]

    def set_message_wire(self, msg_id: str, wire_json) -> bool:
        """Replace a queued outgoing message's stored wire blob.

        The deferred-delivery path (client.deliver_prekey_queued)
        builds the real envelope for a message that was stored with
        wire_ct=None (prekey-capable contact, no bundle held at send
        time) — or rebuilds a stale v2 envelope after a bundle
        refresh — and the identical-envelope resend discipline means
        the flush loop must resend THIS envelope, so it replaces the
        stored blob in place. Status is untouched: the message stays
        queued until a verified receipt flips it."""
        cur = self.conn.execute(
            "UPDATE messages SET wire_ct=? WHERE id=? AND direction='out'",
            (wire_json, msg_id))
        self.conn.commit()
        return cur.rowcount > 0

    def set_out_status(self, msg_id: str, status: str, receipt_sig=None):
        self.conn.execute(
            "UPDATE messages SET status=?, receipt_sig=COALESCE(?, receipt_sig)"
            " WHERE id=?", (status, receipt_sig, msg_id))
        self.conn.commit()

    # ------------------------------------------------------------------
    # groups — fan-out group chats (docs/GROUPS.md). A group is a
    # local record: id + name + member sign_pubs. There is no group
    # key and no group server; sending fans out one ordinary
    # encrypted message per member, each copy carrying the group
    # block inside its payload. The roster a member holds is the one
    # from the most recent group message they received (or created).
    # ------------------------------------------------------------------
    def upsert_group(self, *, group_id, name, members, ts):
        self.conn.execute(
            "INSERT INTO groups(id, name, members, created_at, updated_at,"
            " group_scanned)"
            " VALUES (?,?,?,?,?,0)"
            " ON CONFLICT(id) DO UPDATE SET"
            " name=excluded.name, members=excluded.members,"
            " updated_at=excluded.updated_at, group_scanned=0",
            (group_id, name or "", json.dumps(list(members or [])), ts, ts))
        self.conn.commit()

    def get_group(self, group_id: str):
        row = self.conn.execute(
            "SELECT * FROM groups WHERE id=?", (group_id,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        data.pop("group_scanned", None)
        data["members"] = json.loads(data["members"] or "[]")
        return data

    def list_groups(self):
        """Groups this side still belongs to — left groups are
        excluded (their record stays for get_group/history joins,
        but they are gone from every list and view)."""
        rows = self.conn.execute(
            "SELECT * FROM groups WHERE left=0 ORDER BY updated_at DESC")
        out = []
        for row in rows:
            data = dict(row)
            data.pop("group_scanned", None)
            data["members"] = json.loads(data["members"] or "[]")
            out.append(data)
        return out

    def group_scan_pending(self) -> bool:
        """True when the client's incoming backfill scan may have
        work to do: some group this side still belongs to is marked
        unscanned, or there are no such groups yet (a group copy
        could be hiding unfiled in the incoming window). All groups
        scanned -> the scan is skipped entirely."""
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM groups WHERE left=0").fetchone()
        if not row["n"]:
            return True
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM groups"
            " WHERE left=0 AND group_scanned=0").fetchone()
        return row["n"] > 0

    def count_messages(self) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) FROM messages").fetchone()[0]

    def mark_groups_scanned(self, expected_count: int) -> bool:
        """Mark every group scanned — but only if the message count
        is still the snapshot the scan started from. One statement,
        so a message inserted (and flags cleared) by the daemon
        connection mid-scan cannot be overwritten back to scanned:
        either its commit landed first and the count mismatch
        leaves the flags at 0, or it lands after and clears them."""
        cur = self.conn.execute(
            "UPDATE groups SET group_scanned=1"
            " WHERE (SELECT COUNT(*) FROM messages)=?",
            (expected_count,))
        self.conn.commit()
        return cur.rowcount > 0

    def mark_group_left(self, group_id: str) -> bool:
        """Flag a group as left (docs/GROUPS.md). Local-only: the
        record and its filed history stay; the group stops listing
        and resolving, and later copies addressed to it file as
        plain 1:1 messages."""
        cur = self.conn.execute(
            "UPDATE groups SET left=1, group_scanned=0, updated_at=?"
            " WHERE id=?",
            (time.time(), group_id))
        self.conn.commit()
        return cur.rowcount > 0

    def set_message_group(self, msg_id: str, group_id: str):
        self.conn.execute(
            "UPDATE messages SET group_id=? WHERE id=? AND group_id IS NULL",
            (group_id, msg_id))
        self.conn.commit()

    def list_messages_by_group(self, group_id: str, limit: int = 200):
        """The NEWEST `limit` messages of a group, chronological —
        same recent-end semantics as list_messages."""
        rows = self.conn.execute(
            "SELECT * FROM messages WHERE group_id=? ORDER BY ts DESC"
            " LIMIT ?", (group_id, limit))
        return [dict(r) for r in reversed(list(rows))]

    def ungrouped_incoming(self, limit: int = 300):
        """Recent incoming rows whose group block (if any) has not
        been backfilled into group_id yet — the client's group views
        open these once and file them."""
        rows = self.conn.execute(
            "SELECT * FROM messages WHERE direction='in'"
            " AND group_id IS NULL ORDER BY ts DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # message deletion — LOCAL ONLY. Deleting removes rows from this
    # device's store; it cannot retract copies on contacts' machines
    # (there is no delete on the wire — once delivered, their copy is
    # theirs). Attachment ciphertext follows its references: a blob
    # file dies only with the LAST local message referencing its
    # hash.
    # ------------------------------------------------------------------
    @staticmethod
    def _manifest_blob_ids(raw) -> list:
        """Blob hashes named by a stored outgoing attachment
        manifest (the messages.attachments JSON), tolerating junk."""
        if not raw:
            return []
        try:
            metas = json.loads(raw)
        except Exception:
            return []
        if not isinstance(metas, list):
            return []
        return [m["blob"] for m in metas
                if isinstance(m, dict)
                and isinstance(m.get("blob"), str) and m["blob"]]

    def _release_blob(self, blob_id, gone: set, blob_store):
        """Settle one blob after message(s) referencing it died.

        *gone* is the set of message ids just deleted. The blob
        survives while a surviving message still references its
        hash — via the blobs-table row pointing at a surviving
        message, or a surviving outgoing message's stored manifest
        naming it (the row is re-pointed at that message so the
        bookkeeping keeps one true anchor). With no reference left,
        the row goes and — when *blob_store* (a blobs.BlobStore) is
        given — the ciphertext file goes with it."""
        row = self.get_blob(blob_id)
        anchor = None
        if row and row["msg_id"] and row["msg_id"] not in gone:
            anchor = row["msg_id"]
        if anchor is None:
            for mrow in self.conn.execute(
                    "SELECT id, attachments FROM messages"
                    " WHERE attachments IS NOT NULL"):
                if blob_id in self._manifest_blob_ids(
                        mrow["attachments"]):
                    anchor = mrow["id"]
                    break
        if anchor is not None:
            if row and row["msg_id"] != anchor:
                self.conn.execute(
                    "UPDATE blobs SET msg_id=? WHERE blob_id=?",
                    (anchor, blob_id))
            return
        if row:
            self.conn.execute(
                "DELETE FROM blobs WHERE blob_id=?", (blob_id,))
        if blob_store is not None:
            blob_store.delete(blob_id)

    def delete_messages(self, ids, blob_store=None) -> int:
        """Delete messages by id; returns how many rows were
        removed (unknown ids are ignored). Attachment rows tied to
        the deleted messages are settled per _release_blob: a blob
        file is deleted only when no surviving message references
        its hash. Pass the account's blobs.BlobStore as *blob_store*
        to delete files; without one, only rows are removed."""
        wanted = list(dict.fromkeys(ids or []))
        if not wanted:
            return 0
        marks = ",".join("?" * len(wanted))
        rows = self.conn.execute(
            f"SELECT id, attachments FROM messages WHERE id IN ({marks})",
            wanted).fetchall()
        existing = [r["id"] for r in rows]
        if not existing:
            return 0
        gone = set(existing)
        emarks = ",".join("?" * len(existing))
        candidates = {r[0] for r in self.conn.execute(
            f"SELECT blob_id FROM blobs WHERE msg_id IN ({emarks})",
            existing)}
        for row in rows:
            candidates.update(self._manifest_blob_ids(row["attachments"]))
        cur = self.conn.execute(
            f"DELETE FROM messages WHERE id IN ({emarks})", existing)
        deleted = cur.rowcount
        for blob_id in candidates:
            self._release_blob(blob_id, gone, blob_store)
        self.conn.commit()
        return deleted

    def delete_conversation(self, sign_pub: str, blob_store=None) -> int:
        """Delete every message to/from one peer (both directions,
        group copies included — they are rows with that peer).
        Local only; see delete_messages."""
        ids = [r[0] for r in self.conn.execute(
            "SELECT id FROM messages WHERE peer=?", (sign_pub,))]
        return self.delete_messages(ids, blob_store=blob_store)

    def delete_group_messages(self, group_id: str,
                              blob_store=None) -> int:
        """Delete every message filed under a group (incoming
        copies and my own fan-out copies alike). The group record
        itself stays. Local only; see delete_messages."""
        ids = [r[0] for r in self.conn.execute(
            "SELECT id FROM messages WHERE group_id=?", (group_id,))]
        return self.delete_messages(ids, blob_store=blob_store)

    # ------------------------------------------------------------------
    # attachment blob references — the ciphertext FILES live in
    # <home>/blobs/ (see blobs.py); this table is the bookkeeping that
    # ties files to messages and drives garbage collection. A blob
    # with msg_id NULL is an orphan: pushed but never referenced by a
    # delivered envelope. Orphans older than the grace period are
    # collected by the daemon; referenced blobs live as long as the
    # account does.
    # ------------------------------------------------------------------
    def add_blob(self, blob_id: str, size: int, direction: str,
                 peer: str | None = None, msg_id: str | None = None):
        self.conn.execute(
            "INSERT INTO blobs(blob_id, msg_id, peer, direction, size,"
            " created_at) VALUES (?,?,?,?,?,?)"
            " ON CONFLICT(blob_id) DO UPDATE SET"
            " size=excluded.size,"
            " msg_id=COALESCE(excluded.msg_id, blobs.msg_id),"
            " peer=COALESCE(excluded.peer, blobs.peer)",
            (blob_id, msg_id, peer, direction, int(size), time.time()))
        self.conn.commit()

    def reference_blob(self, blob_id: str, msg_id: str,
                       peer: str | None = None):
        """Mark *blob_id* as referenced by message *msg_id* (a
        delivered envelope named it). The blob bytes may not have
        arrived yet — the row is created with size 0 and completed by
        add_blob when the push lands."""
        self.conn.execute(
            "INSERT INTO blobs(blob_id, msg_id, peer, direction, size,"
            " created_at) VALUES (?,?,?,'in',0,?)"
            " ON CONFLICT(blob_id) DO UPDATE SET"
            " msg_id=excluded.msg_id,"
            " peer=COALESCE(excluded.peer, blobs.peer)",
            (blob_id, msg_id, peer, time.time()))
        self.conn.commit()

    def get_blob(self, blob_id: str):
        row = self.conn.execute(
            "SELECT * FROM blobs WHERE blob_id=?", (blob_id,)).fetchone()
        return dict(row) if row else None

    def blobs_for_message(self, msg_id: str):
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM blobs WHERE msg_id=? ORDER BY created_at",
            (msg_id,))]

    def delete_blob(self, blob_id: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM blobs WHERE blob_id=?", (blob_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def gc_orphan_blobs(self, older_than: float):
        """Blob ids eligible for garbage collection: unreferenced
        (no delivered envelope ever named them) and older than the
        grace cutoff *older_than* (an epoch timestamp)."""
        return [r[0] for r in self.conn.execute(
            "SELECT blob_id FROM blobs WHERE msg_id IS NULL"
            " AND created_at < ?", (older_than,))]


def _serialized(fn):
    """Run a Store method under the store's RLock, so two threads
    sharing the connection can never interleave statements (see
    Store.__init__). RLock: methods may call sibling methods."""
    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return fn(self, *args, **kwargs)
    return wrapper


for _name, _fn in list(vars(Store).items()):
    if inspect.isfunction(_fn) and not _name.startswith("_"):
        setattr(Store, _name, _serialized(_fn))
del _name, _fn
