"""The relay daemon: the only network surface of hermes-relay.

Endpoints (POST, JSON):
  /v1/contact-request  — signed; the ONLY unauthenticated entry point.
                         Rate-limited; lands in a pending inbox; blocked
                         keys are silently dropped with the same response.
  /v1/contact-accept   — signed; honored only against a pending_out contact.
  /v1/message          — dual-signed + hybrid-encrypted; sender must be an accepted
                         contact. Success returns a signed delivery receipt.
                         Every failure returns the same generic 202 with no
                         receipt, so blocked/unknown senders learn nothing.
  /v1/blob-check       — signed; {"have": bool} for a content-addressed
                         attachment blob (lets senders skip re-pushing).
  /v1/blob             — raw streamed ciphertext body under a dual-signed
                         ticket header; accepted contacts only; the
                         receiver's size cap is enforced DURING the
                         stream and partial blobs are discarded.
  /v1/prekey-fetch     — dual-signed; accepted contacts only. Returns our
                         dual-signed prekey bundle (docs/PREKEYS.md):
                         the current signed prekey plus up to 10 fresh
                         one-time prekeys, each handed out exactly once.
                         Everyone else gets the generic 202.
  GET /health          — {"ok": true, "v": 1}; reveals nothing else.

A background thread flushes the local outbox (store-and-forward): queued
messages are retried until a valid signed receipt comes back. A second
thread publishes the daemon's dual-signed endpoint record to the
Mainline DHT (add-by-ID discovery, PROTOCOL.md §12) and the flush loop
retries queued add-by-ID/address lookups; both are best-effort and
never affect the peer endpoints.

Binds 127.0.0.1 by default. Binding a routable address (LAN, public, VPN)
is an explicit opt-in at `init` time (or `config`), because the daemon is
the attack surface and localhost-only is the safe default. Addressing is
generic host:port — no dependency on any particular network or VPN.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import threading
import time
import uuid
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import PROTOCOL_VERSION
from .blobs import BlobStore, BlobTooLarge, ct_cap_for
from .crypto import b64d, b64e, canonical_json, generate_prekey_pair
from .discovery import (NullDiscovery, build_endpoint_record,
                        default_backend, resolve_card)
from .identity import DBFILE, load_identity_at, load_keyfile_at
from .protocol import (build_blob_ticket, build_contact_accept,
                       build_contact_request, build_prekey_bundle,
                       build_receipt, card_addresses, delivery_addresses,
                       open_message_envelope, verify_blob_ticket,
                       verify_contact_accept, verify_contact_request,
                       verify_prekey_fetch, verify_receipt)
from .store import Store
from .transport import deliver_blob, send_first

GENERIC_OK = {"status": "accepted"}       # deliberately uninformative
# Per-source-IP rate limits (per minute), checked BEFORE any signature
# verification so unauthenticated callers can't force expensive crypto.
RATE_LIMITS = {"contact-request": 10, "contact-accept": 10, "message": 120,
               "blob": 30, "blob-check": 60, "prekey-fetch": 30}
RATE_WINDOW = 60.0
RATE_STATE_CAP = 4096                      # bound limiter memory
MAX_PENDING_REQUESTS = 200
FLUSH_INTERVAL = 20.0
# Prekey maintenance (docs/PREKEYS.md): SPK lifetime 30 days with a
# 7-day post-rotation grace window for in-flight envelopes; OPK pool
# of 100, handed out in batches of 10, issued OPKs expire 30 days
# after issuance. Maintenance runs in the flush loop, throttled.
PREKEY_SPK_LIFETIME_SECS = 30 * 86400
PREKEY_SPK_GRACE_SECS = 7 * 86400
PREKEY_OPK_POOL = 100
PREKEY_OPK_BATCH = 10
PREKEY_OPK_LIFETIME_SECS = 30 * 86400
PREKEY_MAINT_INTERVAL_SECS = 3600
# Unreferenced blobs (pushed, but no delivered envelope ever named
# them) are collected once they're this old. Referenced blobs — and
# blobs still plausibly in flight to a slow peer — are never touched.
BLOB_GC_GRACE_SECS = 24 * 3600
BLOB_GC_INTERVAL_SECS = 3600


class _BoundedReader:
    """A read(n) shim over a request body that stops at exactly
    *length* bytes: the blob receiver never reads past the declared
    Content-Length, and a stream that ends early yields a short read
    (the content-hash check then discards it)."""

    def __init__(self, raw, length: int):
        self._raw = raw
        self._left = length

    def read(self, n: int = -1) -> bytes:
        if self._left <= 0:
            return b""
        if n is None or n < 0 or n > self._left:
            n = self._left
        data = self._raw.read(n)
        self._left -= len(data)
        return data


class RelayDaemon:
    def __init__(self, home, host: str | None = None, port: int | None = None,
                 flush_interval: float | None = None, discovery=None):
        self.home = Path(home)
        keyfile = load_keyfile_at(self.home)
        self._local_key = keyfile.get("local_key", "")
        self.identity = load_identity_at(self.home)
        self.store = Store(self.home / DBFILE)
        # Migrate any pre-fix plaintext queued intros to encrypted form
        # (the daemon may be the first post-fix process to open the DB).
        if self._local_key:
            try:
                import nacl.secret
                from .crypto import b64d as _b64d
                self.store.encrypt_legacy_pending_intros(
                    nacl.secret.SecretBox(_b64d(self._local_key)))
            except Exception:
                pass
        self.host = host if host is not None else keyfile.get("bind", "127.0.0.1")
        self.port = port if port is not None else int(keyfile.get("port", 8799))
        # Attachment caps (§5.5): settings on this account, read at
        # startup like bind/port. The ciphertext cap derived from the
        # per-file plaintext cap is what the blob endpoint enforces
        # mid-stream.
        from .client import (DEFAULT_MAX_ATTACHMENT_MB,
                             DEFAULT_MAX_MESSAGE_ATTACHMENTS_MB)
        self.max_attachment_bytes = int(keyfile.get(
            "max_attachment_mb", DEFAULT_MAX_ATTACHMENT_MB)) * 1024 * 1024
        self.max_message_attachments_bytes = int(keyfile.get(
            "max_message_attachments_mb",
            DEFAULT_MAX_MESSAGE_ATTACHMENTS_MB)) * 1024 * 1024
        self._blob_ct_cap = ct_cap_for(self.max_attachment_bytes)
        self.blobs = BlobStore(self.home)
        self._last_gc = 0.0
        self._last_prekey_maint = 0.0
        # Serializes every prekey generation/refill entry point
        # (ensure / maintain / bundle build). ensure_prekeys counts
        # the pool and then tops it up as separate store calls, so
        # two concurrent runs — the flush thread's maintenance vs a
        # fetch being served on a handler thread, or a test driving
        # maintain_prekeys directly — could both compute the same
        # shortfall and overshoot the pool (observed as 104 rows
        # against a pool of 100 in the step-4 tests under load).
        self._prekey_lock = threading.RLock()
        self.flush_interval = flush_interval if flush_interval is not None \
            else float(keyfile.get("flush_interval_secs", FLUSH_INTERVAL))
        # Add-by-ID discovery: publish our endpoint record to the DHT
        # while we run, and resolve queued lookups in the flush loop.
        # "discovery": "off" in the keyfile disables it entirely; tests
        # inject a FakeDHT. A backend that fails is indistinguishable
        # from "not found" — invites keep working regardless.
        if discovery is not None:
            self.discovery = discovery
        elif keyfile.get("discovery", "on") == "off":
            self.discovery = NullDiscovery()
        else:
            self.discovery = default_backend()
        self.discovery_interval = max(
            60, int(keyfile.get("discovery_interval_secs", 600)))
        self._discovery_seq = 0
        self._rate: dict[str, deque] = defaultdict(deque)
        self._rate_lock = threading.Lock()
        self._stop = threading.Event()
        self._server: ThreadingHTTPServer | None = None
        self._client = None  # lazily-built RelayClient for the owner API

    def my_addresses(self) -> list:
        from .identity import addresses_of
        return addresses_of(load_keyfile_at(self.home))

    # ------------------------------------------------------------------
    # rate limiting (contact requests only — the open surface)
    # ------------------------------------------------------------------
    def _rate_ok(self, ip: str, kind: str) -> bool:
        now = time.time()
        limit = RATE_LIMITS.get(kind, 10)
        with self._rate_lock:
            if len(self._rate) > RATE_STATE_CAP:
                # Evict idle buckets so source churn can't grow the
                # limiter's memory without bound.
                stale = [k for k, b in self._rate.items()
                         if not b or b[-1] < now - RATE_WINDOW]
                for key in stale:
                    del self._rate[key]
            bucket = self._rate[f"{kind}:{ip}"]
            while bucket and bucket[0] < now - RATE_WINDOW:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True

    # ------------------------------------------------------------------
    # protocol handlers — each returns (http_status, body_dict)
    # ------------------------------------------------------------------
    def handle_contact_request(self, obj: dict, source_ip: str):
        if not self._rate_ok(source_ip, "contact-request"):
            return 202, GENERIC_OK
        card = obj.get("from") or {}
        sign_pub = card.get("sign_pub", "")
        # Blocked: silently drop. Same response as a stored request.
        if self.store.is_blocked(sign_pub):
            return 202, GENERIC_OK
        if obj.get("type") != "contact_request" or not \
                verify_contact_request(obj):
            return 202, GENERIC_OK
        existing = self.store.get_contact(sign_pub)
        if existing and existing["status"] == "accepted":
            # Already contacts — treat as an address refresh.
            self.store.upsert_contact(
                sign_pub=sign_pub, box_pub=card.get("box_pub", ""),
                mlkem_pub=card.get("mlkem_pub", ""),
                mldsa_pub=card.get("mldsa_pub", ""),
                name=card.get("name", ""),
                addresses=card_addresses(card), status="accepted")
            return 202, GENERIC_OK
        if len(self.store.list_requests()) >= MAX_PENDING_REQUESTS:
            return 202, GENERIC_OK
        self.store.add_request(
            sign_pub=sign_pub, box_pub=card.get("box_pub", ""),
            mlkem_pub=card.get("mlkem_pub", ""),
            mldsa_pub=card.get("mldsa_pub", ""),
            name=card.get("name", ""), addresses=card_addresses(card),
            intro_ct=json.dumps(obj["intro"]) if obj.get("intro") else None)
        # Stored or dropped, the response is IDENTICAL — a requester must
        # not be able to tell admission from rejection (blocked, invalid,
        # rate-limited and stored are indistinguishable).
        return 202, GENERIC_OK

    def handle_contact_accept(self, obj: dict, source_ip: str = ""):
        if not self._rate_ok(source_ip, "contact-accept"):
            return 202, GENERIC_OK
        card = obj.get("from") or {}
        sign_pub = card.get("sign_pub", "")
        if self.store.is_blocked(sign_pub):
            return 202, GENERIC_OK
        if obj.get("type") != "contact_accept" or not \
                verify_contact_accept(obj):
            return 202, GENERIC_OK
        contact = self.store.get_contact(sign_pub)
        if contact and contact["status"] == "pending_out":
            self.store.upsert_contact(
                sign_pub=sign_pub, box_pub=card.get("box_pub", ""),
                mlkem_pub=card.get("mlkem_pub", ""),
                mldsa_pub=card.get("mldsa_pub", ""),
                name=card.get("name", ""),
                addresses=card_addresses(card), status="accepted")
        else:
            # Add-by-address completion: we sent a request to a bare
            # host:port without knowing any keys, so no pending_out
            # contact could exist. A *verified* accept (dual signatures
            # checked above) completes a lookup ONLY if the accepter's
            # own signed card advertises the exact address we wrote
            # to — binding the accept to the endpoint the user chose.
            # An unrelated third party's accept, however valid, matches
            # no lookup and changes nothing (Codex review catch: the
            # unbound version let any signer become an accepted contact
            # while a lookup was pending, bypassing the mutual-add
            # gate).
            accept_addrs = card_addresses(card)
            for lookup in self.store.list_pending_lookups(kind="address"):
                if lookup["target"] in accept_addrs:
                    self.store.upsert_contact(
                        sign_pub=sign_pub, box_pub=card.get("box_pub", ""),
                        mlkem_pub=card.get("mlkem_pub", ""),
                        mldsa_pub=card.get("mldsa_pub", ""),
                        name=card.get("name", ""),
                        addresses=accept_addrs, status="accepted")
                    self.store.delete_pending_lookup(lookup["id"])
                    break
        return 202, GENERIC_OK

    def handle_message(self, obj: dict, source_ip: str = ""):
        if not self._rate_ok(source_ip, "message"):
            return 202, GENERIC_OK
        sender = obj.get("from", "")
        # Blocked or unknown or not-yet-accepted: silent drop, generic 202,
        # no receipt — indistinguishable from "offline" to the sender.
        if self.store.is_blocked(sender):
            return 202, GENERIC_OK
        contact = self.store.get_contact(sender)
        if not contact or contact["status"] != "accepted":
            return 202, GENERIC_OK
        if obj.get("to") != self.identity.sign_pub_b64:
            return 202, GENERIC_OK

        # v2 ingress (docs/PREKEYS.md "Receiving and consumption",
        # step 5): the lookup unwraps ONLY the prekey rows the
        # envelope names, in memory, via the store API — secrets are
        # never persisted or logged in plaintext. An unknown, wrong-
        # kind or expired row declines (None), and the envelope then
        # fails to open like any other bad envelope: generic 202.
        def prekey_lookup(spk_id, opk_id):
            try:
                box = self._local_secret_box()
                if box is None:
                    return None
                spk_row = self.store.get_own_prekey(spk_id)
                if spk_row is None or spk_row.get("kind") != "spk":
                    return None
                spk_secrets = self.store.unwrap_own_prekey(spk_row, box)
                out = {"spk_x_secret": spk_secrets["x_secret"],
                       "spk_pq_secret": spk_secrets["pq_secret"]}
                if opk_id:
                    opk_row = self.store.get_own_prekey(opk_id)
                    if opk_row is None or opk_row.get("kind") != "opk":
                        return None
                    if opk_row.get("expires_at") is not None \
                            and opk_row["expires_at"] <= time.time():
                        return None
                    opk_secrets = self.store.unwrap_own_prekey(
                        opk_row, box)
                    out["opk_x_secret"] = opk_secrets["x_secret"]
                    out["opk_pq_secret"] = opk_secrets["pq_secret"]
                return out
            except Exception:
                return None

        inner = open_message_envelope(
            self.identity, obj, contact, prekey_lookup=prekey_lookup,
            on_prekey_consumed=self.store.delete_own_prekey)
        if inner is None:
            return 202, GENERIC_OK
        # A v2 envelope's OPK was hard-deleted the moment it opened,
        # so its wire ciphertext can NEVER be opened again — storing
        # only wire_ct would leave the message unreadable. Store the
        # verified inner payload re-encrypted under the local data
        # key (the client's _open_in reads local_ct first for v2
        # rows). A v2 envelope cannot have opened without a local
        # box (the lookup returns None without one), so local_ct
        # exists for every stored v2 message. v1 storage unchanged.
        local_ct = None
        if "eph_pub" in obj:
            box = self._local_secret_box()
            if box is not None:
                local_ct = b64e(bytes(box.encrypt(
                    canonical_json(inner))))
        is_new = self.store.add_message(
            msg_id=inner["id"], peer=sender, direction="in",
            ts=float(inner.get("ts", time.time())), status="unread",
            wire_ct=json.dumps({"kem_ct": obj.get("kem_ct"),
                                "ct": obj.get("ct")}),
            local_ct=local_ct,
            peer_box=contact["box_pub"])
        if is_new:
            self._reference_attachments(inner, sender)
        receipt = build_receipt(self.identity, inner["id"])
        return 200, {"receipt": receipt}

    def _reference_attachments(self, inner: dict, sender: str):
        """Tie the blobs a delivered envelope names to that message,
        so the GC never collects them and the read path can find
        them. Malformed or over-OUR-cap entries are skipped (the
        text still lands — a peer's attachment policy is never a
        reason to drop their words); skipped blobs stay unreferenced
        and are collected after the grace period."""
        atts = inner.get("attachments")
        if not isinstance(atts, list):
            return
        total = 0
        for meta in atts:
            if not isinstance(meta, dict):
                continue
            blob_id = meta.get("blob") or ""
            size = meta.get("size")
            if len(blob_id) != 64 or any(
                    c not in "0123456789abcdef" for c in blob_id):
                continue
            if not isinstance(size, int) or size < 0 \
                    or size > self.max_attachment_bytes:
                continue
            total += size
            if total > self.max_message_attachments_bytes:
                break
            self.store.reference_blob(blob_id, inner["id"], peer=sender)

    # ------------------------------------------------------------------
    # prekeys — forward secrecy (docs/PREKEYS.md, step 4)
    #
    # Private halves are generated here and stored ONLY through
    # Store.add_own_prekey, which wraps them under the keyfile's
    # local_key before any SQL runs: the keyfile itself never gains
    # prekey material, so a stolen keyfile alone (or a stolen DB
    # alone) decrypts no v2 envelope, and a consumed OPK's row is
    # hard-deleted by the receive path. An OPK is handed out exactly
    # once: marking it issued is the atomic fresh→issued transition,
    # and only OPKs that transitioned are put in a bundle.
    # ------------------------------------------------------------------
    def _local_secret_box(self):
        if not self._local_key:
            return None
        try:
            import nacl.secret
            return nacl.secret.SecretBox(b64d(self._local_key))
        except Exception:
            return None

    def _add_generated_prekey(self, box, kind: str,
                              expires_at=None) -> str:
        pair = generate_prekey_pair()
        prekey_id = f"{kind}-{uuid.uuid4().hex}"
        self.store.add_own_prekey(
            box=box, prekey_id=prekey_id, kind=kind,
            x_pub=pair.x_pub_b64, x_secret=pair.x_secret,
            pq_pub=pair.pq_pub_b64, pq_secret=pair.pq_sk,
            expires_at=expires_at)
        return prekey_id

    def ensure_prekeys(self, now: float | None = None) -> bool:
        with self._prekey_lock:
            return self._ensure_prekeys(now)

    def _ensure_prekeys(self, now: float | None = None) -> bool:
        """Guarantee a live SPK and a full OPK pool exist. Rotates
        the SPK when its lifetime has run out (the old SPK's row
        stays for its grace window — see maintain_prekeys)."""
        box = self._local_secret_box()
        if box is None:
            return False
        now = time.time() if now is None else now
        spk = self.store.current_own_spk()
        spk_expiry = None
        if spk is not None:
            spk_expiry = spk.get("expires_at")
            if spk_expiry is None:
                spk_expiry = spk["created_at"] + PREKEY_SPK_LIFETIME_SECS
        if spk is None or spk_expiry <= now:
            self._add_generated_prekey(
                box, "spk", expires_at=now + PREKEY_SPK_LIFETIME_SECS)
        missing = PREKEY_OPK_POOL - self.store.count_own_prekeys(kind="opk")
        for _ in range(max(0, missing)):
            self._add_generated_prekey(box, "opk")
        return True

    def maintain_prekeys(self, now: float | None = None,
                         force: bool = False) -> bool:
        with self._prekey_lock:
            return self._maintain_prekeys(now, force=force)

    def _maintain_prekeys(self, now: float | None = None,
                          force: bool = False) -> bool:
        """Rotation/refill housekeeping, run from the flush loop
        (throttled to hourly) and directly callable in tests.
        Expired issued OPKs and SPKs past their grace window are
        HARD-deleted — the bytes stop existing, which is the point;
        the current SPK is never deleted."""
        now = time.time() if now is None else now
        if not force and now - self._last_prekey_maint \
                < PREKEY_MAINT_INTERVAL_SECS:
            return False
        self._last_prekey_maint = now
        if self._local_secret_box() is None:
            return False
        # Cleanup BEFORE refill: ensure_prekeys counts the pool as
        # it stands, so deleting expired rows after it would leave
        # the pool short until the next maintenance cycle.
        current = self.store.current_own_spk()
        for row in self.store.list_own_prekeys(kind="spk"):
            if current and row["id"] == current["id"]:
                continue
            expiry = row.get("expires_at")
            if expiry is None:
                expiry = row["created_at"] + PREKEY_SPK_LIFETIME_SECS
            if now > expiry + PREKEY_SPK_GRACE_SECS:
                self.store.delete_own_prekey(row["id"])
        for row in self.store.list_own_prekeys(kind="opk"):
            if row.get("expires_at") is not None \
                    and row["expires_at"] <= now:
                self.store.delete_own_prekey(row["id"])
        return self.ensure_prekeys(now=now)

    def build_own_prekey_bundle(self, now: float | None = None):
        with self._prekey_lock:
            return self._build_own_prekey_bundle(now)

    def _build_own_prekey_bundle(self, now: float | None = None):
        """Our dual-signed bundle: current SPK + up to
        PREKEY_OPK_BATCH fresh OPKs, each marked issued (30-day
        expiry) as it is handed out — an OPK that fails the atomic
        fresh→issued transition is never advertised."""
        now = time.time() if now is None else now
        if not self.ensure_prekeys(now=now):
            return None
        spk = self.store.current_own_spk()
        if spk is None:
            return None
        opks = []
        for row in self.store.list_own_prekeys(kind="opk", state="fresh"):
            if len(opks) >= PREKEY_OPK_BATCH:
                break
            if self.store.mark_own_prekey_issued(
                    row["id"],
                    expires_at=now + PREKEY_OPK_LIFETIME_SECS):
                opks.append({"id": row["id"], "x_pub": row["x_pub"],
                             "pq_pub": row["pq_pub"]})
        return build_prekey_bundle(
            self.identity,
            {"id": spk["id"], "x_pub": spk["x_pub"],
             "pq_pub": spk["pq_pub"], "expires": spk.get("expires_at")},
            opks)

    def handle_prekey_fetch(self, obj: dict, source_ip: str = ""):
        """POST /v1/prekey-fetch. Rate limit BEFORE any signature
        work; then blocked / unknown / not-accepted / key-mismatch /
        bad-signature all get the same generic 202 as every other
        peer endpoint — a stranger learns nothing, not even whether
        prekeys exist here. Only an accepted contact whose embedded
        card matches the keys pinned for them gets a bundle."""
        if not self._rate_ok(source_ip, "prekey-fetch"):
            return 202, GENERIC_OK
        card = obj.get("from") or {}
        sign_pub = card.get("sign_pub", "")
        if not sign_pub or self.store.is_blocked(sign_pub):
            return 202, GENERIC_OK
        contact = self.store.get_contact(sign_pub)
        if not contact or contact["status"] != "accepted":
            return 202, GENERIC_OK
        # The fetch's card must be the contact we pinned: a validly
        # self-signed fetch carrying DIFFERENT keys than the ones
        # this contact was accepted with is not that contact.
        if card.get("box_pub") != contact["box_pub"] \
                or card.get("mlkem_pub") != contact.get("mlkem_pub", "") \
                or card.get("mldsa_pub") != contact.get("mldsa_pub", ""):
            return 202, GENERIC_OK
        if obj.get("type") != "prekey_fetch" \
                or not verify_prekey_fetch(obj):
            return 202, GENERIC_OK
        bundle = self.build_own_prekey_bundle()
        if bundle is None:
            return 202, GENERIC_OK
        # A dual-signed fetch from the peer's own keys is exactly the
        # provenance the capability pin requires (docs/PREKEYS.md):
        # this contact announced prekey support itself.
        self.store.set_prekey_capable(sign_pub)
        return 200, {"bundle": bundle}

    # ------------------------------------------------------------------
    # attachment blobs (§5.5) — authorized by a dual-signed ticket,
    # streamed, content-addressed. Every failure is the same generic
    # 202 as the other peer endpoints: an unauthorized pusher learns
    # nothing about why.
    # ------------------------------------------------------------------
    def _blob_sender(self, ticket: dict, source_ip: str):
        """The accepted, unblocked contact a blob ticket speaks for,
        or None (caller answers 202)."""
        sender = (ticket or {}).get("from", "")
        if not sender or self.store.is_blocked(sender):
            return None
        contact = self.store.get_contact(sender)
        if not contact or contact["status"] != "accepted":
            return None
        if not verify_blob_ticket(ticket, contact):
            return None
        return contact

    def handle_blob_check(self, obj: dict, source_ip: str = ""):
        if not self._rate_ok(source_ip, "blob-check"):
            return 202, GENERIC_OK
        if not self._blob_sender(obj, source_ip):
            return 202, GENERIC_OK
        have = self.blobs.has(obj["blob"]) and \
            self.blobs.size(obj["blob"]) == obj["size"]
        return 200, {"have": have}

    def handle_blob_stream(self, headers, rfile, source_ip: str = ""):
        """POST /v1/blob: headers carry the ticket; the body is the
        raw ciphertext, streamed to disk. The per-file cap is
        enforced DURING the stream (BlobStore.put_stream aborts and
        discards the partial file the moment it passes the cap), and
        the stored bytes must hash to the ticket's content address —
        a stream that lies about its size or content is discarded."""
        if not self._rate_ok(source_ip, "blob"):
            return 202, GENERIC_OK
        try:
            ticket = json.loads(b64d(headers.get("X-Relay-Ticket") or ""))
            length = int(headers.get("Content-Length") or -1)
        except Exception:
            return 202, GENERIC_OK
        contact = self._blob_sender(ticket, source_ip)
        if contact is None or length < 0 or length != ticket["size"]:
            return 202, GENERIC_OK
        if length > self._blob_ct_cap:
            # Refused before a single body byte is read (the handler
            # closes the connection; the partial transfer dies with it).
            return 202, GENERIC_OK
        bounded = _BoundedReader(rfile, length)
        try:
            blob_id, total = self.blobs.put_stream(bounded, limit=length)
        except BlobTooLarge:
            return 202, GENERIC_OK
        except Exception:
            return 202, GENERIC_OK
        if total != length or blob_id != ticket["blob"]:
            # Content didn't match its signed content address.
            self.blobs.delete(blob_id)
            return 202, GENERIC_OK
        self.store.add_blob(blob_id, total, "in",
                            peer=ticket["from"])
        return 200, {"ok": True, "blob": blob_id}

    # ------------------------------------------------------------------
    # outbox flush (store-and-forward)
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # discovery: publish our endpoint record; resolve queued lookups
    # ------------------------------------------------------------------
    def publish_discovery(self) -> bool:
        """Publish (or refresh) our dual-signed endpoint record under
        our Relay ID. Best effort: failure just means add-by-ID finds
        nothing until the next refresh — invites are unaffected."""
        if isinstance(self.discovery, NullDiscovery):
            return False
        try:
            seq = max(int(time.time()), self._discovery_seq + 1)
            record = build_endpoint_record(
                self.identity, self.my_addresses(), seq=seq)
            if self.discovery.publish(self.identity, record):
                self._discovery_seq = seq
                return True
        except Exception:
            pass
        return False

    def _discovery_loop(self):
        while not self._stop.is_set():
            self.publish_discovery()
            if self._stop.wait(self.discovery_interval):
                break

    def _stored_intro(self, stored):
        """Decrypt a queued lookup intro stored by the client
        (``enc1:`` + SecretBox under the local data key, audit
        2026-12-12). Legacy un-prefixed rows pass through as-is;
        an undecryptable row yields no intro rather than sending
        ciphertext as if it were the user's text."""
        if not stored:
            return None
        if not stored.startswith("enc1:"):
            return stored
        try:
            import nacl.secret
            from .crypto import b64d
            box = nacl.secret.SecretBox(b64d(self._local_key))
            return box.decrypt(b64d(stored[5:])).decode("utf-8")
        except Exception:
            return None

    def _flush_pending_lookups(self):
        """Retry queued add-by-ID / add-by-address intents.

        Relay-ID rows resolve through discovery; on success the contact
        request goes out exactly as in the direct flow and the row is
        consumed (the resulting pending_out contact is then ordinary —
        resend is a user action, as in v1). Address rows simply re-send
        the request; the peer's accept completes them (see
        handle_contact_accept). Address intents older than 7 days are
        dropped as stale. At most ONE relay-ID resolution happens per
        flush cycle: a DHT lookup can take seconds, and queued-message
        delivery must not queue behind discovery (Codex review catch)."""
        resolutions = 0
        for row in self.store.list_pending_lookups():
            try:
                if row["kind"] == "relay_id":
                    if resolutions >= 1:
                        continue
                    resolutions += 1
                    card = resolve_card(self.discovery, row["target"])
                    if card is None:
                        continue
                    self.store.upsert_contact(
                        sign_pub=card["sign_pub"], box_pub=card["box_pub"],
                        mlkem_pub=card.get("mlkem_pub", ""),
                        mldsa_pub=card.get("mldsa_pub", ""),
                        name=card.get("name", ""),
                        addresses=card_addresses(card),
                        status="pending_out")
                    request = build_contact_request(
                        self.identity, self.my_addresses(), card,
                        self._stored_intro(row.get("intro")))
                    send_first(card_addresses(card),
                               "/v1/contact-request", request)
                    self.store.delete_pending_lookup(row["id"])
                elif row["kind"] == "address":
                    if time.time() - row["created_at"] > 7 * 86400:
                        self.store.delete_pending_lookup(row["id"])
                        continue
                    request = build_contact_request(
                        self.identity, self.my_addresses(), {}, None)
                    send_first([row["target"]], "/v1/contact-request",
                               request)
            except Exception:
                continue  # one bad lookup must not stall the flush loop

    def _gc_blobs(self):
        """Collect orphan blobs past their grace period (hourly at
        most). Referenced blobs are never eligible — see Store."""
        now = time.time()
        if now - self._last_gc < BLOB_GC_INTERVAL_SECS:
            return
        self._last_gc = now
        for blob_id in self.store.gc_orphan_blobs(
                now - BLOB_GC_GRACE_SECS):
            self.blobs.delete(blob_id)
            self.store.delete_blob(blob_id)

    def flush_outbox_once(self) -> int:
        self._gc_blobs()
        try:
            self.maintain_prekeys()
        except Exception:
            pass  # prekey housekeeping must never stall delivery
        self._flush_pending_lookups()
        # Pending contact-accept notifications first (fire-and-forget: the
        # accept endpoint always answers 202, so any response = delivered).
        for pending in self.store.list_pending_accepts():
            contact = self.store.get_contact(pending["sign_pub"])
            addresses = delivery_addresses(contact) if contact else \
                ([pending["address"]] if pending["address"] else [])
            if not addresses:
                continue
            accept = build_contact_accept(self.identity, self.my_addresses())
            status, _ = send_first(addresses, "/v1/contact-accept", accept)
            if status is not None:
                self.store.clear_pending_accept(pending["sign_pub"])
        # Contact requests are persisted as their original signed wire
        # objects, including any intro ciphertext, and retried until the
        # peer endpoint returns an HTTP response.
        for pending in self.store.list_pending_requests():
            contact = self.store.get_contact(pending["sign_pub"])
            if not contact or contact["status"] != "pending_out":
                self.store.clear_pending_request(pending["sign_pub"])
                continue
            status, _ = send_first(
                delivery_addresses(contact), "/v1/contact-request",
                pending["request"])
            if status is not None:
                self.store.clear_pending_request(pending["sign_pub"])
        # Prekey deferred delivery BEFORE the generic loop
        # (docs/PREKEYS.md step 5): messages queued with wire_ct=None
        # for a prekey-capable contact (rule 4 — never v1) and stale
        # v2 envelopes are the client's deliver_prekey_queued job.
        # Per-peer isolation: one bad peer must never kill the flush.
        prekey_peers = []
        for msg in self.store.queued_outbox():
            if msg["peer"] not in prekey_peers:
                prekey_peers.append(msg["peer"])
        for peer in prekey_peers:
            contact = self.store.get_contact(peer)
            if not contact or not contact.get("prekey_capable"):
                continue
            try:
                self._ui_client().deliver_prekey_queued(contact)
            except Exception:
                continue
        delivered = 0
        for msg in self.store.queued_outbox():
            contact = self.store.get_contact(msg["peer"])
            if not contact or contact["status"] != "accepted" \
                    or not msg["wire_ct"]:
                continue
            targets = delivery_addresses(contact)
            if not targets:
                continue
            try:
                blob = json.loads(msg["wire_ct"])
            except Exception:
                continue
            if not isinstance(blob, dict) or not all(
                    isinstance(blob.get(field), str) and blob[field]
                    for field in ("kem_ct", "ct")):
                continue
            # Attachments first, like the client's send path: the
            # envelope is attempted only once every blob is placed
            # (or the peer provably predates blob support — its text
            # still goes). A blob that can't be placed yet keeps the
            # whole message queued for the next cycle.
            try:
                manifest = json.loads(msg.get("attachments") or "[]")
            except Exception:
                manifest = []
            blobs_ok = True
            for meta in manifest:
                if not isinstance(meta, dict):
                    continue
                blob_id = meta.get("blob") or ""
                ct_size = meta.get("ct_size")
                if not blob_id or not isinstance(ct_size, int) \
                        or not self.blobs.has(blob_id):
                    continue
                ticket = build_blob_ticket(self.identity, blob_id,
                                           ct_size)
                if deliver_blob(targets, ticket,
                                self.blobs.path(blob_id),
                                ct_size) == "retry":
                    blobs_ok = False
                    break
            if not blobs_ok:
                continue
            envelope = {
                "v": PROTOCOL_VERSION, "type": "message",
                "from": self.identity.sign_pub_b64, "to": msg["peer"],
                "kem_ct": blob["kem_ct"], "ct": blob["ct"],
            }
            # v2 rows carry the extra envelope fields in the stored
            # blob (client._v2_wire_json): pass them through so the
            # resend is the IDENTICAL envelope — same ephemeral key,
            # same already-spent OPK — never a re-encryption.
            for field in ("eph_pub", "spk_id", "opk_id"):
                if blob.get(field):
                    envelope[field] = blob[field]
            status, body = send_first(targets, "/v1/message", envelope)
            if status == 200 and body and verify_receipt(
                    body.get("receipt") or {}, msg["peer"],
                    contact.get("mldsa_pub", ""), msg["id"]):
                self.store.set_out_status(
                    msg["id"], "delivered",
                    receipt_sig=(body["receipt"] or {}).get("sig"))
                delivered += 1
        return delivered

    def _flush_loop(self):
        while not self._stop.wait(self.flush_interval):
            try:
                self.flush_outbox_once()
            except Exception:
                pass  # a bad peer must never kill the flush loop

    # ------------------------------------------------------------------
    # Local owner API (/api/*) + fallback page — LOOPBACK ONLY.
    # This is the owner's own control surface (used by the built-in web
    # page). It can decrypt, so it must never answer non-local callers,
    # even when the daemon is bound to a routable address for peers.
    # ------------------------------------------------------------------
    def _ui_client(self):
        if self._client is None:
            from .client import RelayClient
            self._client = RelayClient(self.home, discovery=self.discovery)
        return self._client

    def handle_api(self, method: str, path: str, query: dict, obj: dict):
        from .client import RelayError
        client = self._ui_client()
        try:
            if method == "GET" and path == "/api/state":
                return 200, {
                    "account": client.account_info(),
                    "settings": client.get_settings(),
                    "invite": client.invite_token(),
                    "contacts": client.list_contacts(),
                    "blocked": client.list_blocked(),
                    "requests": client.list_requests(),
                    "pending_lookups": client.pending_lookups(),
                    "inbox": client.inbox_view(limit=50),
                }
            if method == "GET" and path == "/api/inbox":
                return 200, {"messages": client.inbox_view(limit=100)}
            if method == "GET" and path.startswith("/api/thread/"):
                peer = path[len("/api/thread/"):]
                return 200, client.thread(peer)
            if method == "GET" and path == "/api/export":
                fmt = (query.get("format") or ["json"])[0]
                return 200, {"export": client.export(
                    fmt=fmt, query=(query.get("contact") or [None])[0])}
            if method != "POST":
                return 404, {"error": "not found"}
            if path == "/api/send":
                return 200, client.send(obj["contact"], obj["message"],
                                        attachments=obj.get("attachments"))
            if path == "/api/add":
                target = obj.get("invite") or obj.get("relay_id") \
                    or obj.get("id") or obj.get("address") or ""
                return 200, client.add_contact_any(
                    target, intro=obj.get("intro"))
            if path == "/api/accept":
                return 200, client.accept_request(obj["id"])
            if path == "/api/decline":
                return 200, {"declined": client.decline_request(obj["id"])}
            if path == "/api/block":
                return 200, client.block(obj["target"])
            if path == "/api/unblock":
                return 200, client.unblock(obj["target"])
            if path == "/api/remove":
                return 200, client.remove_contact(obj["contact"])
            if path == "/api/rename":
                return 200, client.rename_contact(obj["contact"],
                                                  obj["label"])
            if path == "/api/prefer":
                return 200, client.set_preferred_address(
                    obj["contact"], obj["address"],
                    strict=bool(obj.get("strict", False)))
            if path == "/api/read":
                client.store.mark_read(obj["id"])
                return 200, {"read": True}
            if path == "/api/thread/read":
                return 200, client.mark_thread_read(obj["peer"])
            if path == "/api/settings":
                return 200, client.update_settings(
                    name=obj.get("name"), addresses=obj.get("addresses"),
                    bind=obj.get("bind"), port=obj.get("port"),
                    flush_interval_secs=obj.get("flush_interval_secs"))
            if path == "/api/delete":
                if obj.get("confirm") is not True:
                    return 400, {"error": "confirm=true required"}
                client.delete_account()
                self._client = None
                return 200, {"deleted": True}
            return 404, {"error": "not found"}
        except RelayError as exc:
            return 400, {"error": str(exc)}
        except (KeyError, TypeError, ValueError) as exc:
            return 400, {"error": f"bad request: {exc}"}

    # ------------------------------------------------------------------
    # HTTP plumbing
    # ------------------------------------------------------------------
    def make_handler(self):
        daemon = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # keep stdout/stderr clean
                pass

            def setup(self):
                super().setup()
                # A stuck or slow peer must not hold a handler thread
                # forever.
                self.connection.settimeout(30)

            def _owner_ok(self) -> bool:
                """CSRF guard for the owner API: loopback alone is not
                enough — a web page can POST to loopback. Our own page
                sends a custom header, which cross-origin "simple
                requests" cannot set (it forces a CORS preflight, which
                this server never grants)."""
                return self.headers.get("X-Relay-Owner") == "1"

            def _send(self, status, body):
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_html(self, html: str):
                raw = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _is_loopback(self) -> bool:
                return self.client_address[0] in ("127.0.0.1", "::1")

            def do_GET(self):
                from urllib.parse import urlparse, parse_qs
                parsed = urlparse(self.path)
                if parsed.path == "/health":
                    self._send(200, {"ok": True, "v": PROTOCOL_VERSION})
                elif parsed.path == "/" and self._is_loopback():
                    from .webui import PAGE_HTML
                    self._send_html(PAGE_HTML)
                elif parsed.path.startswith("/api/") and self._is_loopback() \
                        and self._owner_ok():
                    status, body = daemon.handle_api(
                        "GET", parsed.path, parse_qs(parsed.query), {})
                    self._send(status, body)
                else:
                    self._send(404, {"error": "not found"})

            def _drain_briefly(self):
                """Half-close and briefly drain after answering a
                streamed request whose body may be partly unread:
                closing a socket with unread bytes makes the kernel
                RST the connection, which can eat the response before
                the sender reads it."""
                try:
                    self.connection.shutdown(socket.SHUT_WR)
                    self.connection.settimeout(0.3)
                    while self.connection.recv(65536):
                        pass
                except OSError:
                    pass

            def do_POST(self):
                if self.path == "/v1/blob":
                    # Raw streamed body (§5.5) — handled before the
                    # JSON path, which would cap it at 1 MB. The
                    # connection closes afterwards: on a refusal the
                    # body may be deliberately unread.
                    status, body = daemon.handle_blob_stream(
                        self.headers, self.rfile,
                        self.client_address[0])
                    self._send(status, body)
                    self.close_connection = True
                    self._drain_briefly()
                    return
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    if length <= 0 or length > 1_000_000:
                        self._send(400, {"error": "bad length"})
                        return
                    obj = json.loads(self.rfile.read(length))
                except Exception:
                    self._send(400, {"error": "bad json"})
                    return
                if self.path == "/v1/contact-request":
                    status, body = daemon.handle_contact_request(
                        obj, self.client_address[0])
                elif self.path == "/v1/contact-accept":
                    status, body = daemon.handle_contact_accept(
                        obj, self.client_address[0])
                elif self.path == "/v1/blob-check":
                    status, body = daemon.handle_blob_check(
                        obj, self.client_address[0])
                elif self.path == "/v1/prekey-fetch":
                    status, body = daemon.handle_prekey_fetch(
                        obj, self.client_address[0])
                elif self.path == "/v1/message":
                    status, body = daemon.handle_message(
                        obj, self.client_address[0])
                elif self.path.startswith("/api/") and self._is_loopback() \
                        and self._owner_ok():
                    status, body = daemon.handle_api(
                        "POST", self.path, {}, obj)
                else:
                    status, body = 404, {"error": "not found"}
                self._send(status, body)

        return Handler

    def start(self):
        self._server = ThreadingHTTPServer((self.host, self.port),
                                           self.make_handler())
        self.port = self._server.server_address[1]  # resolves port 0
        thread = threading.Thread(target=self._flush_loop, daemon=True)
        thread.start()
        if not isinstance(self.discovery, NullDiscovery):
            threading.Thread(target=self._discovery_loop,
                             daemon=True).start()
        return self._server

    def serve_forever(self):
        server = self.start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self):
        self._stop.set()
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        self.store.close()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hermes-relay-daemon")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args(argv)
    home = Path(os.environ.get("HERMES_RELAY_HOME",
                               Path.home() / ".hermes-relay"))
    daemon = RelayDaemon(home, host=args.host, port=args.port)
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
