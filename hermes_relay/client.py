"""High-level client API — the one core every interface uses.

CLI, MCP server, and the Hermes plugin are thin shells over RelayClient.
All cryptography, contact state, and delivery logic lives here and in
:mod:`hermes_relay.protocol` / :mod:`hermes_relay.daemon`.
"""

from __future__ import annotations

import json
import logging
import mimetypes
import shutil
import time
import uuid
from pathlib import Path

import nacl.secret
import nacl.utils

from .blobs import BlobCorrupt, BlobError, BlobStore
from .crypto import b64d, b64e, fingerprint_of, new_identity
from .discovery import (card_relay_id, default_backend, identity_relay_id,
                        is_relay_id, normalize_relay_id, resolve_card)
from .identity import (DBFILE, KEYFILE, addresses_of, data_home,
                       load_identity_at, load_keyfile_at, save_identity_at,
                       update_keyfile_at)
from .protocol import (build_blob_ticket, build_contact_accept,
                       build_contact_request, build_message_envelope,
                       build_prekey_fetch, card_addresses,
                       delivery_addresses, make_invite, parse_invite,
                       verify_prekey_bundle, verify_receipt)
from .store import Store
from .transport import deliver_blob, send_first


log = logging.getLogger(__name__)


class RelayError(Exception):
    pass


# Body shown for an incoming message whose inner payload cannot be
# decrypted/opened locally (e.g. the serving Python env is missing
# the post-quantum backend, so identity.decrypt_from raises). The
# read path must NEVER render this as a silently empty bubble —
# that hid the Dec 15–18 2026 Windows outage for three days.
# Wording mirrors hermes_relay/webui.py.
UNDECRYPTABLE_BODY = "(undecryptable message)"


# Attachment caps (docs/PROTOCOL.md §5.5). Defaults are generous —
# files can be big — and both are account settings
# (max_attachment_mb / max_message_attachments_mb) so a user on a
# small disk can lower them. Enforcement is pre-transfer on the
# sender and mid-stream on the receiver.
DEFAULT_MAX_ATTACHMENT_MB = 500
DEFAULT_MAX_MESSAGE_ATTACHMENTS_MB = 1024
MAX_ATTACHMENTS_PER_MESSAGE = 100


def normalize_notify_target(raw) -> dict | None:
    """Validate + normalize one notify target. Returns None when the
    value can't be a target. A target is either the open local Hermes
    session ({"type": "local"}) or a messaging chat
    ({"type": "chat", "platform": ..., "chat_id": ... (optional),
    "user_id": ... (optional)}). A chat target without a chat_id means
    "the platform's home channel", resolved at send time."""
    if not isinstance(raw, dict):
        return None
    ttype = str(raw.get("type") or "").strip().lower()
    if ttype == "local":
        return {"type": "local"}
    if ttype == "chat":
        platform = str(raw.get("platform") or "").strip().lower()
        if not platform:
            return None
        target = {"type": "chat", "platform": platform}
        chat_id = str(raw.get("chat_id") or "").strip()
        user_id = str(raw.get("user_id") or "").strip()
        if chat_id:
            target["chat_id"] = chat_id
        if user_id:
            target["user_id"] = user_id
        return target
    return None


def derive_notify_targets(keyfile: dict) -> list:
    """The effective notify targets for a keyfile: the stored
    ``notify_targets`` list when present, else derived from the legacy
    single-origin fields (notify_platform/chat_id/user_id). An absent
    or empty list means the default: the local session only."""
    stored = keyfile.get("notify_targets")
    if isinstance(stored, list):
        out = [t for t in (normalize_notify_target(x) for x in stored)
               if t is not None]
        return out or [{"type": "local"}]
    platform = (keyfile.get("notify_platform") or "").strip()
    if platform:
        target = {"type": "chat", "platform": platform}
        chat_id = (keyfile.get("notify_chat_id") or "").strip()
        user_id = (keyfile.get("notify_user_id") or "").strip()
        if chat_id:
            target["chat_id"] = chat_id
        if user_id:
            target["user_id"] = user_id
        return [target]
    return [{"type": "local"}]


def parse_notify_target_spec(spec: str) -> dict:
    """Parse a CLI notify-target spec: ``local``,
    ``PLATFORM`` (home channel), ``PLATFORM:CHAT_ID`` or
    ``PLATFORM:CHAT_ID:USER_ID``."""
    text = (spec or "").strip()
    if text.lower() == "local":
        return {"type": "local"}
    parts = text.split(":")
    platform = parts[0].strip().lower()
    if not platform or len(parts) > 3:
        raise RelayError(f"invalid notify target: {spec!r} (want "
                         "local | PLATFORM | PLATFORM:CHAT_ID"
                         "[:USER_ID])")
    target = {"type": "chat", "platform": platform}
    if len(parts) >= 2 and parts[1].strip():
        target["chat_id"] = parts[1].strip()
    if len(parts) == 3 and parts[2].strip():
        target["user_id"] = parts[2].strip()
    return target


def _sanitize_group_block(raw) -> dict | None:
    """Validate a group block off the wire (docs/GROUPS.md). The
    payload is signed, but a buggy or hostile accepted contact can
    still put anything in it — wrong types here must degrade to
    "not a group message", never break a view or the store.
    Returns {"id", "name", "members"} or None."""
    if not isinstance(raw, dict):
        return None
    group_id = raw.get("id")
    if not isinstance(group_id, str) or not (1 <= len(group_id) <= 64):
        return None
    name = raw.get("name")
    if name is not None and not isinstance(name, str):
        return None
    members = raw.get("members")
    if not isinstance(members, list) or len(members) > 256:
        return None
    clean = [m for m in members
             if isinstance(m, str) and 1 <= len(m) <= 256]
    return {"id": group_id, "name": (name or "")[:200],
            "members": clean}


def _looks_like_address(text: str) -> bool:
    """Loose host:port shape check for the paste-box add (the transport
    stays the judge of reachability; this only routes the input)."""
    if not text or len(text) > 255 or any(c.isspace() for c in text):
        return False
    host, sep, port = text.rpartition(":")
    return bool(sep and host and port.isdigit()
                and 0 < int(port) < 65536)


class RelayClient:
    def __init__(self, home=None, discovery=None):
        self.home = Path(home) if home else data_home()
        self.keyfile = load_keyfile_at(self.home)
        self._keyfile_mtime = self._stat_keyfile()
        self.identity = load_identity_at(self.home)
        self.store = Store(self.home / DBFILE)
        self.blobs = BlobStore(self.home)
        self._local_box = nacl.secret.SecretBox(b64d(self.keyfile["local_key"]))
        # Migrate any pre-fix plaintext queued intros to encrypted form.
        self.store.encrypt_legacy_pending_intros(self._local_box)
        # Discovery backend for add-by-ID. Constructing the default
        # (Mainline DHT) does no I/O; tests inject FakeDHT/NullDiscovery.
        # The keyfile's discovery=off setting is honored here too, not
        # just in the daemon (Codex review catch).
        if discovery is not None:
            self.discovery = discovery
        elif self.keyfile.get("discovery", "on") == "off":
            from .discovery import NullDiscovery
            self.discovery = NullDiscovery()
        else:
            self.discovery = default_backend()

    @property
    def relay_id(self) -> str:
        """Our shareable Relay ID — the forward-facing way to be added.
        IPs stay under the hood; this is what you hand out."""
        return identity_relay_id(self.identity)

    def media_signing_key(self) -> bytes:
        """Key for the plugin API's short-lived signed media URLs,
        derived from this account's signing seed via HKDF with a
        dedicated label. The seed itself never leaves the keyfile;
        the derived key can do nothing but sign/verify media URLs
        (see hermes_plugin/dashboard/plugin_api.py)."""
        cached = getattr(self, "_media_signing_key", None)
        if cached is None:
            from .crypto import _hkdf_sha256
            cached = _hkdf_sha256(bytes(self.identity.sign_key),
                                  info=b"hermes-relay/media-url/v1")
            self._media_signing_key = cached
        return cached

    @property
    def my_addresses(self) -> list:
        """Our advertised candidate addresses, in the order WE chose.
        Only these ever go into an invite."""
        return addresses_of(self.keyfile)

    # ------------------------------------------------------------------
    # account
    # ------------------------------------------------------------------
    @classmethod
    def create(cls, home=None, *, name: str, addresses=None,
               port: int = 8799, bind: str = "127.0.0.1") -> "RelayClient":
        home = Path(home) if home else data_home()
        if (home / KEYFILE).exists():
            raise RelayError(f"account already exists at {home}")
        identity = new_identity(name)
        addrs = [a for a in (addresses or []) if a]
        if not addrs:
            addrs = [f"127.0.0.1:{port}"]
        save_identity_at(home, identity, addresses=addrs, port=port,
                         bind=bind)
        return cls(home)

    def account_info(self) -> dict:
        from . import pq
        return {
            "name": self.identity.name,
            "relay_id": self.relay_id,
            "fingerprint": self.identity.fingerprint,
            "sign_pub": self.identity.sign_pub_b64,
            "box_pub": self.identity.box_pub_b64,
            "mlkem_pub": self.identity.mlkem_pub_b64,
            "mldsa_pub": self.identity.mldsa_pub_b64,
            "pq_backend": pq.BACKEND,
            "address": self.my_addresses[0] if self.my_addresses else "",
            "addresses": self.my_addresses,
            "bind": self.keyfile.get("bind", "127.0.0.1"),
            "port": self.keyfile.get("port", 8799),
            "home": str(self.home),
            "contacts": len(self.store.list_contacts()),
            "pending_in": len(self.store.list_requests()),
            "blocked": len(self.store.list_blocked()),
            "unread": len(self.store.inbox(limit=10000)),
        }

    def invite_token(self) -> str:
        return make_invite(self.identity, self.my_addresses)

    # ------------------------------------------------------------------
    # settings — one surface, exposed identically via CLI, MCP, the
    # Hermes plugin, and the page UI. The keyfile is the source of truth.
    # ------------------------------------------------------------------
    def _stat_keyfile(self):
        try:
            return (self.home / KEYFILE).stat().st_mtime
        except OSError:
            return None

    def _refresh_keyfile(self) -> None:
        """Re-read the keyfile when another surface rewrote it.

        Long-lived clients — the Hermes plugin's cached client above
        all — otherwise serve the settings snapshotted when they
        were constructed: the notify watcher kept using the target
        list from gateway start, so settings edits only took effect
        on a gateway restart (found live 2026-12-12). The keyfile on
        disk is the source of truth; an mtime check per settings
        read is cheap and keeps every surface honest."""
        mtime = self._stat_keyfile()
        if mtime is None or mtime == self._keyfile_mtime:
            return
        try:
            fresh = load_keyfile_at(self.home)
        except Exception:
            return
        self._keyfile_mtime = mtime
        if fresh.get("local_key") != self.keyfile.get("local_key"):
            self._local_box = nacl.secret.SecretBox(
                b64d(fresh["local_key"]))
        self.keyfile = fresh

    def get_settings(self) -> dict:
        self._refresh_keyfile()
        targets = derive_notify_targets(self.keyfile)
        first_chat = next((t for t in targets if t["type"] == "chat"),
                          None)
        return {
            "name": self.identity.name,
            "relay_id": self.relay_id,
            "addresses": self.my_addresses,
            "bind": self.keyfile.get("bind", "127.0.0.1"),
            "port": self.keyfile.get("port", 8799),
            "flush_interval_secs": self.keyfile.get("flush_interval_secs", 20),
            "discovery": self.keyfile.get("discovery", "on"),
            "discovery_interval_secs": self.keyfile.get(
                "discovery_interval_secs", 600),
            "notify": self.keyfile.get("notify", "on"),
            "notify_poll_secs": self.keyfile.get("notify_poll_secs", 30),
            "max_attachment_mb": int(self.keyfile.get(
                "max_attachment_mb", DEFAULT_MAX_ATTACHMENT_MB)),
            "max_message_attachments_mb": int(self.keyfile.get(
                "max_message_attachments_mb",
                DEFAULT_MAX_MESSAGE_ATTACHMENTS_MB)),
            # The effective target list is the real setting; the legacy
            # single-origin fields mirror its first chat target so
            # older readers keep making sense.
            "notify_targets": targets,
            "notify_platform": first_chat["platform"] if first_chat
                               else "",
            "notify_chat_id": first_chat.get("chat_id", "") if first_chat
                              else "",
            "notify_user_id": first_chat.get("user_id", "") if first_chat
                              else "",
            "home": str(self.home),
        }

    def max_attachment_bytes(self) -> int:
        return int(self.keyfile.get("max_attachment_mb",
                                    DEFAULT_MAX_ATTACHMENT_MB)) \
            * 1024 * 1024

    def max_message_attachments_bytes(self) -> int:
        return int(self.keyfile.get(
            "max_message_attachments_mb",
            DEFAULT_MAX_MESSAGE_ATTACHMENTS_MB)) * 1024 * 1024

    def update_settings(self, *, name=None, addresses=None, bind=None,
                        port=None, flush_interval_secs=None, discovery=None,
                        discovery_interval_secs=None, notify=None,
                        notify_poll_secs=None, notify_platform=None,
                        notify_chat_id=None, notify_user_id=None,
                        notify_targets=None, max_attachment_mb=None,
                        max_message_attachments_mb=None) -> dict:
        fields = {}
        if name is not None:
            fields["name"] = name
        if addresses is not None:
            addrs = [a.strip() for a in addresses if a and a.strip()]
            if not addrs:
                raise RelayError("at least one advertised address is required")
            fields["addresses"] = addrs
        if bind is not None:
            fields["bind"] = bind
        if port is not None:
            fields["port"] = int(port)
        if flush_interval_secs is not None:
            fields["flush_interval_secs"] = max(5, int(flush_interval_secs))
        if discovery is not None:
            if discovery not in ("on", "off"):
                raise RelayError("discovery must be 'on' or 'off'")
            fields["discovery"] = discovery
        if discovery_interval_secs is not None:
            fields["discovery_interval_secs"] = max(
                60, int(discovery_interval_secs))
        if notify is not None:
            if notify not in ("on", "off"):
                raise RelayError("notify must be 'on' or 'off'")
            fields["notify"] = notify
        if notify_poll_secs is not None:
            fields["notify_poll_secs"] = max(10, int(notify_poll_secs))
        if max_attachment_mb is not None:
            if int(max_attachment_mb) < 1:
                raise RelayError("max_attachment_mb must be at least 1")
            fields["max_attachment_mb"] = int(max_attachment_mb)
        if max_message_attachments_mb is not None:
            if int(max_message_attachments_mb) < 1:
                raise RelayError(
                    "max_message_attachments_mb must be at least 1")
            fields["max_message_attachments_mb"] = int(
                max_message_attachments_mb)
        if notify_platform is not None:
            fields["notify_platform"] = str(notify_platform).strip()
        if notify_chat_id is not None:
            fields["notify_chat_id"] = str(notify_chat_id).strip()
        if notify_user_id is not None:
            fields["notify_user_id"] = str(notify_user_id).strip()
        if notify_targets is not None:
            if not isinstance(notify_targets, (list, tuple)):
                raise RelayError("notify_targets must be a list")
            normalized = []
            for raw in notify_targets:
                target = normalize_notify_target(raw)
                if target is None:
                    raise RelayError(
                        f"invalid notify target: {raw!r} (want "
                        '{"type": "local"} or {"type": "chat", '
                        '"platform": ..., "chat_id": ...})')
                normalized.append(target)
            # An explicit [] stores as-is; get_settings reports the
            # effective default ([local]) for it.
            fields["notify_targets"] = normalized
        elif any(v is not None for v in
                 (notify_platform, notify_chat_id, notify_user_id)):
            # Legacy single-origin fields were touched: clear any
            # stored target list so derivation from them takes over.
            fields["notify_targets"] = None
        if fields:
            self.keyfile = update_keyfile_at(self.home, **fields)
            self._keyfile_mtime = self._stat_keyfile()
            if name is not None:
                self.identity.name = name
        return self.get_settings()

    def set_invite_addresses(self, addresses) -> dict:
        """Choose exactly which of our addresses go into our invite, and
        in what order. Nothing is advertised that the user didn't pick."""
        addrs = [a.strip() for a in (addresses or []) if a and a.strip()]
        if not addrs:
            raise RelayError("invite must advertise at least one address")
        self.keyfile = update_keyfile_at(self.home, addresses=addrs)
        self._keyfile_mtime = self._stat_keyfile()
        return {"addresses": self.my_addresses,
                "invite": self.invite_token()}

    def delete_account(self) -> None:
        """Wipe keys, messages, contacts — everything. Irreversible."""
        self.store.close()
        shutil.rmtree(self.home, ignore_errors=True)

    # ------------------------------------------------------------------
    # contacts
    # ------------------------------------------------------------------
    def list_contacts(self, status=None, search=None):
        return self.store.list_contacts(status=status, search=search)

    def list_blocked(self):
        return self.store.list_blocked()

    def resolve(self, query: str) -> dict:
        contact = self.store.resolve_contact(query)
        if not contact:
            raise RelayError(f"no contact matches {query!r}")
        return contact

    def add_contact(self, invite_token: str, intro: str | None = None) -> dict:
        """Send a contact request to an invite holder (creates pending_out)."""
        return self._add_from_card(parse_invite(invite_token), intro,
                                   via="invite")

    def add_contact_by_id(self, relay_id: str,
                          intro: str | None = None) -> dict:
        """Add someone by Relay ID only — no IP changes hands.

        Resolves the ID through DHT discovery to a dual-signed endpoint
        record, verifies it against the ID, and then runs the ordinary
        §5.1 contact-request flow to the record's addresses. If
        discovery can't resolve right now (DHT unreachable, record not
        yet published), the intent is queued as a pending lookup and the
        daemon retries it like store-and-forward — the invite flow
        remains the fallback that always works."""
        try:
            relay_id = normalize_relay_id(relay_id)
        except ValueError as exc:
            raise RelayError(f"invalid relay id: {exc}") from exc
        if relay_id == self.relay_id:
            raise RelayError("that's your own relay id")
        card = resolve_card(self.discovery, relay_id)
        if card is None:
            # The queued intro is message text: store it encrypted under
            # the local data key (audit 2026-12-12 — it was plaintext in
            # relay.db). Prefix marks the format; the daemon decrypts on
            # retry, owner-facing listings decrypt for display.
            stored_intro = ("enc1:" + self._encrypt_local(intro)) \
                if intro else None
            self.store.add_pending_lookup("relay_id", relay_id, stored_intro)
            return {"relay_id": relay_id, "status": "pending_resolution",
                    "request_sent": False, "queued": True,
                    "note": "could not resolve this relay id yet — "
                            "queued; your daemon will retry. The invite "
                            "flow still works in the meantime."}
        result = self._add_from_card(card, intro, via="dht")
        result["relay_id"] = relay_id
        return result

    def add_by_address(self, address: str,
                       intro: str | None = None) -> dict:
        """Add by a bare host:port. We know no keys yet, so the request
        goes out unsigned-recipient (no intro — it can't be encrypted
        without their card) and the intent is recorded as a pending
        lookup; when their signed accept comes back, the daemon matches
        it to this lookup and completes the contact with their real
        card. Prefer Relay IDs or invites when you have them."""
        address = (address or "").strip()
        if not _looks_like_address(address):
            raise RelayError(f"not a valid address: {address!r}")
        self.store.add_pending_lookup("address", address, None)
        request = build_contact_request(
            self.identity, self.my_addresses, {}, None)
        status, _ = send_first([address], "/v1/contact-request", request)
        return {"address": address, "status": "pending_resolution",
                "request_sent": status is not None, "queued": True,
                "via": "address",
                "note": "request sent to the address; the contact "
                        "completes when they accept (their accept "
                        "carries their keys)"}

    def add_contact_any(self, text: str, intro: str | None = None) -> dict:
        """The paste-box add: auto-detect invite token vs Relay ID vs
        raw host:port and route accordingly."""
        token = (text or "").strip()
        if token.startswith("hr1_"):
            return self.add_contact(token, intro=intro)
        if is_relay_id(token):
            return self.add_contact_by_id(token, intro=intro)
        if _looks_like_address(token):
            return self.add_by_address(token, intro=intro)
        raise RelayError(
            "unrecognized — paste an invite token (hr1_…), a Relay ID "
            "(hr_…), or a host:port address")

    def pending_lookups(self):
        rows = self.store.list_pending_lookups()
        for row in rows:
            intro = row.get("intro")
            if intro and intro.startswith("enc1:"):
                try:
                    row["intro"] = self._decrypt_local(intro[5:])
                except Exception:
                    row["intro"] = None  # undecryptable: never show ct
        return rows

    def cancel_lookup(self, target: str) -> bool:
        """Cancel a queued add-by-ID / add-by-address intent."""
        removed = False
        for row in self.store.list_pending_lookups():
            candidate = row["target"]
            if row["kind"] == "relay_id":
                try:
                    candidate = normalize_relay_id(candidate)
                    wanted = normalize_relay_id(target)
                except ValueError:
                    continue
                if candidate == wanted:
                    removed |= self.store.delete_pending_lookup(row["id"])
            elif candidate == target:
                removed |= self.store.delete_pending_lookup(row["id"])
        return removed

    def _add_from_card(self, card: dict, intro: str | None,
                       via: str = "invite") -> dict:
        """The shared add flow once a verified peer card is in hand
        (from an invite, or from a verified DHT endpoint record)."""
        sign_pub = card["sign_pub"]
        if sign_pub == self.identity.sign_pub_b64:
            raise RelayError("that's your own invite")
        if self.store.is_blocked(sign_pub):
            raise RelayError(
                "you have blocked this key — unblock it before re-adding")
        existing = self.store.get_contact(sign_pub)
        if existing and existing["status"] == "accepted":
            return {**existing, "request_sent": False,
                    "request_queued": False,
                    "note": "already contacts"}
        self.store.upsert_contact(
            sign_pub=sign_pub, box_pub=card["box_pub"],
            mlkem_pub=card.get("mlkem_pub", ""),
            mldsa_pub=card.get("mldsa_pub", ""),
            name=card.get("name", ""), addresses=card_addresses(card),
            status="pending_out")
        sent = False
        queued = False
        targets = card_addresses(card)
        if targets:
            request = build_contact_request(
                self.identity, self.my_addresses, card, intro)
            status, _ = send_first(targets, "/v1/contact-request", request)
            sent = status is not None
            if sent:
                self.store.clear_pending_request(sign_pub)
            else:
                self.store.add_pending_request(sign_pub, request)
                queued = True
        contact = self.store.get_contact(sign_pub)
        try:
            peer_relay_id = card_relay_id(card)
        except Exception:
            peer_relay_id = None
        return {**contact, "request_sent": sent,
                "request_queued": queued, "via": via,
                "relay_id": peer_relay_id,
                "fingerprint": fingerprint_of(
                    sign_pub, card["box_pub"], card.get("mlkem_pub", ""),
                    card.get("mldsa_pub", ""))}

    def resend_request(self, query: str) -> dict:
        contact = self.resolve(query)
        if contact["status"] != "pending_out":
            raise RelayError("contact is not pending_out")
        request = build_contact_request(
            self.identity, self.my_addresses, contact, None)
        status, _ = send_first(delivery_addresses(contact),
                               "/v1/contact-request", request)
        queued = status is None
        if queued:
            self.store.add_pending_request(contact["sign_pub"], request)
        else:
            self.store.clear_pending_request(contact["sign_pub"])
        return {**contact, "request_sent": status is not None,
                "request_queued": queued}

    # -- pending-in requests ---------------------------------------------
    def list_requests(self):
        out = []
        for req in self.store.list_requests():
            item = dict(req)
            item["intro"] = None
            if req.get("intro_ct"):
                try:
                    blob = json.loads(req["intro_ct"])
                    raw = self.identity.decrypt_from(req["box_pub"], blob)
                    packet = json.loads(raw)
                    # The intro packet is dual-signed by the requester —
                    # verify it (and that it's from the request's key)
                    # before showing the text as theirs.
                    from .crypto import verify_dual
                    if packet.get("from") == req["sign_pub"] and \
                            verify_dual(req["sign_pub"],
                                        req.get("mldsa_pub", ""), packet,
                                        packet.get("sig", ""),
                                        packet.get("pq_sig", "")):
                        item["intro"] = packet.get("text")
                except Exception:
                    item["intro"] = None
            out.append(item)
        return out

    def accept_request(self, request_id: str) -> dict:
        req = self.store.get_request(request_id)
        if not req:
            raise RelayError(f"no pending request {request_id!r}")
        if self.store.is_blocked(req["sign_pub"]):
            raise RelayError("this key is blocked — unblock first")
        self.store.upsert_contact(
            sign_pub=req["sign_pub"], box_pub=req["box_pub"],
            mlkem_pub=req.get("mlkem_pub", ""),
            mldsa_pub=req.get("mldsa_pub", ""),
            name=req["name"], addresses=card_addresses(req),
            status="accepted")
        self.store.delete_request(req["id"])
        # Notify the requester; if they're offline the daemon retries.
        self.store.add_pending_accept(req["sign_pub"], req["address"])
        notified = self._notify_accept(req)
        return {**self.store.get_contact(req["sign_pub"]),
                "notified": notified}

    def _notify_accept(self, req: dict) -> bool:
        targets = card_addresses(req)
        if not targets:
            return False
        accept = build_contact_accept(self.identity, self.my_addresses)
        status, _ = send_first(targets, "/v1/contact-accept", accept)
        if status is not None:
            self.store.clear_pending_accept(req["sign_pub"])
            return True
        return False

    def decline_request(self, request_id: str) -> bool:
        """Decline is silent: the requester is never notified."""
        return self.store.delete_request(request_id)

    # -- address selection --------------------------------------------------
    def contact_info(self, query: str) -> dict:
        """Full detail for one contact, including all known addresses and
        the user's delivery selection (preferred / pinned)."""
        return self.resolve(query)

    def set_preferred_address(self, query: str, address: str,
                              strict: bool = False) -> dict:
        """Make *address* the first tried for this contact. With
        strict=True the address is pinned: no fallback to the others."""
        contact = self.resolve(query)
        updated = self.store.set_preferred_address(
            contact["sign_pub"], address, strict=strict)
        if not updated:
            raise RelayError("contact not found")
        return updated

    # -- rename / remove / block ------------------------------------------
    def rename_contact(self, query: str, label: str) -> dict:
        contact = self.resolve(query)
        self.store.rename_contact(contact["sign_pub"], label)
        return self.store.get_contact(contact["sign_pub"])

    def remove_contact(self, query: str) -> dict:
        contact = self.resolve(query)
        self.store.remove_contact(contact["sign_pub"])
        return contact

    def block(self, target: str) -> dict:
        """Block by contact query, pending-request id, or invite token.

        Severs the relationship and silently drops everything from that key
        from now on. Local-only: the other side is never told.
        """
        sign_pub, name, label = None, "", ""
        # invite token?
        if target.strip().startswith("hr1_") or len(target.strip()) > 80:
            try:
                card = parse_invite(target)
                sign_pub, name = card["sign_pub"], card.get("name", "")
            except ValueError:
                pass
        if sign_pub is None:
            req = self.store.get_request(target)
            if req:
                sign_pub, name = req["sign_pub"], req["name"]
        if sign_pub is None and is_relay_id(target.strip()):
            card = resolve_card(self.discovery, target.strip())
            if card:
                sign_pub, name = card["sign_pub"], card.get("name", "")
        if sign_pub is None:
            contact = self.store.resolve_contact(target)
            if contact:
                sign_pub = contact["sign_pub"]
                name, label = contact["name"], contact["label"]
        if sign_pub is None:
            # last resort: treat the target as a raw sign_pub
            try:
                b64d(target)
                sign_pub = target
            except Exception:
                raise RelayError(f"cannot identify who to block: {target!r}")
        self.store.block(sign_pub, name=name, label=label)
        return {"sign_pub": sign_pub, "name": name, "blocked": True}

    def unblock(self, target: str) -> dict:
        """Remove a block. Does NOT restore the contact — a fresh
        invite/accept round is required before messages flow again."""
        for entry in self.store.list_blocked():
            if target in (entry["sign_pub"], entry["name"], entry["label"]) \
                    or entry["sign_pub"].startswith(target):
                self.store.unblock(entry["sign_pub"])
                return {"sign_pub": entry["sign_pub"], "unblocked": True}
        raise RelayError(f"no blocked entry matches {target!r}")

    # ------------------------------------------------------------------
    # messaging
    # ------------------------------------------------------------------
    def _encrypt_local(self, body: str) -> str:
        return b64e(self._local_box.encrypt(body.encode("utf-8")))

    def _decrypt_local(self, local_ct: str) -> str:
        return self._local_box.decrypt(b64d(local_ct)).decode("utf-8")

    def _decrypt_in(self, msg: dict) -> str | None:
        inner = self._open_in(msg)
        return inner.get("body") if inner else None

    def _open_in(self, msg: dict) -> dict | None:
        """Decrypt a received message's inner payload (body +
        attachment manifest). The daemon already dual-verified the
        payload at ingress; this is the local read path."""
        # v2 incoming rows (docs/PREKEYS.md step 5): the daemon opened
        # the envelope at ingress — consuming the OPK in the process —
        # and stored the verified inner payload re-encrypted under the
        # local data key in local_ct, because the wire ciphertext can
        # never be opened again once its OPK is gone. Prefer that
        # copy; ANY failure falls through to the v1 wire path below
        # (v1 rows have local_ct NULL, so they are unaffected).
        if msg.get("direction") == "in" and msg.get("local_ct"):
            try:
                packet = json.loads(self._decrypt_local(msg["local_ct"]))
                if isinstance(packet, dict) and "body" in packet:
                    return packet
            except Exception:
                pass
        if not msg.get("wire_ct") or not msg.get("peer_box"):
            return None
        try:
            blob = json.loads(msg["wire_ct"])
            raw = self.identity.decrypt_from(msg["peer_box"], blob)
            packet = json.loads(raw)
            return packet["payload"]
        except Exception as exc:
            # Never swallow this silently: a missing PQ backend in the
            # serving env makes EVERY incoming message fail here, and a
            # silent None reads as an empty bubble in every UI.
            log.warning(
                "relay: could not decrypt incoming message %s (%s: %s)",
                msg.get("id"), type(exc).__name__, exc)
            return None

    # -- attachments ---------------------------------------------------
    def _prepare_attachment(self, path, contact: dict,
                            my_card: dict) -> tuple[dict, dict]:
        """Encrypt one local file into our blob store and build its
        metadata twice over: the wire copy (data key hybrid-wrapped
        to the recipient) for the envelope, and the local copy (same
        key wrapped to ourselves) for our own thread view / export.
        Returns (wire_meta, local_meta)."""
        src = Path(path)
        data_key = nacl.utils.random(32)
        blob_id, size, sha, ct_size = self.blobs.put_encrypted_file(
            src, data_key)
        base = {
            "id": uuid.uuid4().hex,
            "name": src.name,
            "mime": mimetypes.guess_type(str(src))[0]
                    or "application/octet-stream",
            "size": size,
            "sha256": sha,
            "blob": blob_id,
            "ct_size": ct_size,
        }
        wire = {**base,
                "key": self.identity.encrypt_for(contact, data_key)}
        local = {**base,
                 "key": self.identity.encrypt_for(my_card, data_key)}
        return wire, local

    def _manifest(self, msg: dict, inner: dict | None = None) -> list:
        """A message's attachment metadata list. Outgoing: the local
        manifest stored with the message. Incoming: read out of the
        decrypted envelope payload."""
        if msg["direction"] == "out":
            try:
                return json.loads(msg.get("attachments") or "[]")
            except Exception:
                return []
        if inner is None:
            inner = self._open_in(msg)
        atts = (inner or {}).get("attachments")
        return atts if isinstance(atts, list) else []

    def _public_attachments(self, msg: dict,
                            inner: dict | None = None) -> list:
        """Attachment metadata as interfaces show it: name/mime/size/
        hash plus a state — "ready" when the ciphertext blob is in
        our store, "missing" when it never arrived (or was collected).
        Corruption is only provable at decrypt time; opening a corrupt
        attachment fails loudly (see decrypt_attachment_to)."""
        out = []
        for meta in self._manifest(msg, inner):
            if not isinstance(meta, dict):
                continue
            out.append({
                "id": meta.get("id"), "name": meta.get("name") or "file",
                "mime": meta.get("mime") or "application/octet-stream",
                "size": meta.get("size") or 0,
                "sha256": meta.get("sha256") or "",
                "state": "ready" if self.blobs.has(meta.get("blob", ""))
                         else "missing",
            })
        return out

    def _attachment_meta(self, msg: dict, att_id: str) -> dict:
        for meta in self._manifest(msg):
            if isinstance(meta, dict) and att_id in (
                    meta.get("id"), meta.get("blob"), meta.get("name")):
                return meta
        raise RelayError(f"message {msg['id'][:8]} has no attachment "
                         f"{att_id!r}")

    def decrypt_attachment_to(self, msg_id: str, att_id: str,
                              out_path) -> dict:
        """Decrypt one attachment to *out_path*, streaming, verifying
        the SHA-256 from the signed envelope. A mismatch (or a failed
        frame MAC) raises RelayError and leaves NO file behind — a
        corrupt attachment is marked by this failure, never silently
        handed over."""
        msg = self.store.get_message(msg_id)
        if not msg:
            raise RelayError(f"no message {msg_id!r}")
        meta = self._attachment_meta(msg, att_id)
        blob_id = meta.get("blob", "")
        if not self.blobs.has(blob_id):
            raise RelayError(
                f"attachment {meta.get('name')!r} has not arrived "
                "(its blob is not in the local store)")
        wrap = meta.get("key") or {}
        if msg["direction"] == "in":
            data_key = self.identity.decrypt_from(msg["peer_box"], wrap)
        else:
            data_key = self.identity.decrypt_from(
                self.identity.box_pub_b64, wrap)
        try:
            size, sha = self.blobs.decrypt_to(
                blob_id, data_key, out_path,
                expect_sha256=meta.get("sha256"))
        except (BlobCorrupt, BlobError) as exc:
            raise RelayError(str(exc)) from exc
        return {"name": meta.get("name"), "mime": meta.get("mime"),
                "size": size, "sha256": sha, "path": str(out_path)}

    def get_attachment(self, msg_id: str, att_id: str) -> tuple:
        """(name, mime, plaintext_bytes) for one attachment. For
        large files prefer decrypt_attachment_to (streaming)."""
        import tempfile
        fd, tmp = tempfile.mkstemp(dir=self.home, prefix=".att-")
        import os
        os.close(fd)
        try:
            info = self.decrypt_attachment_to(msg_id, att_id, tmp)
            return info["name"], info["mime"], Path(tmp).read_bytes()
        finally:
            try:
                Path(tmp).unlink()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # prekeys — forward secrecy (docs/PREKEYS.md, step 5)
    # ------------------------------------------------------------------
    def fetch_prekeys(self, contact_or_query) -> dict:
        """Fetch a contact's dual-signed prekey bundle and store it.

        Best-effort by contract: transport failures and unverifiable
        bundles report {"fetched": False} and change NO state — in
        particular a bundle that fails verification entire (either
        signature half, wrong sender, stale) is discarded whole and
        never pins the contact capable (the pin is one-way, so a bad
        bundle must not be able to set it). Only contact-resolution
        errors raise, as everywhere else in this client."""
        if isinstance(contact_or_query, dict) \
                and contact_or_query.get("sign_pub"):
            contact = self.store.get_contact(
                contact_or_query["sign_pub"]) or contact_or_query
        else:
            contact = self.resolve(contact_or_query)
        if contact.get("status") != "accepted":
            raise RelayError(
                f"{contact.get('display')} is not an accepted contact "
                f"yet (status: {contact.get('status')})")
        fetch = build_prekey_fetch(self.identity, self.my_addresses)
        try:
            code, resp = send_first(delivery_addresses(contact),
                                    "/v1/prekey-fetch", fetch)
        except Exception:
            return {"fetched": False, "opks": 0, "spk_id": None}
        bundle = resp.get("bundle") if isinstance(resp, dict) else None
        if code != 200 or not isinstance(bundle, dict):
            return {"fetched": False, "opks": 0, "spk_id": None}
        # Discard entire on any verification failure: partially
        # applying a bundle would let a tampered SPK or OPK set ride
        # on the good half's signatures.
        if not verify_prekey_bundle(bundle, contact):
            return {"fetched": False, "opks": 0, "spk_id": None}
        spk = bundle["spk"]
        opks = [{"id": o["id"], "x_pub": o["x_pub"],
                 "pq_pub": o["pq_pub"]} for o in bundle.get("opks") or []]
        self.store.save_peer_prekeys(
            contact["sign_pub"], spk_id=spk["id"],
            spk_x_pub=spk["x_pub"], spk_pq_pub=spk["pq_pub"],
            spk_expires_at=spk.get("expires"), opks=opks)
        # The bundle is the peer's own dual-signed announcement —
        # exactly the provenance the one-way capability pin requires.
        self.store.set_prekey_capable(contact["sign_pub"])
        return {"fetched": True, "opks": len(opks), "spk_id": spk["id"]}

    def _prekey_view(self, contact: dict, spk: dict):
        """Build the prekey view for one v2 envelope, spending one
        OPK atomically at build time (docs/PREKEYS.md: sender-side
        consumption happens when the envelope is BUILT, because
        store-and-forward retries resend the identical envelope and
        must never spend a second one). Returns (view, spk_only)."""
        opk_row = self.store.take_peer_opk(contact["sign_pub"])
        view = {"spk_id": spk["spk_id"], "spk_x_pub": spk["spk_x_pub"],
                "spk_pq_pub": spk["spk_pq_pub"],
                "opk": {"id": opk_row["opk_id"],
                        "x_pub": opk_row["opk_x_pub"],
                        "pq_pub": opk_row["opk_pq_pub"]}
                if opk_row else None}
        return view, opk_row is None

    @staticmethod
    def _v2_wire_json(envelope: dict) -> str:
        """The stored wire blob for a v2 outgoing message: every
        envelope field the identical-envelope resend needs, so the
        daemon's flush loop can rebuild the envelope byte-for-byte
        (same ephemeral key, same spent OPK) instead of re-encrypting
        — a re-encryption would spend a second OPK and, worse, the
        first envelope's OPK may already be consumed peer-side."""
        blob = {"kem_ct": envelope["kem_ct"], "ct": envelope["ct"],
                "eph_pub": envelope["eph_pub"],
                "spk_id": envelope["spk_id"]}
        if envelope.get("opk_id"):
            blob["opk_id"] = envelope["opk_id"]
        return json.dumps(blob)

    def _deliver_envelope(self, contact: dict, envelope: dict,
                          inner_id: str, prepared) -> bool:
        """Blobs first, then the envelope, then receipt verification
        — the delivery block shared by send() and the deferred
        prekey path, so both behave identically on the wire."""
        targets = delivery_addresses(contact)
        if not targets:
            return False
        blobs_ok = True
        for blob_id, ct_size in prepared:
            ticket = build_blob_ticket(self.identity, blob_id, ct_size)
            if deliver_blob(targets, ticket, self.blobs.path(blob_id),
                            ct_size) == "retry":
                blobs_ok = False
                break
        if not blobs_ok:
            return False
        code, resp = send_first(targets, "/v1/message", envelope)
        if code == 200 and resp and verify_receipt(
                resp.get("receipt") or {}, contact["sign_pub"],
                contact.get("mldsa_pub", ""), inner_id):
            self.store.set_out_status(
                inner_id, "delivered",
                receipt_sig=(resp["receipt"] or {}).get("sig"))
            return True
        return False

    def deliver_prekey_queued(self, contact_or_query) -> int:
        """Deliver queued messages that the v2 rules held back.

        Two populations (docs/PREKEYS.md "Sending" rule 4 + the
        re-encrypt-and-retry rule in "Rotation and expiry"):

        * Messages stored with wire_ct=None: send() refused to build
          any envelope (never v1) because no SPK was held. Now that a
          bundle may be fetchable, rebuild each from its local copy
          and deliver it as v2.
        * Messages whose stored v2 envelope names an OPK our current
          bundle view no longer knows (or a superseded SPK): the peer
          likely rotated/expired that OPK, so a verbatim resend would
          fail to open there. Refresh the bundle; if the peer's SPK
          actually changed, rebuild fresh (new OPK spend) and deliver.
          Otherwise the envelope is left for the daemon's generic
          identical-envelope resend.

        This path NEVER builds a v1 envelope. Returns how many
        messages were delivered."""
        if isinstance(contact_or_query, dict) \
                and contact_or_query.get("sign_pub"):
            contact = self.store.get_contact(
                contact_or_query["sign_pub"]) or contact_or_query
        else:
            contact = self.resolve(contact_or_query)
        if contact.get("status") != "accepted" \
                or not contact.get("prekey_capable"):
            return 0
        peer = contact["sign_pub"]
        delivered = 0
        for msg in self.store.queued_outbox():
            if msg["peer"] != peer:
                continue
            if not msg["wire_ct"]:
                # Rule 4 queue: fetch first if we still hold no SPK.
                if self.store.get_peer_spk(peer) is None:
                    self.fetch_prekeys(contact)
                if self.store.get_peer_spk(peer) is None:
                    continue
                if self._rebuild_and_deliver(msg, contact):
                    delivered += 1
                continue
            # Stale-envelope check: only a v2 blob can go stale.
            try:
                blob = json.loads(msg["wire_ct"])
            except Exception:
                continue
            if not isinstance(blob, dict) or "eph_pub" not in blob:
                continue  # v1 blob: the generic flush loop owns it
            stored = self.store.get_peer_spk(peer)
            stored_spk_id = stored["spk_id"] if stored else None
            known_opk_ids = {r["opk_id"] for r in
                             self.store.list_peer_prekeys(peer)
                             if r.get("opk_id")}
            opk_id = blob.get("opk_id")
            stale = (opk_id is not None and opk_id not in known_opk_ids) \
                or stored_spk_id != blob.get("spk_id")
            if not stale:
                continue
            self.fetch_prekeys(contact)
            refreshed = self.store.get_peer_spk(peer)
            if refreshed is None \
                    or refreshed["spk_id"] == blob.get("spk_id"):
                # No evidence the peer's keys actually changed — the
                # stored envelope may still open there; leave it for
                # the generic identical resend rather than spending
                # another OPK on a guess.
                continue
            if self._rebuild_and_deliver(msg, contact):
                delivered += 1
        return delivered

    def _rebuild_and_deliver(self, msg: dict, contact: dict) -> bool:
        """Rebuild a queued message's v2 envelope from its stored
        LOCAL copy (body + local attachment manifest + group row),
        replace the stored wire blob, and attempt delivery. The
        local manifest's data keys are wrapped to ourselves; the
        wire copy re-wraps the same keys to the recipient — blob
        ciphertext itself is never re-encrypted."""
        spk = self.store.get_peer_spk(contact["sign_pub"])
        if spk is None or not msg.get("local_ct"):
            return False
        try:
            body = self._decrypt_local(msg["local_ct"])
        except Exception:
            return False
        wire_metas, prepared = [], []
        try:
            local_metas = json.loads(msg.get("attachments") or "[]")
        except Exception:
            local_metas = []
        for meta in local_metas:
            if not isinstance(meta, dict):
                continue
            try:
                data_key = self.identity.decrypt_from(
                    self.identity.box_pub_b64, meta["key"])
            except Exception:
                continue
            wire_metas.append({**meta, "key": self.identity.encrypt_for(
                contact, data_key)})
            prepared.append((meta["blob"], meta["ct_size"]))
        group = None
        if msg.get("group_id"):
            row = self.store.get_group(msg["group_id"])
            if row is not None:
                group = {"id": row["id"], "name": row["name"],
                         "members": row["members"]}
            # A group row that is gone locally must not fail the
            # delivery: the copy goes as a plain 1:1 message.
        view, _spk_only = self._prekey_view(contact, spk)
        envelope, inner = build_message_envelope(
            self.identity, contact, body, msg_id=msg["id"],
            ts=msg["ts"], attachments=wire_metas or None, group=group,
            prekey=view)
        self.store.set_message_wire(msg["id"],
                                    self._v2_wire_json(envelope))
        return self._deliver_envelope(contact, envelope, inner["id"],
                                      prepared)

    def send(self, query: str, body: str, attachments=None,
             group: dict | None = None) -> dict:
        if not isinstance(body, str):
            raise RelayError("message text must be a string")
        contact = self.resolve(query)
        if contact["status"] != "accepted":
            raise RelayError(
                f"{contact['display']} is not an accepted contact yet "
                f"(status: {contact['status']})")
        wire_metas, local_metas, prepared = [], [], []
        if attachments:
            paths = [Path(p) for p in attachments]
            if len(paths) > MAX_ATTACHMENTS_PER_MESSAGE:
                raise RelayError(
                    f"too many attachments (max "
                    f"{MAX_ATTACHMENTS_PER_MESSAGE} per message)")
            # Caps are enforced BEFORE any encryption or transfer:
            # an oversize send fails here, not halfway up the wire.
            total = 0
            for src in paths:
                if not src.is_file():
                    raise RelayError(f"attachment not found: {src}")
                size = src.stat().st_size
                if size > self.max_attachment_bytes():
                    raise RelayError(
                        f"attachment {src.name!r} is "
                        f"{size // (1024 * 1024)} MB — over the "
                        f"per-file cap of "
                        f"{self.max_attachment_bytes() // (1024 * 1024)}"
                        " MB (setting: max_attachment_mb)")
                total += size
                if total > self.max_message_attachments_bytes():
                    cap_mb = self.max_message_attachments_bytes() \
                        // (1024 * 1024)
                    raise RelayError(
                        "attachments total over the per-message cap "
                        f"of {cap_mb} MB (setting: "
                        "max_message_attachments_mb)")
            my_card = self.identity.public_card(self.my_addresses)
            for src in paths:
                wire, local = self._prepare_attachment(
                    src, contact, my_card)
                wire_metas.append(wire)
                local_metas.append(local)
                prepared.append((wire["blob"], wire["ct_size"]))
        if not body.strip() and not wire_metas:
            raise RelayError("message needs text or an attachment")
        # Mode selection (docs/PREKEYS.md "Sending" rules 1–4):
        # non-capable contacts get v1 exactly as before; a capable
        # contact gets v2 — with an OPK when one is held, SPK-only
        # when the pool is drained — and when we hold no SPK for them
        # at all we fetch first and, if that fails, QUEUE rather than
        # ever downgrading them to static v1.
        prekey_view, spk_only, prekey_pending = None, False, False
        if contact.get("prekey_capable"):
            spk = self.store.get_peer_spk(contact["sign_pub"])
            if spk is None:
                self.fetch_prekeys(contact)
                spk = self.store.get_peer_spk(contact["sign_pub"])
            if spk is None:
                prekey_pending = True
            else:
                prekey_view, spk_only = self._prekey_view(contact, spk)
        targets = delivery_addresses(contact)
        if prekey_pending:
            # Rule 4: NO envelope is built and nothing goes on the
            # wire. The message is stored exactly like an
            # unreachable-peer queue entry but with wire_ct=None —
            # the marker deliver_prekey_queued (and the daemon flush)
            # uses to rebuild it as v2 once a bundle is held. Blobs
            # were still prepared above and are referenced below, so
            # the deferred delivery can place them then.
            msg_id, msg_ts = uuid.uuid4().hex, time.time()
            self.store.add_message(
                msg_id=msg_id, peer=contact["sign_pub"],
                peer_box=contact["box_pub"], direction="out",
                ts=msg_ts, status="queued", wire_ct=None,
                local_ct=self._encrypt_local(body),
                attachments=local_metas or None,
                group_id=(group or {}).get("id"))
            for blob_id, ct_size in prepared:
                self.store.add_blob(blob_id, ct_size, "out",
                                    peer=contact["sign_pub"],
                                    msg_id=msg_id)
            return {"id": msg_id, "to": contact["display"],
                    "status": "queued", "ts": msg_ts,
                    "tried": targets, "prekey_pending": True,
                    "attachments": [
                        {"name": m["name"], "mime": m["mime"],
                         "size": m["size"], "sha256": m["sha256"]}
                        for m in wire_metas]}
        envelope, inner = build_message_envelope(
            self.identity, contact, body,
            attachments=wire_metas or None, group=group,
            prekey=prekey_view)
        # v2 outgoing rows store the FULL envelope fields (see
        # _v2_wire_json) so a retry resends the identical envelope;
        # v1 rows keep the historical {kem_ct, ct} blob.
        wire_ct = self._v2_wire_json(envelope) if prekey_view else \
            json.dumps({"kem_ct": envelope["kem_ct"],
                        "ct": envelope["ct"]})
        self.store.add_message(
            msg_id=inner["id"], peer=contact["sign_pub"],
            peer_box=contact["box_pub"], direction="out", ts=inner["ts"],
            status="queued", wire_ct=wire_ct,
            local_ct=self._encrypt_local(body),
            attachments=local_metas or None,
            group_id=(group or {}).get("id"))
        for blob_id, ct_size in prepared:
            self.store.add_blob(blob_id, ct_size, "out",
                                peer=contact["sign_pub"],
                                msg_id=inner["id"])
        status = "queued"
        if self._deliver_envelope(contact, envelope, inner["id"],
                                  prepared):
            status = "delivered"
        if spk_only:
            # Rule 3: SPK-only mode means our OPK pool for this peer
            # is drained — replenish it best-effort for the next
            # message. A failed fetch changes nothing and must never
            # surface as a send failure: the message already went.
            try:
                self.fetch_prekeys(contact)
            except Exception:
                pass
        return {"id": inner["id"], "to": contact["display"],
                "status": status, "ts": inner["ts"],
                "tried": targets,
                "attachments": [
                    {"name": m["name"], "mime": m["mime"],
                     "size": m["size"], "sha256": m["sha256"]}
                    for m in wire_metas]}

    # ------------------------------------------------------------------
    # multi-send + groups (docs/GROUPS.md). Multi-send is one text to
    # several 1:1 contacts — separate envelopes, separate threads.
    # A group is fan-out with a shared thread identity: every member
    # gets their own encrypted copy whose payload carries the group
    # block, so each side files it under the same group.
    # ------------------------------------------------------------------
    def send_multi(self, queries: list[str], body: str,
                   attachments=None) -> dict:
        """Send the same message to several contacts at once. Each
        recipient is an independent send: one failing (unknown name,
        not accepted yet) never blocks the others, and the same
        contact named twice (or by two aliases) gets ONE copy.
        Returns {"sent": [...], "failed": [{to, error}],
        "skipped": [{to, reason}]}."""
        sent, failed, skipped = [], [], []
        seen = set()
        for query in queries:
            try:
                contact = self.resolve(query)
            except Exception as exc:
                failed.append({"to": query, "error": str(exc)})
                continue
            if contact["sign_pub"] in seen:
                skipped.append({"to": query, "reason": "duplicate"})
                continue
            seen.add(contact["sign_pub"])
            try:
                sent.append(self.send(contact["sign_pub"], body,
                                      attachments=attachments))
            except Exception as exc:
                failed.append({"to": query, "error": str(exc)})
        return {"sent": sent, "failed": failed, "skipped": skipped}

    def _present_group(self, row: dict) -> dict:
        members = []
        for sign_pub in row["members"]:
            contact = self.store.get_contact(sign_pub)
            if sign_pub == self.identity.sign_pub_b64:
                name = self.identity.name or "You"
            elif contact:
                name = contact.get("label") or contact.get("name") \
                    or sign_pub[:12]
            else:
                name = sign_pub[:12]
            members.append({"sign_pub": sign_pub, "name": name,
                            "self": sign_pub == self.identity.sign_pub_b64})
        return {"id": row["id"], "name": row["name"],
                "members": members, "created_at": row["created_at"],
                "updated_at": row["updated_at"]}

    def create_group(self, name: str, member_queries: list[str]) -> dict:
        """Create a group with the named contacts (all must be
        accepted contacts). The roster — your own key included — is
        fixed at creation in v1; see docs/GROUPS.md."""
        if not (name or "").strip():
            raise RelayError("a group needs a name")
        members = [self.identity.sign_pub_b64]
        for query in member_queries:
            contact = self.resolve(query)
            if contact["status"] != "accepted":
                raise RelayError(
                    f"{contact['display']} is not an accepted contact "
                    f"yet (status: {contact['status']})")
            if contact["sign_pub"] not in members:
                members.append(contact["sign_pub"])
        if len(members) < 3:
            raise RelayError(
                "a group needs at least two other members "
                "(for one person, just send them a message)")
        import time as _time
        import uuid as _uuid
        group_id = _uuid.uuid4().hex
        self.store.upsert_group(group_id=group_id, name=name.strip(),
                                members=members, ts=_time.time())
        return self._present_group(self.store.get_group(group_id))

    def resolve_group(self, ref: str) -> dict:
        row = self.store.get_group(ref)
        if row and not row.get("left"):
            return row
        # store.list_groups already excludes left groups, so a left
        # group falls through to the not-found error below — after
        # leaving, a group is gone for sends and views alike.
        matches = [g for g in self.store.list_groups()
                   if g["name"].lower() == (ref or "").lower()]
        if len(matches) == 1:
            return matches[0]
        if matches:
            raise RelayError(
                f"several groups are named {ref!r} — use the group id")
        raise RelayError(f"no group matches {ref!r}")

    def list_groups(self) -> list[dict]:
        self._backfill_groups()
        return [self._present_group(g) for g in self.store.list_groups()]

    def send_group(self, ref: str, body: str, attachments=None) -> dict:
        """Fan one message out to every member of a group. Each
        member gets an ordinary encrypted copy (their own envelope,
        their own delivery state) whose payload carries the group
        block. A member who can't be sent to (removed contact,
        blocked) is reported, never silently dropped."""
        group = self.resolve_group(ref)
        block = {"id": group["id"], "name": group["name"],
                 "members": group["members"]}
        sent, failed = [], []
        for sign_pub in group["members"]:
            if sign_pub == self.identity.sign_pub_b64:
                continue
            contact = self.store.get_contact(sign_pub)
            if contact is None:
                failed.append({"to": sign_pub[:12],
                               "error": "not a contact anymore"})
                continue
            try:
                sent.append(self.send(sign_pub, body,
                                      attachments=attachments,
                                      group=block))
            except Exception as exc:
                failed.append({"to": contact.get("label")
                               or contact.get("name") or sign_pub[:12],
                               "error": str(exc)})
        if not sent and failed:
            raise RelayError(
                "group send failed for every member: "
                + "; ".join(f["error"] for f in failed))
        return {"group": self._present_group(group),
                "sent": sent, "failed": failed}

    def _backfill_groups(self):
        """Open recent unfiled incoming messages once so any group
        copies among them land in their group (the filing happens as
        a side effect of _present).

        Skipped entirely when every group is marked scanned
        (store.group_scanned): plain 1:1 incoming messages never
        leave the ungrouped window, so an unguarded rescan here
        re-decrypted up to 300 messages on every list_groups().
        The flags are cleared on any new incoming message or group
        change (store side), so a skipped scan cannot hide a group
        copy that arrived since the last completed scan."""
        if not self.store.group_scan_pending():
            return
        expected = self.store.count_messages()
        for msg in self.store.ungrouped_incoming():
            self._present(msg)
        self.store.mark_groups_scanned(expected)

    # One fan-out lands in the store as one outgoing row per member
    # (each copy has its own delivery state — that part is real).
    # Presented as a thread it read as the same bubble repeated once
    # per member, so collapse a run of own copies that share a body
    # and a send instant into one presented message carrying the
    # fan-out count and the least-advanced copy status.
    _FANOUT_WINDOW_SECS = 10
    _STATUS_RANK = {"pending": 0, "queued": 0, "sent": 1,
                    "delivered": 2, "read": 3}

    def _collapse_fanout(self, messages: list[dict]) -> list[dict]:
        out: list[dict] = []
        for msg in messages:
            prev = out[-1] if out else None
            if (prev is not None
                    and msg.get("direction") == "out"
                    and prev.get("direction") == "out"
                    and prev.get("_fanout_first")
                    and msg.get("body") is not None
                    and msg.get("body") == prev.get("body")
                    and msg.get("peer") not in prev["_fanout_peers"]
                    and abs(float(msg.get("ts") or 0)
                            - float(prev.get("_fanout_ts") or 0))
                        <= self._FANOUT_WINDOW_SECS):
                prev["fanout_count"] = prev.get("fanout_count", 1) + 1
                prev["_fanout_peers"].add(msg.get("peer"))
                if (self._STATUS_RANK.get(msg.get("status"), 1)
                        < self._STATUS_RANK.get(prev.get("status"), 1)):
                    prev["status"] = msg.get("status")
                continue
            msg = dict(msg)
            if msg.get("direction") == "out":
                msg["_fanout_first"] = True
                msg["_fanout_ts"] = msg.get("ts")
                msg["_fanout_peers"] = {msg.get("peer")}
            out.append(msg)
        for msg in out:
            for key in ("_fanout_first", "_fanout_ts", "_fanout_peers"):
                msg.pop(key, None)
        return out

    def group_thread(self, ref: str, limit: int = 200) -> dict:
        # Backfill FIRST: a group we only know from incoming messages
        # doesn't exist locally until a group copy has been filed.
        self._backfill_groups()
        group = self.resolve_group(ref)
        messages = [self._enrich_peer(self._present(m)) for m in
                    self.store.list_messages_by_group(group["id"],
                                                      limit=limit)]
        return {"group": self._present_group(group),
                "messages": self._collapse_fanout(messages)}

    def mark_group_read(self, ref: str) -> dict:
        self._backfill_groups()
        group = self.resolve_group(ref)
        marked = 0
        for msg in self.store.list_messages_by_group(group["id"],
                                                     limit=500):
            if msg["direction"] == "in" and msg["status"] == "unread":
                marked += self.store.mark_read(msg["id"])
        return {"read": True, "group": group["id"], "marked": marked}

    def leave_group(self, query: str) -> dict:
        """Leave a group: post one final group message —
        "🚪 <your name> left the group" — then mark the group left
        locally. Leaving is local bookkeeping on top of the fan-out
        model (docs/GROUPS.md): there is no group server to resign
        from and the other members' copies of the history are
        untouched. The farewell is a courtesy, not a precondition:
        if no member is reachable (every send fails), the leave
        still happens. Afterwards the group vanishes from
        list_groups, send_group / group_thread raise the usual
        "no group matches" error, and later copies addressed to
        the group file as plain 1:1 messages."""
        self._backfill_groups()
        group = self.resolve_group(query)
        announced = False
        try:
            result = self.send_group(
                group["id"],
                f"🚪 {self.identity.name or 'Someone'}"
                " left the group")
            announced = bool(result["sent"])
        except RelayError:
            announced = False  # nobody reachable — leave anyway
        self.store.mark_group_left(group["id"])
        return {"group": self._present_group(group), "left": True,
                "announced": announced}

    # ------------------------------------------------------------------
    # deletion — LOCAL ONLY (see store.delete_messages). Nothing
    # here retracts copies on contacts' machines: once a message
    # was delivered, their copy is theirs. Deleting clears this
    # device's rows, plus attachment ciphertext no surviving local
    # message references.
    # ------------------------------------------------------------------
    def delete_messages(self, ids) -> dict:
        """Delete specific messages by id from THIS device only.
        Unknown ids are ignored. Returns how many were deleted."""
        ids = list(ids or [])
        deleted = self.store.delete_messages(ids, blob_store=self.blobs)
        return {"deleted": deleted, "ids": ids}

    def delete_conversation(self, query: str) -> dict:
        """Delete the whole conversation with one contact (both
        directions) from THIS device only. The contact itself is
        not removed."""
        contact = self.resolve(query)
        deleted = self.store.delete_conversation(
            contact["sign_pub"], blob_store=self.blobs)
        return {"deleted": deleted, "peer": contact["sign_pub"],
                "contact": contact["display"]}

    def delete_group_messages(self, ref: str) -> dict:
        """Delete every message filed under a group from THIS
        device only. The group record itself stays — this clears
        its history, nothing else."""
        self._backfill_groups()
        group = self.resolve_group(ref)
        deleted = self.store.delete_group_messages(
            group["id"], blob_store=self.blobs)
        return {"deleted": deleted, "group": group["id"]}

    def _present(self, msg: dict) -> dict:
        contact = self.store.get_contact(msg["peer"])
        inner = None
        if msg["direction"] == "in":
            inner = self._open_in(msg)
            body = inner.get("body") if inner else None
            if body is None and msg.get("wire_ct"):
                # A stored encrypted message we cannot open: surface a
                # visible placeholder instead of an empty bubble.
                body = UNDECRYPTABLE_BODY
            name = (contact or {}).get("label") or (contact or {}).get("name") \
                or msg["peer"][:12]
        else:
            body = self._decrypt_local(msg["local_ct"]) \
                if msg.get("local_ct") else None
            name = (contact or {}).get("label") or (contact or {}).get("name") \
                or msg["peer"][:12]
        group_info = None
        if msg["direction"] == "in" and inner:
            block = _sanitize_group_block(inner.get("group"))
            if block is not None:
                # First sight of this group: learn the roster the
                # sender asserted (docs/GROUPS.md). The FIRST roster
                # seen for a group id is authoritative locally —
                # later blocks file their message under the group but
                # never rewrite the roster, so a member can't inject
                # a new recipient into YOUR future fan-outs.
                if msg["peer"] not in block["members"]:
                    block["members"].append(msg["peer"])
                existing = self.store.get_group(block["id"])
                if existing is not None and existing.get("left"):
                    # We left this group (docs/GROUPS.md): the copy
                    # files as a plain 1:1 message — it is NOT filed
                    # under the group, and the group is never
                    # resurrected by later traffic.
                    pass
                elif existing is None:
                    self.store.upsert_group(
                        group_id=block["id"], name=block["name"],
                        members=block["members"], ts=msg["ts"])
                    group_info = {"id": block["id"],
                                  "name": block["name"]}
                    self.store.set_message_group(msg["id"], block["id"])
                else:
                    group_info = {"id": existing["id"],
                                  "name": existing["name"]}
                    self.store.set_message_group(msg["id"], block["id"])
        if group_info is None and msg.get("group_id"):
            row = self.store.get_group(msg["group_id"])
            if row is None or not row.get("left"):
                group_info = {"id": msg["group_id"],
                              "name": (row or {}).get("name") or ""}
        return {
            "id": msg["id"], "peer": msg["peer"], "peer_name": name,
            "direction": msg["direction"], "ts": msg["ts"],
            "status": msg["status"], "body": body,
            "receipt_sig": msg.get("receipt_sig"),
            "attachments": self._public_attachments(msg, inner),
            "group": group_info,
        }

    def inbox(self, limit: int = 50, mark_read: bool = True):
        out = []
        for msg in self.store.inbox(limit=limit):
            out.append(self._present(msg))
            if mark_read:
                self.store.mark_read(msg["id"])
        return out

    def _enrich_peer(self, presented: dict) -> dict:
        """Add the sender's Relay ID + fingerprint to a presented
        message (from the stored contact card, when we have one) so
        inbox/thread UIs can show who a message is from in the same
        terms users share: name + Relay ID + fingerprint."""
        contact = self.store.get_contact(presented["peer"])
        if contact:
            try:
                presented["peer_relay_id"] = card_relay_id(contact)
            except Exception:
                presented["peer_relay_id"] = None
            from .crypto import fingerprint_of
            presented["peer_fingerprint"] = fingerprint_of(
                contact["sign_pub"], contact["box_pub"],
                contact.get("mlkem_pub", ""), contact.get("mldsa_pub", ""))
        else:
            presented["peer_relay_id"] = None
            presented["peer_fingerprint"] = None
        presented["unread"] = presented.get("status") == "unread"
        body = presented.get("body") or ""
        presented["preview"] = body[:140]
        if not body and presented.get("attachments"):
            names = ", ".join(a["name"]
                              for a in presented["attachments"][:3])
            presented["preview"] = f"📎 {names}"
        return presented

    def inbox_view(self, limit: int = 100):
        """The page inbox: every incoming message, newest first,
        decrypted locally, with sender Relay ID/fingerprint and an
        unread flag. Does NOT mark anything read — opening a thread
        does that (mark_thread_read)."""
        return [self._enrich_peer(self._present(m))
                for m in self.store.list_incoming(limit=limit)]

    def conversations_view(self, limit: int = 200):
        """The desktop Chats list: one row per conversation peer,
        newest conversation first, built from messages in BOTH
        directions. inbox_view is incoming-only by design (it backs
        the unread surfaces) — but a conversation whose latest or
        only messages are outgoing (a cleared chat re-started, a
        fresh contact who hasn't replied yet) still exists, and if
        it isn't listed the user has no way back into the thread.
        Each row: {peer, peer_name, latest, unread} — latest is the
        presented newest message with that peer (either direction),
        unread counts that peer's unread incoming messages inside
        the scan window."""
        rows = self.store.list_messages(limit=2000)  # chronological
        by_peer = {}
        order = []
        for m in reversed(rows):  # newest first
            peer = m["peer"]
            entry = by_peer.get(peer)
            if entry is None:
                latest = self._enrich_peer(self._present(m))
                entry = by_peer[peer] = {
                    "peer": peer, "peer_name": latest["peer_name"],
                    "latest": latest, "unread": 0,
                }
                order.append(peer)
            if m["direction"] == "in" and m["status"] == "unread":
                entry["unread"] += 1
        return [by_peer[p] for p in order[:limit]]

    def thread(self, query: str, limit: int = 200):
        """One contact's conversation, chronological, presented like
        the inbox view, plus the contact summary for the header."""
        contact = self.resolve(query)
        try:
            contact["relay_id"] = card_relay_id(contact)
        except Exception:
            contact["relay_id"] = None
        messages = [self._enrich_peer(self._present(m)) for m in
                    self.store.list_messages(peer=contact["sign_pub"],
                                             limit=limit)]
        return {"contact": contact, "messages": messages}

    def mark_thread_read(self, query: str) -> dict:
        contact = self.resolve(query)
        self.store.mark_peer_read(contact["sign_pub"])
        return {"read": True, "peer": contact["sign_pub"]}

    def mark_read(self, ids=None, contact=None, all: bool = False) -> dict:
        """Mark incoming messages read — by message id(s), by contact
        (that whole thread), or every unread message at once. Exactly
        one selector is required.

        This is LOCAL bookkeeping only: read state is the store's
        status column — the same state the app's unread badges, the
        inbox view, and the notification watcher all read — and
        nothing is sent to the peer. hermes-relay has no read
        receipts; the sender is never told. Returns how many
        messages actually flipped (already-read ones are a no-op).
        """
        if sum([bool(ids), bool(contact), bool(all)]) != 1:
            raise RelayError(
                "mark_read needs exactly one selector: ids, contact, "
                "or all")
        if ids:
            ids = list(dict.fromkeys(ids))  # dedupe, keep order
            for mid in ids:
                msg = self.store.get_message(mid)
                if not msg or msg["direction"] != "in":
                    raise RelayError(
                        f"no incoming message with id {mid!r}")
            marked = sum(self.store.mark_read(mid) for mid in ids)
            return {"marked": marked, "ids": ids}
        if contact:
            resolved = self.resolve(contact)
            marked = self.store.mark_peer_read(resolved["sign_pub"])
            return {"marked": marked, "peer": resolved["sign_pub"]}
        return {"marked": self.store.mark_all_read()}

    def history(self, query: str | None = None, limit: int = 200):
        peer = None
        if query:
            peer = self.resolve(query)["sign_pub"]
        return [self._present(m)
                for m in self.store.list_messages(peer=peer, limit=limit)]

    # ------------------------------------------------------------------
    # export
    # ------------------------------------------------------------------
    def export(self, fmt: str = "json", query: str | None = None,
               attachments_dir=None):
        info = self.account_info()
        contacts = self.store.list_contacts()
        chats: dict[str, list] = {}
        peers = [self.resolve(query)["sign_pub"]] if query else \
            [c["sign_pub"] for c in contacts]
        for peer in peers:
            msgs = [self._present(m)
                    for m in self.store.list_messages(peer=peer, limit=10000)]
            if msgs:
                chats[peer] = msgs
        if attachments_dir:
            # The one sanctioned plaintext path for attachments, like
            # the export itself: user-initiated, local-only. Files land
            # in <dir>/<peer>/<msgid>-<name>, hash-verified on the way
            # out (decrypt_attachment_to refuses corrupt bytes).
            root = Path(attachments_dir)
            by_peer = {c["sign_pub"]: c for c in contacts}
            for peer, msgs in chats.items():
                title = (by_peer.get(peer, {}).get("display")
                         or peer[:12])
                safe_peer = "".join(
                    ch if ch.isalnum() or ch in " ._-" else "_"
                    for ch in title)
                for m in msgs:
                    for att in m.get("attachments") or []:
                        if att["state"] != "ready":
                            continue
                        safe_name = Path(att["name"]).name or "file"
                        out = root / safe_peer / \
                            f"{m['id'][:8]}-{safe_name}"
                        out.parent.mkdir(parents=True, exist_ok=True)
                        try:
                            self.decrypt_attachment_to(
                                m["id"], att["id"], out)
                            att["local_file"] = str(out)
                        except RelayError as exc:
                            att["export_error"] = str(exc)
        data = {
            "exported_at": time.time(),
            "account": {k: info[k] for k in
                        ("name", "fingerprint", "sign_pub", "box_pub",
                         "address")},
            "contacts": [{k: c[k] for k in
                          ("name", "label", "display", "fingerprint",
                           "sign_pub", "box_pub", "address", "status")}
                         for c in contacts],
            "blocked": [{"name": b["name"], "label": b["label"],
                         "sign_pub": b["sign_pub"]}
                        for b in self.store.list_blocked()],
            "chats": chats,
        }
        if fmt == "json":
            return json.dumps(data, indent=2, ensure_ascii=False)
        # readable text
        lines = [f"hermes-relay export — {data['account']['name']} "
                 f"({data['account']['fingerprint']})", ""]
        by_peer = {c["sign_pub"]: c for c in contacts}
        for peer, msgs in chats.items():
            contact = by_peer.get(peer, {})
            title = contact.get("display") or peer[:12]
            lines.append(f"== chat with {title} ==")
            for m in msgs:
                when = time.strftime("%Y-%m-%d %H:%M",
                                     time.localtime(m["ts"]))
                who = "me" if m["direction"] == "out" else title
                lines.append(f"[{when}] {who}: {m['body']}")
                for att in m.get("attachments") or []:
                    note = f"    📎 {att['name']} ({att['mime']}, " \
                           f"{att['size']} bytes)"
                    if att.get("local_file"):
                        note += f" -> {att['local_file']}"
                    elif att["state"] != "ready":
                        note += " [not downloaded]"
                    lines.append(note)
            lines.append("")
        return "\n".join(lines)
