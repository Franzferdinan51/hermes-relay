"""High-level client API — the one core every interface uses.

CLI, MCP server, and the Hermes plugin are thin shells over RelayClient.
All cryptography, contact state, and delivery logic lives here and in
:mod:`hermes_relay.protocol` / :mod:`hermes_relay.daemon`.
"""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import nacl.secret
import nacl.utils

from .crypto import b64d, b64e, fingerprint_of, new_identity
from .identity import (DBFILE, KEYFILE, addresses_of, data_home,
                       load_identity_at, load_keyfile_at, save_identity_at,
                       update_keyfile_at)
from .protocol import (build_contact_accept, build_contact_request,
                       build_message_envelope, card_addresses,
                       delivery_addresses, make_invite, parse_invite,
                       verify_receipt)
from .store import Store
from .transport import send_first


class RelayError(Exception):
    pass


class RelayClient:
    def __init__(self, home=None):
        self.home = Path(home) if home else data_home()
        self.keyfile = load_keyfile_at(self.home)
        self.identity = load_identity_at(self.home)
        self.store = Store(self.home / DBFILE)
        self._local_box = nacl.secret.SecretBox(b64d(self.keyfile["local_key"]))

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
    def get_settings(self) -> dict:
        return {
            "name": self.identity.name,
            "addresses": self.my_addresses,
            "bind": self.keyfile.get("bind", "127.0.0.1"),
            "port": self.keyfile.get("port", 8799),
            "flush_interval_secs": self.keyfile.get("flush_interval_secs", 20),
            "home": str(self.home),
        }

    def update_settings(self, *, name=None, addresses=None, bind=None,
                        port=None, flush_interval_secs=None) -> dict:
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
        if fields:
            self.keyfile = update_keyfile_at(self.home, **fields)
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
        card = parse_invite(invite_token)
        sign_pub = card["sign_pub"]
        if sign_pub == self.identity.sign_pub_b64:
            raise RelayError("that's your own invite")
        if self.store.is_blocked(sign_pub):
            raise RelayError(
                "you have blocked this key — unblock it before re-adding")
        existing = self.store.get_contact(sign_pub)
        if existing and existing["status"] == "accepted":
            return {**existing, "request_sent": False,
                    "note": "already contacts"}
        self.store.upsert_contact(
            sign_pub=sign_pub, box_pub=card["box_pub"],
            mlkem_pub=card.get("mlkem_pub", ""),
            mldsa_pub=card.get("mldsa_pub", ""),
            name=card.get("name", ""), addresses=card_addresses(card),
            status="pending_out")
        sent = False
        targets = card_addresses(card)
        if targets:
            request = build_contact_request(
                self.identity, self.my_addresses, card, intro)
            status, _ = send_first(targets, "/v1/contact-request", request)
            sent = status is not None
        contact = self.store.get_contact(sign_pub)
        return {**contact, "request_sent": sent,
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
        return {**contact, "request_sent": status is not None}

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
        if not msg.get("wire_ct") or not msg.get("peer_box"):
            return None
        try:
            blob = json.loads(msg["wire_ct"])
            raw = self.identity.decrypt_from(msg["peer_box"], blob)
            packet = json.loads(raw)
            return packet["payload"]["body"]
        except Exception:
            return None

    def send(self, query: str, body: str) -> dict:
        contact = self.resolve(query)
        if contact["status"] != "accepted":
            raise RelayError(
                f"{contact['display']} is not an accepted contact yet "
                f"(status: {contact['status']})")
        envelope, inner = build_message_envelope(
            self.identity, contact, body)
        self.store.add_message(
            msg_id=inner["id"], peer=contact["sign_pub"],
            peer_box=contact["box_pub"], direction="out", ts=inner["ts"],
            status="queued",
            wire_ct=json.dumps({"kem_ct": envelope["kem_ct"],
                                "ct": envelope["ct"]}),
            local_ct=self._encrypt_local(body))
        status = "queued"
        targets = delivery_addresses(contact)
        if targets:
            code, resp = send_first(targets, "/v1/message", envelope)
            if code == 200 and resp and verify_receipt(
                    resp.get("receipt") or {}, contact["sign_pub"],
                    contact.get("mldsa_pub", ""), inner["id"]):
                self.store.set_out_status(
                    inner["id"], "delivered",
                    receipt_sig=(resp["receipt"] or {}).get("sig"))
                status = "delivered"
        return {"id": inner["id"], "to": contact["display"],
                "status": status, "ts": inner["ts"],
                "tried": targets}

    def _present(self, msg: dict) -> dict:
        contact = self.store.get_contact(msg["peer"])
        if msg["direction"] == "in":
            body = self._decrypt_in(msg)
            name = (contact or {}).get("label") or (contact or {}).get("name") \
                or msg["peer"][:12]
        else:
            body = self._decrypt_local(msg["local_ct"]) \
                if msg.get("local_ct") else None
            name = (contact or {}).get("label") or (contact or {}).get("name") \
                or msg["peer"][:12]
        return {
            "id": msg["id"], "peer": msg["peer"], "peer_name": name,
            "direction": msg["direction"], "ts": msg["ts"],
            "status": msg["status"], "body": body,
            "receipt_sig": msg.get("receipt_sig"),
        }

    def inbox(self, limit: int = 50, mark_read: bool = True):
        out = []
        for msg in self.store.inbox(limit=limit):
            out.append(self._present(msg))
            if mark_read:
                self.store.mark_read(msg["id"])
        return out

    def history(self, query: str | None = None, limit: int = 200):
        peer = None
        if query:
            peer = self.resolve(query)["sign_pub"]
        return [self._present(m)
                for m in self.store.list_messages(peer=peer, limit=limit)]

    # ------------------------------------------------------------------
    # export
    # ------------------------------------------------------------------
    def export(self, fmt: str = "json", query: str | None = None):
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
            lines.append("")
        return "\n".join(lines)
