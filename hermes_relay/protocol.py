"""Wire protocol: invites, envelopes, and peer HTTP calls.

Full spec: docs/PROTOCOL.md. In short:

  invite          — base64url JSON card (four public keys + addresses),
                    prefix ``hr1_``
  contact_request — dual-signed by the requester, may carry a hybrid-
                    encrypted intro
  contact_accept  — dual-signed by the accepter, honored only against a
                    pending_out contact
  message         — inner payload dual-signed (Ed25519 + ML-DSA-65),
                    then hybrid-encrypted (X25519 + ML-KEM-768 → HKDF →
                    XSalsa20-Poly1305) to the peer
  receipt         — recipient's dual signature over the message id,
                    returned in the HTTP response of a successful delivery

All peer traffic is plain HTTP POSTs of JSON to a generic host:port —
LAN, public (port-forwarded), any VPN, loopback. The transport is
deliberately dumb: confidentiality and authenticity come from the
hybrid encryption and dual signatures, not from the channel.
"""

from __future__ import annotations

import json
import time
import uuid

from . import PROTOCOL_VERSION, pq
from .crypto import (Identity, b64d, b64e, canonical_json, verify_dual)

INVITE_PREFIX = "hr1_"


# --------------------------------------------------------------------------
# Invites
# --------------------------------------------------------------------------

def make_invite(identity: Identity, addresses) -> str:
    """Invite token carrying ALL our candidate addresses (ordered) and
    all four public keys. PQ public keys are large (ML-KEM 1184 B,
    ML-DSA 1952 B), so a v1 invite is ~4.5 KB of base64url — still a
    single copy-pasteable string."""
    card = identity.public_card(addresses)
    card["v"] = PROTOCOL_VERSION
    return INVITE_PREFIX + b64e(canonical_json(card))


def parse_invite(token: str) -> dict:
    token = token.strip()
    if token.startswith(INVITE_PREFIX):
        token = token[len(INVITE_PREFIX):]
    try:
        card = json.loads(b64d(token))
        if card.get("v") != PROTOCOL_VERSION:
            raise ValueError("unsupported protocol version")
        # validate key material decodes to the right lengths — including
        # the PQ halves. v1 identities always carry them; an invite
        # without PQ material is not a v1 invite.
        if len(b64d(card["sign_pub"])) != 32 or len(b64d(card["box_pub"])) != 32:
            raise ValueError("bad classical key length")
        if len(b64d(card["mlkem_pub"])) != pq.MLKEM_PK_LEN:
            raise ValueError("bad ML-KEM key length")
        if len(b64d(card["mldsa_pub"])) != pq.MLDSA_PK_LEN:
            raise ValueError("bad ML-DSA key length")
        card.setdefault("name", "")
        addrs = [a for a in (card.get("addresses") or []) if a]
        if not addrs and card.get("address"):
            addrs = [card["address"]]
        card["addresses"] = addrs
        card["address"] = addrs[0] if addrs else ""
        return card
    except Exception as exc:
        raise ValueError(f"invalid invite token: {exc}") from exc


def card_addresses(card: dict) -> list:
    """Ordered candidate addresses from any peer card / stored record."""
    addrs = [a for a in (card.get("addresses") or []) if a]
    if not addrs and card.get("address"):
        addrs = [card["address"]]
    return addrs


def delivery_addresses(contact: dict) -> list:
    """The addresses to try for a contact, honoring the user's selection:
    preferred-first with fallback — or ONLY the preferred one when the
    user pinned it strict."""
    addrs = card_addresses(contact)
    if contact.get("pinned") and addrs:
        return addrs[:1]
    return addrs


# --------------------------------------------------------------------------
# Contact request / accept objects
# --------------------------------------------------------------------------

def build_contact_request(identity: Identity, my_addresses,
                          peer_card: dict, intro: str | None) -> dict:
    req = {
        "v": PROTOCOL_VERSION,
        "type": "contact_request",
        "from": identity.public_card(my_addresses),
        "ts": time.time(),
    }
    if intro:
        # Intro is hybrid-encrypted to the invite holder and dual-signed
        # inside, so the pending inbox never holds plaintext from
        # strangers either.
        packet = {"text": intro, "from": identity.sign_pub_b64}
        packet.update(identity.sign_dual(packet))
        req["intro"] = identity.encrypt_for(peer_card,
                                            canonical_json(packet))
    req.update(identity.sign_dual(req))
    return req


def valid_card(card: dict) -> bool:
    """All four public keys present with exact lengths. Inbound peer
    cards are validated before anything from them is persisted — the
    invite parser's checks, applied to the peer endpoints too."""
    try:
        return (len(b64d(card["sign_pub"])) == 32
                and len(b64d(card["box_pub"])) == 32
                and len(b64d(card["mlkem_pub"])) == pq.MLKEM_PK_LEN
                and len(b64d(card["mldsa_pub"])) == pq.MLDSA_PK_LEN)
    except Exception:
        return False


def verify_contact_request(req: dict) -> bool:
    card = req.get("from") or {}
    if req.get("v") != PROTOCOL_VERSION or not valid_card(card):
        return False
    return verify_dual(card.get("sign_pub", ""), card.get("mldsa_pub", ""),
                       req, req.get("sig", ""), req.get("pq_sig", ""))


def build_contact_accept(identity: Identity, my_addresses) -> dict:
    acc = {
        "v": PROTOCOL_VERSION,
        "type": "contact_accept",
        "from": identity.public_card(my_addresses),
        "ts": time.time(),
    }
    acc.update(identity.sign_dual(acc))
    return acc


def verify_contact_accept(acc: dict) -> bool:
    card = acc.get("from") or {}
    if acc.get("v") != PROTOCOL_VERSION or not valid_card(card):
        return False
    return verify_dual(card.get("sign_pub", ""), card.get("mldsa_pub", ""),
                       acc, acc.get("sig", ""), acc.get("pq_sig", ""))


# --------------------------------------------------------------------------
# Message envelopes
# --------------------------------------------------------------------------

def build_message_envelope(identity: Identity, peer_card: dict,
                           body: str, msg_id: str | None = None,
                           ts: float | None = None,
                           attachments: list | None = None,
                           group: dict | None = None
                           ) -> tuple[dict, dict]:
    """Returns (envelope_to_send, inner_payload).

    *attachments* is a list of attachment metadata dicts (see
    docs/PROTOCOL.md §5.5): {id, name, mime, size, sha256, blob,
    ct_size, key}. They ride INSIDE the signed, encrypted payload —
    so the metadata (including the plaintext SHA-256) is as
    tamper-evident as the body, and a peer that predates attachments
    simply ignores the field and shows the text (§10).

    *group* is the group fan-out block (docs/GROUPS.md): {id, name,
    members} where members is the full roster of sign_pubs including
    the sender. It rides inside the payload the same way — a peer
    that predates groups ignores it and shows a plain 1:1 message."""
    inner = {
        "id": msg_id or uuid.uuid4().hex,
        "ts": ts if ts is not None else time.time(),
        "body": body,
        "from_name": identity.name,
    }
    if attachments:
        inner["attachments"] = attachments
    if group:
        inner["group"] = group
    packet = {"payload": inner}
    packet.update(identity.sign_dual(inner))
    envelope = {
        "v": PROTOCOL_VERSION,
        "type": "message",
        "from": identity.sign_pub_b64,
        "to": peer_card["sign_pub"],
    }
    envelope.update(identity.encrypt_for(peer_card, canonical_json(packet)))
    return envelope, inner


def open_message_envelope(identity: Identity, envelope: dict,
                          sender_card: dict) -> dict | None:
    """Decrypt + dual-verify an incoming envelope. Returns the inner
    payload, or None on any failure (callers treat all failures alike —
    silently)."""
    try:
        if envelope.get("v") != PROTOCOL_VERSION:
            return None
        raw = identity.decrypt_from(sender_card["box_pub"], envelope)
        packet = json.loads(raw)
        inner = packet["payload"]
        if not verify_dual(envelope["from"], sender_card["mldsa_pub"],
                           inner, packet.get("sig", ""),
                           packet.get("pq_sig", "")):
            return None
        return inner
    except Exception:
        return None


# --------------------------------------------------------------------------
# Attachment blob tickets (§5.5). A blob push is authorized by a small
# dual-signed ticket naming the blob's content address (SHA-256 of the
# ciphertext) and its exact ciphertext size. The ticket travels in a
# header (the body is the raw ciphertext stream, never JSON), and the
# same ticket object is what /v1/blob-check takes as its JSON body.
# --------------------------------------------------------------------------

BLOB_TICKET_WINDOW = 900.0  # seconds of clock skew a ticket tolerates


def build_blob_ticket(identity: Identity, blob_id: str,
                      size: int, ts: float | None = None) -> dict:
    ticket = {
        "v": PROTOCOL_VERSION,
        "type": "blob",
        "from": identity.sign_pub_b64,
        "blob": blob_id,
        "size": int(size),
        "ts": ts if ts is not None else time.time(),
    }
    ticket.update(identity.sign_dual(ticket))
    return ticket


def verify_blob_ticket(ticket: dict, sender_card: dict,
                       now: float | None = None) -> bool:
    """Both signature halves, right shape, fresh timestamp. The
    caller additionally checks the ticket's ``from`` against the
    sender card it looked up (and that the sender is an accepted,
    unblocked contact)."""
    try:
        if ticket.get("v") != PROTOCOL_VERSION \
                or ticket.get("type") != "blob":
            return False
        if ticket.get("from") != sender_card.get("sign_pub"):
            return False
        blob = ticket.get("blob") or ""
        if len(blob) != 64 or any(c not in "0123456789abcdef"
                                  for c in blob):
            return False
        if not isinstance(ticket.get("size"), int) \
                or ticket["size"] < 0:
            return False
        ts = float(ticket.get("ts") or 0)
        if abs((now if now is not None else time.time()) - ts) \
                > BLOB_TICKET_WINDOW:
            return False
        return verify_dual(ticket["from"],
                           sender_card.get("mldsa_pub", ""), ticket,
                           ticket.get("sig", ""), ticket.get("pq_sig", ""))
    except Exception:
        return False


def build_receipt(identity: Identity, msg_id: str) -> dict:
    receipt = {"msg_id": msg_id, "ts": time.time(),
               "by": identity.sign_pub_b64}
    receipt.update(identity.sign_dual(receipt))
    return receipt


def verify_receipt(receipt: dict, peer_sign_pub_b64: str,
                   peer_mldsa_pub_b64: str, msg_id: str) -> bool:
    return (receipt.get("msg_id") == msg_id
            and receipt.get("by") == peer_sign_pub_b64
            and verify_dual(peer_sign_pub_b64, peer_mldsa_pub_b64, receipt,
                            receipt.get("sig", ""),
                            receipt.get("pq_sig", "")))


# --------------------------------------------------------------------------
# Transport (pluggable — see transport.py; v1 implementation is HTTP)
# --------------------------------------------------------------------------

def post_json(address: str, path: str, obj: dict, timeout: float = 10.0):
    """Send a protocol object to a peer via the address's transport.
    Returns (status, parsed_body_or_None); (None, None) = unreachable."""
    from .transport import send as transport_send
    return transport_send(address, path, obj, timeout=timeout)


def deliver_envelope(address: str, envelope: dict, timeout: float = 10.0):
    return post_json(address, "/v1/message", envelope, timeout=timeout)
