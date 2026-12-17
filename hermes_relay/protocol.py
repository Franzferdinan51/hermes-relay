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
import math
import time
import uuid

from . import PROTOCOL_VERSION, pq
from .crypto import (Identity, b64d, b64e, canonical_json,
                     decrypt_from_v2, encrypt_for_v2, verify_dual)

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
# Prekey bundles + fetch (docs/PREKEYS.md, implementation step 3)
#
# A bundle is the recipient's dual-signed offer of one signed prekey
# (SPK) plus a batch of one-time prekeys (OPKs). A fetch is the
# dual-signed request an accepted contact sends to get one. Both are
# signed over the whole object (canonical form, §2) — a bundle that
# fails either signature half, names a different sender than the
# pinned contact card, carries malformed key material, or advertises
# an expired SPK is discarded entire, never partially applied.
# --------------------------------------------------------------------------

PREKEY_FETCH_WINDOW = 900.0  # seconds of clock skew a fetch tolerates
# A bundle is discarded entire when stale: its signed ts may be at
# most one SPK lifetime old (bundles are fetched fresh or piggybacked
# on an accept, so a legitimately old bundle does not exist), and a
# bundle may carry at most a full OPK pool of one-time prekeys.
BUNDLE_MAX_AGE = 30 * 86400.0
BUNDLE_MAX_OPKS = 100


def _valid_prekey_public(x_pub_b64, pq_pub_b64) -> bool:
    try:
        return len(b64d(x_pub_b64)) == 32 \
            and len(b64d(pq_pub_b64)) == pq.MLKEM_PK_LEN
    except Exception:
        return False


def build_prekey_bundle(identity: Identity, spk: dict, opks=(),
                        ts: float | None = None) -> dict:
    """Dual-signed bundle advertising *spk* and *opks*.

    *spk* is ``{"id", "x_pub", "pq_pub", "expires"}`` and each opk is
    ``{"id", "x_pub", "pq_pub"}`` (all publics base64) — exactly the
    public halves of the pairs the store holds privately."""
    bundle = {
        "v": PROTOCOL_VERSION,
        "type": "prekey_bundle",
        "from": identity.sign_pub_b64,
        "spk": {"id": spk["id"], "x_pub": spk["x_pub"],
                "pq_pub": spk["pq_pub"], "expires": spk.get("expires")},
        "opks": [{"id": o["id"], "x_pub": o["x_pub"],
                  "pq_pub": o["pq_pub"]} for o in opks],
        "ts": ts if ts is not None else time.time(),
    }
    bundle.update(identity.sign_dual(bundle))
    return bundle


def verify_prekey_bundle(bundle: dict, sender_card: dict,
                         now: float | None = None) -> bool:
    """Verify a bundle against the pinned *sender_card*: shape, key
    lengths, SPK not expired, ``from`` is the card's key, and BOTH
    signature halves over the whole object."""
    try:
        if bundle.get("v") != PROTOCOL_VERSION \
                or bundle.get("type") != "prekey_bundle":
            return False
        if bundle.get("from") != sender_card.get("sign_pub"):
            return False
        now = now if now is not None else time.time()
        ts = float(bundle.get("ts") or 0)
        if not math.isfinite(ts) or ts > now + PREKEY_FETCH_WINDOW \
                or now - ts > BUNDLE_MAX_AGE:
            return False
        spk = bundle.get("spk") or {}
        if not spk.get("id") \
                or not _valid_prekey_public(spk.get("x_pub", ""),
                                            spk.get("pq_pub", "")):
            return False
        # The SPK MUST carry a finite expiry (the design's 30-day
        # lifetime): a missing/NaN expiry would make it immortal.
        expires = float(spk.get("expires"))
        if not math.isfinite(expires) or expires <= now:
            return False
        opks = bundle.get("opks")
        if not isinstance(opks, list) or len(opks) > BUNDLE_MAX_OPKS:
            return False
        seen_ids = {spk["id"]}
        seen_keys = {(spk["x_pub"], spk["pq_pub"])}
        for opk in opks:
            key_pair = (opk.get("x_pub"), opk.get("pq_pub"))
            if not opk.get("id") or opk["id"] in seen_ids \
                    or key_pair in seen_keys \
                    or not _valid_prekey_public(opk.get("x_pub", ""),
                                                opk.get("pq_pub", "")):
                return False
            seen_ids.add(opk["id"])
            seen_keys.add(key_pair)
        return verify_dual(bundle["from"],
                           sender_card.get("mldsa_pub", ""), bundle,
                           bundle.get("sig", ""), bundle.get("pq_sig", ""))
    except Exception:
        return False


def build_prekey_fetch(identity: Identity, my_addresses,
                       ts: float | None = None) -> dict:
    """Dual-signed prekey-fetch request; ``from`` carries our full
    card so the peer can pin the request to a known contact."""
    req = {
        "v": PROTOCOL_VERSION,
        "type": "prekey_fetch",
        "from": identity.public_card(my_addresses),
        "ts": ts if ts is not None else time.time(),
    }
    req.update(identity.sign_dual(req))
    return req


def verify_prekey_fetch(req: dict, now: float | None = None) -> bool:
    """Shape, valid embedded card, fresh timestamp, both signature
    halves. (That the requester is an accepted, unblocked contact is
    the daemon's check — it owns the store.)"""
    try:
        if req.get("v") != PROTOCOL_VERSION \
                or req.get("type") != "prekey_fetch":
            return False
        card = req.get("from") or {}
        if not valid_card(card):
            return False
        ts = float(req.get("ts") or 0)
        if not math.isfinite(ts) or abs(
                (now if now is not None else time.time()) - ts) \
                > PREKEY_FETCH_WINDOW:
            return False
        return verify_dual(card.get("sign_pub", ""),
                           card.get("mldsa_pub", ""), req,
                           req.get("sig", ""), req.get("pq_sig", ""))
    except Exception:
        return False


# --------------------------------------------------------------------------
# Message envelopes
# --------------------------------------------------------------------------

def build_message_envelope(identity: Identity, peer_card: dict,
                           body: str, msg_id: str | None = None,
                           ts: float | None = None,
                           attachments: list | None = None,
                           group: dict | None = None,
                           prekey: dict | None = None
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
    that predates groups ignores it and shows a plain 1:1 message.

    *prekey* (docs/PREKEYS.md) switches the outer encryption to the
    v2 agreement: {"spk_id", "spk_x_pub", "spk_pq_pub", "opk"} where
    *opk* is {"id", "x_pub", "pq_pub"} or None for SPK-only mode.
    The inner signed payload is byte-for-byte the v1 format either
    way. Choosing v1 vs v2 — and never downgrading a prekey-capable
    contact — is the client's job (step 5); this layer just builds
    what it is asked for."""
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
    if prekey is not None:
        opk = prekey.get("opk")
        envelope.update(encrypt_for_v2(
            identity, prekey["spk_x_pub"], prekey["spk_pq_pub"],
            canonical_json(packet),
            opk={"x_pub": opk["x_pub"], "pq_pub": opk["pq_pub"]}
            if opk else None))
        envelope["spk_id"] = prekey["spk_id"]
        if opk:
            envelope["opk_id"] = opk["id"]
    else:
        envelope.update(identity.encrypt_for(peer_card,
                                             canonical_json(packet)))
    return envelope, inner


def open_message_envelope(identity: Identity, envelope: dict,
                          sender_card: dict,
                          prekey_lookup=None,
                          on_prekey_consumed=None) -> dict | None:
    """Decrypt + dual-verify an incoming envelope. Returns the inner
    payload, or None on any failure (callers treat all failures alike —
    silently).

    v2 envelopes (carrying ``eph_pub``, docs/PREKEYS.md) dispatch to
    the prekey path: *prekey_lookup(spk_id, opk_id)* must return the
    private halves as {"spk_x_secret", "spk_pq_secret"[, "opk_x_secret",
    "opk_pq_secret"]} raw bytes, or None for unknown/expired ids. With
    no lookup supplied a v2 envelope simply fails to open — there is
    no fallback to the v1 static path for an envelope that announced
    prekeys. On a SUCCESSFUL SecretBox open of an OPK envelope,
    *on_prekey_consumed(opk_id)* fires immediately, before payload
    signature verification (the prekey has done its one job); an
    envelope that fails to open never consumes."""
    try:
        if envelope.get("v") != PROTOCOL_VERSION \
                or envelope.get("type") != "message":
            return None
        if "eph_pub" in envelope:
            if prekey_lookup is None:
                return None
            spk_id = envelope.get("spk_id")
            opk_id = envelope.get("opk_id")
            if not spk_id:
                return None
            secrets = prekey_lookup(spk_id, opk_id)
            if not secrets:
                return None
            # The lookup's secrets must match what the envelope
            # claims: an opk_id with no OPK halves behind it (e.g.
            # one injected onto a captured SPK-only envelope, whose
            # outer fields are unsigned) must fail here — never open
            # SPK-only and still fire the consumption callback, which
            # would let replays burn the OPK pool one id at a time.
            # Symmetrically, OPK halves returned for an envelope
            # that names no OPK are ignored, never fed into the KDF.
            if opk_id is not None and (not secrets.get("opk_x_secret")
                                       or not secrets.get("opk_pq_secret")):
                return None
            raw = decrypt_from_v2(
                sender_card["box_pub"], envelope,
                spk_x_secret=secrets["spk_x_secret"],
                spk_pq_secret=secrets["spk_pq_secret"],
                opk_x_secret=secrets.get("opk_x_secret")
                if opk_id is not None else None,
                opk_pq_secret=secrets.get("opk_pq_secret")
                if opk_id is not None else None)
            if opk_id and on_prekey_consumed is not None:
                on_prekey_consumed(opk_id)
        else:
            raw = identity.decrypt_from(sender_card["box_pub"], envelope)
        packet = json.loads(raw)
        inner = packet["payload"]
        if not verify_dual(envelope["from"], sender_card["mldsa_pub"],
                           inner, packet.get("sig", ""),
                           packet.get("pq_sig", "")):
            return None
        body = inner.get("body", "")
        if not isinstance(body, str):
            return None
        if not body.strip():
            attachments = inner.get("attachments")
            if not isinstance(attachments, list) or not any(
                    isinstance(att, dict) and att.get("id") and att.get("blob")
                    for att in attachments):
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
