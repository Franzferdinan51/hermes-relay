#!/usr/bin/env python3
"""Independent hermes-relay interop client — written ONLY from docs/PROTOCOL.md.

Proves the v1 wire protocol spec is sufficient for an independent
implementation: this file imports nothing from the `hermes_relay`
package. It generates a four-keypair identity (§1), builds an invite
(§4), sends a contact request (§5.1), receives the contact-accept
(§5.2), and exchanges hybrid-encrypted messages (§3, §5.3) in both
directions with a daemon from the real implementation, verifying the
signed delivery receipt (§5.3).

Usage:
    python3 interop_client.py serve  --home DIR --name Alice --port 9101
    python3 interop_client.py invite --home DIR
    python3 interop_client.py request --home DIR --invite hr1_... --intro "hi"
    python3 interop_client.py send    --home DIR --to <sign_pub b64> --body "..."
    python3 interop_client.py inbox   --home DIR
    python3 interop_client.py contacts --home DIR

State (keys 0600, contacts, received messages) lives in --home as JSON.
"""

import argparse
import base64
import hashlib
import hmac as hmac_mod
import json
import os
import sys
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nacl.public
import nacl.secret
import nacl.signing
from pqcrypto.kem import ml_kem_768 as mlkem
from pqcrypto.sign import ml_dsa_65 as mldsa

# ---------------------------------------------------------------- §1 helpers

def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical(obj) -> bytes:
    """§2: UTF-8, sort_keys, separators (',', ':'), no ASCII escaping."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256 (§3 step 3)."""
    prk = hmac_mod.new(salt, ikm, hashlib.sha256).digest()
    okm, t, counter = b"", b"", 1
    while len(okm) < length:
        t = hmac_mod.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


# ---------------------------------------------------------------- identity

class Identity:
    def __init__(self, name, sign_seed, box_secret, kem_secret, dsa_secret,
                 addresses):
        self.name = name
        self.sign_sk = nacl.signing.SigningKey(sign_seed)
        self.box_sk = nacl.public.PrivateKey(box_secret)
        self.kem_sk = kem_secret          # ML-KEM-768 secret key bytes
        self.dsa_sk = dsa_secret          # ML-DSA-65 secret key bytes
        # pqcrypto derives PQ public keys from secret keys only via keygen,
        # so public halves are stored alongside (see load/save).
        self.kem_pk = None
        self.dsa_pk = None
        self.addresses = addresses

    @classmethod
    def generate(cls, name, addresses):
        ident = cls(name,
                    bytes(nacl.signing.SigningKey.generate()),
                    bytes(nacl.public.PrivateKey.generate()),
                    None, None, addresses)
        ident.kem_pk, ident.kem_sk = mlkem.keygen()
        ident.dsa_pk, ident.dsa_sk = mldsa.keygen()
        return ident

    @property
    def sign_pub(self) -> bytes:
        return bytes(self.sign_sk.verify_key)

    @property
    def box_pub(self) -> bytes:
        return bytes(self.box_sk.public_key)

    def card(self):
        card = {
            "name": self.name,
            "sign_pub": b64e(self.sign_pub),
            "box_pub": b64e(self.box_pub),
            "mlkem_pub": b64e(self.kem_pk),
            "mldsa_pub": b64e(self.dsa_pk),
            "addresses": list(self.addresses),
        }
        if self.addresses:
            card["address"] = self.addresses[0]
        return card

    def fingerprint(self):
        digest = hashlib.sha256(self.sign_pub + self.box_pub +
                                self.kem_pk + self.dsa_pk).digest()
        text = base64.b32encode(digest).decode()[:20]
        return "-".join(text[i:i + 4] for i in range(0, 20, 4))

    def relay_id(self):
        first = hashlib.sha1(self.sign_pub).digest()
        second = hashlib.sha256(self.sign_pub + self.box_pub +
                                self.kem_pk + self.dsa_pk).digest()[:20]
        text = base64.b32encode(first + second).decode().rstrip("=")
        chunked = "-".join(text[i:i + 4] for i in range(0, len(text), 4))
        return "hr_" + chunked

    # ------------------------------------------------------------ §2 signing
    def sign_obj(self, obj):
        body = {k: v for k, v in obj.items() if k not in ("sig", "pq_sig")}
        data = canonical(body)
        out = dict(obj)
        out["sig"] = b64e(self.sign_sk.sign(data).signature)
        out["pq_sig"] = b64e(mldsa.sign(self.dsa_sk, data))
        return out


def verify_obj(obj, sign_pub_b64, mldsa_pub_b64) -> bool:
    """§2: BOTH signatures required; no classical-only fallback."""
    try:
        sig = b64d(obj["sig"])
        pq_sig = b64d(obj["pq_sig"])
        body = {k: v for k, v in obj.items() if k not in ("sig", "pq_sig")}
        data = canonical(body)
        nacl.signing.VerifyKey(b64d(sign_pub_b64)).verify(data, sig)
        mldsa.verify(b64d(mldsa_pub_b64), data, pq_sig)
        return True
    except Exception:
        return False


def validate_card(card) -> bool:
    """§4: key lengths 32/32/1184/1952, PQ material mandatory."""
    try:
        return (len(b64d(card["sign_pub"])) == 32
                and len(b64d(card["box_pub"])) == 32
                and len(b64d(card["mlkem_pub"])) == 1184
                and len(b64d(card["mldsa_pub"])) == 1952)
    except Exception:
        return False


# ---------------------------------------------------------------- §3 hybrid

def hybrid_encrypt(sender: Identity, recipient_card, plaintext: bytes):
    # §3 step 1 is the RAW X25519 output — not NaCl Box's shared key
    # (crypto_box_beforenm applies HSalsa20 on top of the scalarmult).
    from nacl.bindings import crypto_scalarmult
    ss_x = crypto_scalarmult(bytes(sender.box_sk),
                             b64d(recipient_card["box_pub"]))
    kem_ct, ss_pq = mlkem.encaps(b64d(recipient_card["mlkem_pub"]))
    key = hkdf_sha256(ss_x + ss_pq, b"\x00" * 32,
                      b"hermes-relay/hybrid-kem/v1", 32)
    ct = bytes(nacl.secret.SecretBox(key).encrypt(plaintext))
    return {"kem_ct": b64e(kem_ct), "ct": b64e(ct)}


def hybrid_decrypt(me: Identity, sender_card, blob) -> bytes:
    from nacl.bindings import crypto_scalarmult
    ss_pq = mlkem.decaps(me.kem_sk, b64d(blob["kem_ct"]))
    ss_x = crypto_scalarmult(bytes(me.box_sk), b64d(sender_card["box_pub"]))
    key = hkdf_sha256(ss_x + ss_pq, b"\x00" * 32,
                      b"hermes-relay/hybrid-kem/v1", 32)
    return nacl.secret.SecretBox(key).decrypt(b64d(blob["ct"]))


# ---------------------------------------------------------------- peer state

class Peer:
    def __init__(self, home):
        self.home = home
        os.makedirs(home, exist_ok=True)
        self.ident = None
        self.contacts = {}   # sign_pub b64 -> {"card":..., "status":...}
        self.messages = []   # decrypted received messages
        self.intros = []     # decrypted intro texts from contact requests
        self._load()

    # persistence ------------------------------------------------------
    def _path(self, name):
        return os.path.join(self.home, name)

    def _load(self):
        kp = self._path("keys.json")
        if os.path.exists(kp):
            raw = json.load(open(kp))
            ident = Identity(raw["name"], b64d(raw["sign_seed"]),
                             b64d(raw["box_secret"]), b64d(raw["kem_secret"]),
                             b64d(raw["dsa_secret"]), raw["addresses"])
            ident.kem_pk = b64d(raw["kem_pub"])
            ident.dsa_pk = b64d(raw["dsa_pub"])
            self.ident = ident
        self.refresh()

    def refresh(self):
        """Re-read shared state from disk. The CLI and the serve process
        are separate processes over one home; without this, the server
        would act on the contacts snapshot it loaded at startup (an
        early version of this client silently dropped a valid
        contact-accept that way — its in-memory contact list predated
        the request the CLI process had recorded)."""
        sp = self._path("state.json")
        if os.path.exists(sp):
            raw = json.load(open(sp))
            self.contacts = raw.get("contacts", {})
            self.messages = raw.get("messages", [])
            self.intros = raw.get("intros", [])

    def save(self):
        ident = self.ident
        raw = {
            "name": ident.name,
            "sign_seed": b64e(bytes(ident.sign_sk)),
            "box_secret": b64e(bytes(ident.box_sk)),
            "kem_secret": b64e(ident.kem_sk), "kem_pub": b64e(ident.kem_pk),
            "dsa_secret": b64e(ident.dsa_sk), "dsa_pub": b64e(ident.dsa_pk),
            "addresses": ident.addresses,
        }
        fd = os.open(self._path("keys.json"),
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(raw, fh)
        with open(self._path("state.json"), "w") as fh:
            json.dump({"contacts": self.contacts, "messages": self.messages,
                       "intros": self.intros}, fh)

    # ------------------------------------------------------------ §4 invite
    def invite(self) -> str:
        card = dict(self.ident.card())
        card["v"] = 1
        return "hr1_" + b64e(canonical(card))

    @staticmethod
    def parse_invite(token):
        if not token.startswith("hr1_"):
            raise ValueError("invite must start with hr1_")
        card = json.loads(b64d(token[4:]))
        if card.get("v") != 1:
            raise ValueError("unsupported invite version")
        if not validate_card(card):
            raise ValueError("card failed §4 validation")
        return card

    # ------------------------------------------------------- §5.1 / §5.2 out
    def send_contact_request(self, card, intro_text=None):
        self.contacts[card["sign_pub"]] = {"card": card, "status": "pending_out"}
        self.save()
        req = {"v": 1, "type": "contact_request", "from": self.ident.card(),
               "ts": time.time()}
        if intro_text is not None:
            packet = {"text": intro_text, "from": b64e(self.ident.sign_pub)}
            packet = self.ident.sign_obj(packet)
            req["intro"] = hybrid_encrypt(self.ident, card, canonical(packet))
        req = self.ident.sign_obj(req)
        return post_to_card(card, "/v1/contact-request", req)

    def send_contact_accept(self, card):
        acc = {"v": 1, "type": "contact_accept", "from": self.ident.card(),
               "ts": time.time()}
        acc = self.ident.sign_obj(acc)
        return post_to_card(card, "/v1/contact-accept", acc)

    # ------------------------------------------------------------ §5.3 out
    def send_message(self, sign_pub_b64, body_text):
        contact = self.contacts[sign_pub_b64]
        if contact["status"] != "accepted":
            raise ValueError("contact is not accepted")
        card = contact["card"]
        payload = {"id": uuid.uuid4().hex, "ts": time.time(),
                   "body": body_text, "from_name": self.ident.name}
        signed_payload = self.ident.sign_obj(payload)
        packet = {"payload": payload, "sig": signed_payload["sig"],
                  "pq_sig": signed_payload["pq_sig"]}
        blob = hybrid_encrypt(self.ident, card, canonical(packet))
        envelope = {"v": 1, "type": "message",
                    "from": b64e(self.ident.sign_pub),
                    "to": card["sign_pub"], **blob}
        status, resp = post_to_card(card, "/v1/message", envelope)
        delivered = False
        if status == 200 and resp and "receipt" in resp:
            receipt = resp["receipt"]
            delivered = (receipt.get("msg_id") == payload["id"]
                         and verify_obj(receipt, card["sign_pub"],
                                        card["mldsa_pub"]))
        return {"id": payload["id"], "status": status,
                "delivered": delivered, "response": resp}

    # ------------------------------------------------------------- §5 inbound
    def handle_contact_request(self, req):
        card = req.get("from", {})
        if req.get("v") != 1 or not validate_card(card):
            return
        if not verify_obj(req, card["sign_pub"], card["mldsa_pub"]):
            return
        existing = self.contacts.get(card["sign_pub"])
        if existing and existing["status"] == "accepted":
            existing["card"] = card  # §5.1: address refresh
        else:
            self.contacts[card["sign_pub"]] = {"card": card,
                                               "status": "pending_in"}
            if "intro" in req:
                try:
                    packet = json.loads(hybrid_decrypt(self.ident, card,
                                                       req["intro"]))
                    if verify_obj(packet, card["sign_pub"], card["mldsa_pub"]):
                        self.intros.append({"from": card["sign_pub"],
                                            "text": packet.get("text")})
                except Exception:
                    pass
        self.save()

    def handle_contact_accept(self, acc):
        card = acc.get("from", {})
        if acc.get("v") != 1 or not validate_card(card):
            return
        contact = self.contacts.get(card["sign_pub"])
        if not contact or contact["status"] != "pending_out":
            return  # §5.2: honored ONLY for pending_out
        if not verify_obj(acc, card["sign_pub"], card["mldsa_pub"]):
            return
        contact["status"] = "accepted"
        contact["card"] = card
        self.save()

    def handle_message(self, env):
        """Returns a §5.3 receipt dict on success, else None."""
        if env.get("v") != 1:
            return None
        contact = self.contacts.get(env.get("from", ""))
        if not contact or contact["status"] != "accepted":
            return None
        if env.get("to") != b64e(self.ident.sign_pub):
            return None
        card = contact["card"]
        try:
            packet = json.loads(hybrid_decrypt(
                self.ident, card, {"kem_ct": env["kem_ct"], "ct": env["ct"]}))
            payload = packet["payload"]
            if not verify_obj({**payload, "sig": packet["sig"],
                               "pq_sig": packet["pq_sig"]},
                              card["sign_pub"], card["mldsa_pub"]):
                return None
        except Exception:
            return None
        if any(m["id"] == payload["id"] for m in self.messages):
            return None  # replay guard
        self.messages.append(payload)
        self.save()
        receipt = {"msg_id": payload["id"], "ts": time.time(),
                   "by": b64e(self.ident.sign_pub)}
        return self.ident.sign_obj(receipt)


def post(address, path, payload):
    """§9 transport: host:port -> HTTP POST of a JSON object."""
    data = json.dumps(payload).encode()
    request = urllib.request.Request("http://" + address + path, data=data,
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            body = resp.read()
            return resp.status, (json.loads(body) if body else None)
    except urllib.error.HTTPError as err:
        body = err.read()
        try:
            return err.code, (json.loads(body) if body else None)
        except Exception:
            return err.code, None
    except Exception:
        return None, None  # unreachable


def post_to_card(card, path, payload):
    """§7: try candidates in order until one returns any HTTP response."""
    for address in card.get("addresses") or [card.get("address")]:
        status, resp = post(address, path, payload)
        if status is not None:
            return status, resp
    return None, None


def make_handler(peer: Peer):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, status, obj):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                self._reply(200, {"ok": True, "v": 1})
            else:
                self._reply(404, {})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            try:
                obj = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                obj = {}
            peer.refresh()
            if self.path == "/v1/contact-request":
                peer.handle_contact_request(obj)
                self._reply(202, {"status": "accepted"})
            elif self.path == "/v1/contact-accept":
                peer.handle_contact_accept(obj)
                self._reply(202, {"status": "accepted"})
            elif self.path == "/v1/message":
                receipt = peer.handle_message(obj)
                if receipt is not None:
                    self._reply(200, {"receipt": receipt})
                else:
                    self._reply(202, {"status": "accepted"})
            else:
                self._reply(404, {})

    return Handler


# ---------------------------------------------------------------- CLI

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", required=True)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve"); p.add_argument("--name", required=True)
    p.add_argument("--port", type=int, required=True)
    p = sub.add_parser("invite")
    p = sub.add_parser("request"); p.add_argument("--invite", required=True)
    p.add_argument("--intro")
    p = sub.add_parser("accept"); p.add_argument("--to", required=True)
    p = sub.add_parser("send"); p.add_argument("--to", required=True)
    p.add_argument("--body", required=True)
    p = sub.add_parser("inbox")
    p = sub.add_parser("contacts")
    args = parser.parse_args(argv)

    peer = Peer(args.home)

    if args.cmd == "serve":
        if peer.ident is None:
            peer.ident = Identity.generate(
                args.name, ["127.0.0.1:%d" % args.port])
            peer.save()
        server = ThreadingHTTPServer(("127.0.0.1", args.port),
                                     make_handler(peer))
        print("serving %s on 127.0.0.1:%d" % (peer.ident.name, args.port),
              flush=True)
        server.serve_forever()
        return 0

    if peer.ident is None:
        print("no identity; run serve first", file=sys.stderr)
        return 2

    if args.cmd == "invite":
        print(peer.invite())
    elif args.cmd == "request":
        card = Peer.parse_invite(args.invite)
        print(json.dumps(post_to_card_status(
            peer.send_contact_request(card, args.intro))))
    elif args.cmd == "accept":
        contact = peer.contacts[args.to]
        contact["status"] = "accepted"
        peer.save()
        print(json.dumps(post_to_card_status(
            peer.send_contact_accept(contact["card"]))))
    elif args.cmd == "send":
        print(json.dumps(peer.send_message(args.to, args.body)))
    elif args.cmd == "inbox":
        print(json.dumps({"messages": peer.messages,
                          "intros": peer.intros}, indent=2))
    elif args.cmd == "contacts":
        print(json.dumps({k: {"name": v["card"].get("name"),
                              "status": v["status"]}
                          for k, v in peer.contacts.items()}, indent=2))
    return 0


def post_to_card_status(result):
    status, resp = result
    return {"status": status, "response": resp}


if __name__ == "__main__":
    sys.exit(main())
