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
  GET /health          — {"ok": true, "v": 1}; reveals nothing else.

A background thread flushes the local outbox (store-and-forward): queued
messages are retried until a valid signed receipt comes back.

Binds 127.0.0.1 by default. Binding a routable address (LAN, public, VPN)
is an explicit opt-in at `init` time (or `config`), because the daemon is
the attack surface and localhost-only is the safe default. Addressing is
generic host:port — no dependency on any particular network or VPN.
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import PROTOCOL_VERSION
from .identity import DBFILE, load_identity_at, load_keyfile_at
from .protocol import (build_contact_accept, build_receipt, card_addresses,
                       delivery_addresses, open_message_envelope,
                       verify_contact_accept, verify_contact_request,
                       verify_receipt)
from .store import Store
from .transport import send_first

GENERIC_OK = {"status": "accepted"}       # deliberately uninformative
# Per-source-IP rate limits (per minute), checked BEFORE any signature
# verification so unauthenticated callers can't force expensive crypto.
RATE_LIMITS = {"contact-request": 10, "contact-accept": 10, "message": 120}
RATE_WINDOW = 60.0
RATE_STATE_CAP = 4096                      # bound limiter memory
MAX_PENDING_REQUESTS = 200
FLUSH_INTERVAL = 20.0


class RelayDaemon:
    def __init__(self, home, host: str | None = None, port: int | None = None,
                 flush_interval: float | None = None):
        self.home = Path(home)
        keyfile = load_keyfile_at(self.home)
        self.identity = load_identity_at(self.home)
        self.store = Store(self.home / DBFILE)
        self.host = host if host is not None else keyfile.get("bind", "127.0.0.1")
        self.port = port if port is not None else int(keyfile.get("port", 8799))
        self.flush_interval = flush_interval if flush_interval is not None \
            else float(keyfile.get("flush_interval_secs", FLUSH_INTERVAL))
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
        inner = open_message_envelope(self.identity, obj, contact)
        if inner is None:
            return 202, GENERIC_OK
        is_new = self.store.add_message(
            msg_id=inner["id"], peer=sender, direction="in",
            ts=float(inner.get("ts", time.time())), status="unread",
            wire_ct=json.dumps({"kem_ct": obj.get("kem_ct"),
                                "ct": obj.get("ct")}),
            peer_box=contact["box_pub"])
        receipt = build_receipt(self.identity, inner["id"])
        return 200, {"receipt": receipt}

    # ------------------------------------------------------------------
    # outbox flush (store-and-forward)
    # ------------------------------------------------------------------
    def flush_outbox_once(self) -> int:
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
            envelope = {
                "v": PROTOCOL_VERSION, "type": "message",
                "from": self.identity.sign_pub_b64, "to": msg["peer"],
                "kem_ct": blob.get("kem_ct"), "ct": blob.get("ct"),
            }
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
            self._client = RelayClient(self.home)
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
                    "inbox": client.inbox(limit=50, mark_read=False),
                }
            if method == "GET" and path == "/api/export":
                fmt = (query.get("format") or ["json"])[0]
                return 200, {"export": client.export(
                    fmt=fmt, query=(query.get("contact") or [None])[0])}
            if method != "POST":
                return 404, {"error": "not found"}
            if path == "/api/send":
                return 200, client.send(obj["contact"], obj["message"])
            if path == "/api/add":
                return 200, client.add_contact(obj["invite"],
                                               intro=obj.get("intro"))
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

            def do_POST(self):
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
