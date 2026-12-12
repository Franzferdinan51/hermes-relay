"""Pluggable transports.

Everything above this layer — crypto, contacts, store, protocol objects —
is transport-agnostic. A transport's whole job is:

    send(address, path, payload) -> (http_like_status | None, body | None)

``address`` is an opaque string owned by the transport. The v1 transport
(:class:`HttpTransport`) interprets it as ``host:port`` and speaks plain
HTTP+JSON. A future Bluetooth LE mesh transport (see the roadmap in
README.md / docs/PROTOCOL.md) can interpret addresses its own way and slot
in here without touching identity, crypto, contacts, or any interface.

Design note borrowed from BitChat (public domain / Unlicense): it treats
transport selection as a routing problem above the crypto layer — mesh,
internet relays, and store-and-forward couriers all carry the same sealed
envelopes. hermes-relay v1 ships exactly one transport (direct IP) plus
local store-and-forward, but the seam is in the same place.
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Protocol


class Transport(Protocol):
    """Structural interface every transport implements."""

    name: str

    def send(self, address: str, path: str, payload: dict,
             timeout: float = 10.0) -> tuple[int | None, dict | None]:
        """Deliver *payload* to *path* on the peer at *address*.

        Returns (status, parsed_body). (None, None) means unreachable —
        callers treat that as "queue and retry", never as an error worth
        showing the user beyond a queued status.
        """
        ...


class HttpTransport:
    """v1 transport: direct HTTP POSTs of JSON between user-run daemons.

    Intended for any IP reachability: loopback, LAN addresses, public
    host:port (port-forwarded), or any VPN's addresses. Addressing is
    deliberately generic — there is no dependency on any specific VPN or
    network product. The channel itself is unauthenticated by design:
    authenticity comes from Ed25519 signatures and confidentiality from
    NaCl Box, both inside the payload. (A VPN adds channel encryption on
    top for free, but is never required.)
    """

    name = "http"

    def send(self, address: str, path: str, payload: dict,
             timeout: float = 10.0) -> tuple[int | None, dict | None]:
        url = f"http://{address}{path}"
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"},
            method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw) if raw else None
            except Exception:
                return exc.code, None
        except Exception:
            return None, None  # offline — caller queues


#: scheme prefix -> transport instance. v1: bare "host:port" and "http:".
TRANSPORTS: dict[str, Transport] = {"http": HttpTransport()}


def get_transport(address: str) -> Transport:
    """Pick the transport for an address. Unknown schemes fall back to
    HTTP so a mistyped address fails as 'unreachable', not a crash."""
    scheme = address.split(":", 1)[0].lower() if ":" in address else "http"
    return TRANSPORTS.get(scheme, TRANSPORTS["http"])


def send(address: str, path: str, payload: dict,
         timeout: float = 10.0) -> tuple[int | None, dict | None]:
    """Route a payload through the transport matching *address*."""
    transport = get_transport(address)
    if isinstance(transport, HttpTransport) and address.startswith("http:"):
        address = address.split(":", 1)[1].lstrip("/")
    return transport.send(address, path, payload, timeout=timeout)


def send_first(addresses, path: str, payload: dict,
               timeout: float = 10.0) -> tuple[int | None, dict | None]:
    """Try each candidate address in order; return the first result where
    the peer actually answered (any HTTP status). (None, None) if every
    candidate is unreachable — the store-and-forward case."""
    for address in addresses or []:
        if not address:
            continue
        status, body = send(address, path, payload, timeout=timeout)
        if status is not None:
            return status, body
    return None, None


# ---------------------------------------------------------------------------
# Attachment blob transfer (§5.5): raw streamed bodies, never JSON.
# The ticket rides in a header; the body is the ciphertext file itself,
# streamed from disk in blocks — a 500 MB video is never in memory and
# never base64'd.
# ---------------------------------------------------------------------------

def _host_port(address: str) -> tuple[str, int]:
    if address.startswith("http:"):
        address = address.split(":", 1)[1].lstrip("/")
    host, _, port = address.rpartition(":")
    return host, int(port or 80)


def send_blob(address: str, ticket: dict, blob_path, size: int,
              timeout: float = 300.0) -> tuple[int | None, dict | None]:
    """Stream the ciphertext file at *blob_path* to POST /v1/blob on
    one peer address, authorized by the dual-signed *ticket*.
    Returns (status, parsed_body) like :func:`send`."""
    from .crypto import b64e, canonical_json
    host, port = _host_port(address)
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        with open(blob_path, "rb") as fin:
            conn.putrequest("POST", "/v1/blob")
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(size))
            conn.putheader("X-Relay-Ticket",
                           b64e(canonical_json(ticket)))
            conn.endheaders()
            while True:
                chunk = fin.read(1 << 18)
                if not chunk:
                    break
                conn.send(chunk)
        resp = conn.getresponse()
        raw = resp.read()
        try:
            return resp.status, (json.loads(raw) if raw else None)
        except Exception:
            return resp.status, None
    except Exception:
        return None, None  # offline — caller queues
    finally:
        conn.close()


def deliver_blob(addresses, ticket: dict, blob_path, size: int,
                 timeout: float = 300.0) -> str:
    """Push one blob to a peer, store-and-forward style.

    Returns ``"ok"`` (the peer has the blob — it either already stored
    it, per the signed /v1/blob-check, or accepted the upload),
    ``"retry"`` (nobody answered; queue and try again later), or
    ``"unsupported"`` (a peer answered but predates blob support —
    its daemon 404s the check; the caller should still send the text
    envelope, whose attachments that peer will simply not show)."""
    for address in addresses or []:
        if not address:
            continue
        status, body = send(address, "/v1/blob-check", ticket,
                            timeout=15.0)
        if status is None:
            continue  # unreachable — try the next candidate
        if status == 404:
            return "unsupported"
        if status != 200 or not isinstance(body, dict):
            continue  # answered but refused (202) — no upload to a
            # daemon that won't authorize it; another address may differ
        if body.get("have"):
            return "ok"
        up_status, _ = send_blob(address, ticket, blob_path, size,
                                 timeout=timeout)
        if up_status == 200:
            return "ok"
    return "retry"
