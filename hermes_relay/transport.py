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

import json
import urllib.error
import urllib.request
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
