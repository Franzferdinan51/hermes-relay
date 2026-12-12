"""Add-by-ID discovery: Relay IDs + endpoint records on the Mainline DHT.

The problem this solves: in v1, adding someone meant handing them an
invite containing your IP addresses — your IP was the forward-facing
way to reach you. IPs are still the under-the-hood transport, but they
are no longer what a user hands out. What you hand out is your
**Relay ID**.

Relay ID format
---------------
``hr_`` + base32 of a 40-byte payload, chunked in groups of 4:

    payload = SHA-1(sign_pub)  ‖  SHA-256(sign‖box‖mlkem‖mldsa)[0:20]
              └─ 20 B ─┘          └─ 20 B commitment ─┘

* The first half is the **DHT lookup key**. BEP 44 mutable items are
  addressed by SHA-1 of the publisher's Ed25519 key, so a pure hash of
  the identity could never be located in the DHT — the ID has to carry
  the lookup key itself. SHA-1(sign_pub) is not secret: it is the
  address every DHT node sees for the item anyway.
* The second half is a **commitment to the full key set** (the same
  digest the human fingerprint is printed from, truncated to 160 bits).
  A record only resolves for an ID if its four public keys hash to
  exactly this commitment — a record for different keys can never
  resolve for your ID, whoever publishes it.

Endpoint records
----------------
The daemon periodically publishes a **dual-signed endpoint record**
(the owner's full public card + addresses + timestamps) under its own
key. Lookup by Relay ID fetches the record and verifies, in order:

  1. the record's stated Relay ID equals the queried ID;
  2. SHA-1(sign_pub) and the key commitment match the ID's payload;
  3. BOTH signatures verify (Ed25519 + ML-DSA-65 — the PQ half cannot
     be stripped, same downgrade-resistance rule as everywhere else);
  4. the record is fresh: ``exp`` in the future, ``ts`` not implausibly
     ahead of our clock.

Records live 1 hour and are refreshed every 10 minutes while the
daemon runs, so a stale record ages out on its own; the BEP 44
sequence number on the mutable pointer also stops DHT nodes from
rolling the pointer back to an older manifest.

On the wire (Mainline DHT, BEP 44) the record is ~9 KB — far over the
1000-byte BEP 44 value limit — so it is stored as content-addressed
**immutable** chunks (target = SHA-1 of the chunk), with a small
**mutable** item under the owner's key pointing at the chunk hashes.
Authenticity never comes from the DHT: it comes from the record's own
dual signatures, checked after reassembly.

If the DHT is unreachable, every function here degrades to "not
found" / "not published" — invites and direct addresses keep working
exactly as in v1. Discovery is an addition, never a dependency.

Honesty box (also in README/PROTOCOL): DHT discovery removes *handing
out* your IP. It does NOT hide your IP from the DHT or from contacts
you connect to (your daemon's advertised addresses are in the signed
record, and direct connections reveal IPs as always), and it does NOT
punch NAT — a daemon still needs at least one reachable advertised
address for peers to connect to.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import threading
import time

import nacl.signing

from . import PROTOCOL_VERSION
from .crypto import b64d, canonical_json, verify_dual

RELAY_ID_PREFIX = "hr_"
RECORD_TYPE = "endpoint_record"
RECORD_TTL_SECS = 3600          # endpoint records live one hour
REFRESH_SECS = 600              # daemons re-publish every 10 minutes
MAX_CLOCK_SKEW = 600            # accept ts up to 10 min ahead of our clock

_ID_PAYLOAD_LEN = 40            # 20 B lookup key + 20 B commitment


# ---------------------------------------------------------------------------
# Relay IDs
# ---------------------------------------------------------------------------

def _id_payload(sign_pub: bytes, box_pub: bytes, mlkem_pub: bytes,
                mldsa_pub: bytes) -> bytes:
    lookup = hashlib.sha1(sign_pub).digest()
    commit = hashlib.sha256(
        sign_pub + box_pub + mlkem_pub + mldsa_pub).digest()[:20]
    return lookup + commit


def relay_id_from_pubs(sign_pub: bytes, box_pub: bytes,
                       mlkem_pub: bytes, mldsa_pub: bytes) -> str:
    raw = base64.b32encode(
        _id_payload(sign_pub, box_pub, mlkem_pub, mldsa_pub)
    ).decode("ascii").rstrip("=")
    return RELAY_ID_PREFIX + "-".join(
        raw[i:i + 4] for i in range(0, len(raw), 4))


def identity_relay_id(identity) -> str:
    return relay_id_from_pubs(identity.sign_pub, identity.box_pub,
                              identity.mlkem_pk, identity.mldsa_pk)


def card_relay_id(card: dict) -> str:
    return relay_id_from_pubs(b64d(card["sign_pub"]), b64d(card["box_pub"]),
                              b64d(card["mlkem_pub"]),
                              b64d(card["mldsa_pub"]))


def parse_relay_id(text: str) -> tuple[bytes, bytes]:
    """Parse a Relay ID into (dht_target, key_commitment).

    Tolerant of case, dashes and surrounding whitespace; strict about
    everything else. Raises ValueError on anything malformed."""
    if not isinstance(text, str):
        raise ValueError("relay id must be text")
    token = text.strip().lower()
    if not token.startswith(RELAY_ID_PREFIX):
        raise ValueError("not a relay id (missing hr_ prefix)")
    body = token[len(RELAY_ID_PREFIX):].replace("-", "").upper()
    try:
        payload = base64.b32decode(body + "=" * (-len(body) % 8))
    except Exception as exc:
        raise ValueError(f"invalid relay id encoding: {exc}") from exc
    if len(payload) != _ID_PAYLOAD_LEN:
        raise ValueError("invalid relay id length")
    return payload[:20], payload[20:]


def is_relay_id(text) -> bool:
    try:
        parse_relay_id(text)
        return True
    except (ValueError, TypeError):
        return False


def normalize_relay_id(text: str) -> str:
    """Canonical (chunked, lowercase-prefix) form of a Relay ID."""
    target, commit = parse_relay_id(text)
    raw = base64.b32encode(target + commit).decode("ascii").rstrip("=")
    return RELAY_ID_PREFIX + "-".join(
        raw[i:i + 4] for i in range(0, len(raw), 4))


# ---------------------------------------------------------------------------
# Endpoint records
# ---------------------------------------------------------------------------

def build_endpoint_record(identity, addresses, seq: int | None = None,
                          now: float | None = None) -> dict:
    """The dual-signed record a daemon publishes for its Relay ID."""
    now = time.time() if now is None else now
    record = {
        "v": PROTOCOL_VERSION,
        "type": RECORD_TYPE,
        "relay_id": identity_relay_id(identity),
        "name": identity.name,
        "sign_pub": identity.sign_pub_b64,
        "box_pub": identity.box_pub_b64,
        "mlkem_pub": identity.mlkem_pub_b64,
        "mldsa_pub": identity.mldsa_pub_b64,
        "addresses": [a for a in (addresses or []) if a],
        "ts": now,
        "exp": now + RECORD_TTL_SECS,
        "seq": int(seq if seq is not None else now),
    }
    record.update(identity.sign_dual(record))
    return record


def verify_endpoint_record(record: dict, relay_id: str,
                           now: float | None = None) -> dict:
    """Verify a fetched endpoint record against the Relay ID it was
    looked up by. Returns the peer card (public_card shape + addresses)
    on success; raises ValueError with a reason on any failure. Every
    check is mandatory — there is no partial credit."""
    from .protocol import valid_card
    now = time.time() if now is None else now
    target, commit = parse_relay_id(relay_id)
    if not isinstance(record, dict) or record.get("type") != RECORD_TYPE \
            or record.get("v") != PROTOCOL_VERSION:
        raise ValueError("not an endpoint record")
    if record.get("relay_id") != normalize_relay_id(relay_id):
        raise ValueError("record is for a different relay id")
    card = {k: record.get(k, "") for k in
            ("sign_pub", "box_pub", "mlkem_pub", "mldsa_pub")}
    if not valid_card(card):
        raise ValueError("record carries invalid key material")
    sign_pub = b64d(card["sign_pub"])
    if hashlib.sha1(sign_pub).digest() != target:
        raise ValueError("record signer does not match the id lookup key")
    digest = hashlib.sha256(
        sign_pub + b64d(card["box_pub"]) + b64d(card["mlkem_pub"])
        + b64d(card["mldsa_pub"])).digest()
    if digest[:20] != commit:
        raise ValueError("record keys do not match the id commitment")
    if not verify_dual(card["sign_pub"], card["mldsa_pub"], record,
                       record.get("sig", ""), record.get("pq_sig", "")):
        raise ValueError("record signature verification failed")
    if float(record.get("exp", 0)) <= now:
        raise ValueError("record expired")
    if float(record.get("ts", 0)) > now + MAX_CLOCK_SKEW:
        raise ValueError("record timestamp is implausibly in the future")
    if float(record.get("exp", 0)) - float(record.get("ts", 0)) \
            > RECORD_TTL_SECS + MAX_CLOCK_SKEW:
        raise ValueError("record lifetime exceeds the protocol maximum")
    addresses = [a for a in (record.get("addresses") or []) if a]
    return {
        "name": record.get("name", ""),
        "sign_pub": card["sign_pub"], "box_pub": card["box_pub"],
        "mlkem_pub": card["mlkem_pub"], "mldsa_pub": card["mldsa_pub"],
        "addresses": addresses,
        "address": addresses[0] if addresses else "",
        "seq": record.get("seq"),
    }


def resolve_card(backend, relay_id: str, now: float | None = None):
    """Lookup + verify. Returns the peer card, or None for ANY failure
    (DHT down, not found, forged, stale) — callers fall back to the
    invite flow, so failure modes must not leak distinctions here."""
    if backend is None:
        return None
    try:
        record = backend.lookup(relay_id)
        if record is None:
            return None
        return verify_endpoint_record(record, relay_id, now=now)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------

class NullDiscovery:
    """Discovery disabled/unavailable: publishes nothing, finds nothing."""

    name = "none"

    def publish(self, identity, record) -> bool:
        return False

    def lookup(self, relay_id):
        return None

    def available(self) -> bool:
        return False


class FakeDHT:
    """In-memory stand-in implementing the same publish/lookup contract
    as the real Mainline backend, so the test suite stays hermetic.

    Records are keyed by the same DHT target the real network would
    use, and the BEP 44 rule that a lower sequence never replaces a
    higher one is enforced — tests can therefore exercise forgery,
    staleness and rollback against realistic semantics. ``inject`` is a
    test hook that plants a record under an arbitrary ID's target,
    bypassing the publisher-side checks, exactly as a hostile DHT node
    (or a hostile publisher with a different key) could.
    """

    name = "fake"

    def __init__(self):
        self._items: dict[bytes, dict] = {}
        self.down = False
        self.published: list[dict] = []

    def publish(self, identity, record) -> bool:
        if self.down:
            return False
        target, _ = parse_relay_id(record["relay_id"])
        old = self._items.get(target)
        if old is not None and int(old.get("seq", 0)) > int(record["seq"]):
            return False
        self._items[target] = json.loads(canonical_json(record))
        self.published.append(record)
        return True

    def lookup(self, relay_id):
        if self.down:
            return None
        try:
            target, _ = parse_relay_id(relay_id)
        except ValueError:
            return None
        record = self._items.get(target)
        return json.loads(canonical_json(record)) if record else None

    # -- test hooks -------------------------------------------------------
    def inject(self, relay_id: str, record: dict):
        target, _ = parse_relay_id(relay_id)
        self._items[target] = record

    def available(self) -> bool:
        return not self.down


# ---------------------------------------------------------------------------
# Mainline DHT backend (BEP 44) — the real network.
#
# Wire layout for one endpoint record (~9 KB of canonical JSON):
#   * the record bytes are split into <=900-byte chunks; each chunk is
#     stored as an IMMUTABLE item (target = SHA-1 of the bencoded
#     chunk value, per BEP 44);
#   * one MUTABLE item under the owner's signing key (target =
#     SHA-1(sign_pub), exactly the Relay ID's lookup half) holds a
#     manifest: {seq, n, len, exp, h: concatenated chunk SHA-1s}.
# A lookup reads the manifest (verifying the BEP 44 signature and that
# SHA-1(k) is the queried target), fetches the chunks (verifying each
# chunk's SHA-1), reassembles the record, and hands it to the same
# verify_endpoint_record() every backend goes through.
#
# This client is deliberately small: iterative find_node over UDP,
# per-query timeouts, an overall deadline per operation, and total
# failure tolerance — any error at all reads as "not published / not
# found", and the caller falls back to invites. It runs in the daemon's
# background thread; it must never hang or crash the daemon.
# ---------------------------------------------------------------------------

_CHUNK_SIZE = 900
_MAX_CHUNKS = 16
_BOOTSTRAP = (("router.bittorrent.com", 6881),
              ("router.utorrent.com", 6881),
              ("dht.transmissionbt.com", 6881),
              ("dht.libtorrent.org", 25401))


def _bencode(value) -> bytes:
    if isinstance(value, int):
        return b"i" + str(value).encode() + b"e"
    if isinstance(value, bytes):
        return str(len(value)).encode() + b":" + value
    if isinstance(value, str):
        return _bencode(value.encode())
    if isinstance(value, (list, tuple)):
        return b"l" + b"".join(_bencode(v) for v in value) + b"e"
    if isinstance(value, dict):
        items = sorted(value.items(),
                       key=lambda kv: kv[0] if isinstance(kv[0], bytes)
                       else kv[0].encode())
        out = b"d"
        for key, val in items:
            out += _bencode(key if isinstance(key, bytes)
                            else str(key).encode())
            out += _bencode(val)
        return out + b"e"
    raise TypeError(f"cannot bencode {type(value)}")


def _bdecode(data: bytes, i: int = 0):
    if data[i:i + 1] == b"i":
        j = data.index(b"e", i)
        return int(data[i + 1:j]), j + 1
    if data[i:i + 1] == b"l":
        out, i = [], i + 1
        while data[i:i + 1] != b"e":
            val, i = _bdecode(data, i)
            out.append(val)
        return out, i + 1
    if data[i:i + 1] == b"d":
        out, i = {}, i + 1
        while data[i:i + 1] != b"e":
            key, i = _bdecode(data, i)
            val, i = _bdecode(data, i)
            out[key] = val
        return out, i + 1
    j = data.index(b":", i)
    size = int(data[i:j])
    return data[j + 1:j + 1 + size], j + 1 + size


def _immutable_target(chunk: bytes) -> bytes:
    """BEP 44 immutable target: SHA-1 of the BENCODED value, not of the
    raw bytes — the spec hashes the value as it appears on the wire
    (length prefix included). Getting this wrong stores chunks where
    no lookup will ever find them."""
    return hashlib.sha1(_bencode(chunk)).digest()


def _distance(node_id: bytes, target: bytes) -> int:
    return int.from_bytes(bytes(a ^ b for a, b in zip(node_id, target)),
                          "big")


def _parse_nodes(blob: bytes):
    out = []
    for off in range(0, len(blob) - 25, 26):
        entry = blob[off:off + 26]
        out.append((entry[:20], socket.inet_ntoa(entry[20:24]),
                    struct.unpack(">H", entry[24:26])[0]))
    return out


class MainlineDHT:
    """Minimal BEP 44 client against the public Mainline DHT."""

    name = "mainline"

    def __init__(self, timeout: float = 1.5, deadline: float = 25.0):
        self.timeout = timeout
        self.deadline = deadline
        self._node_id = os.urandom(20)
        self._seq: dict[bytes, int] = {}
        self._lock = threading.Lock()

    # -- KRPC plumbing ----------------------------------------------------
    def _query(self, addr, query: str, args: dict):
        """One KRPC round trip; returns the response dict or None."""
        tid = os.urandom(2)
        packet = _bencode({b"t": tid, b"y": b"q", b"q": query.encode(),
                           b"a": args})
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(self.timeout)
            sock.sendto(packet, addr)
            raw, _ = sock.recvfrom(4096)
            msg, _ = _bdecode(raw)
            if msg.get(b"y") != b"r" or msg.get(b"t") != tid:
                return None
            return msg.get(b"r") or {}
        except Exception:
            return None
        finally:
            sock.close()

    def _seed_addrs(self):
        """Bootstrap addresses, IPv4 only. This client speaks UDP/IPv4;
        an unrestricted getaddrinfo happily returns an AAAA record
        first on dual-stack resolvers, and those seeds then fail every
        sendto on the AF_INET socket — silently halving the bootstrap
        set. Ask for A records explicitly and keep all of them."""
        seeds = []
        for host, port in _BOOTSTRAP:
            try:
                infos = socket.getaddrinfo(host, port, socket.AF_INET,
                                           socket.SOCK_DGRAM)
            except Exception:
                continue
            for info in infos:
                addr = (info[4][0], info[4][1])
                if addr not in seeds:
                    seeds.append(addr)
        return seeds

    def _closest(self, target: bytes, want_values: bool = False,
                 stop_on_value: bool = False):
        """Iterative find_node/get toward *target*.

        Returns (nodes, values): nodes is a list of up to 16
        (node_id, host, port, token) sorted by distance (tokens from
        responses, needed for puts); values collects any BEP 44 `r`
        dicts that carried a ``v`` (for gets).

        The walk terminates Kademlia-style, with one hard-won
        refinement: convergence is judged on the closest nodes that
        actually RESPONDED, not merely those queried. Around an
        unpopular target the routing-table entries are
        disproportionately stale — a shortlist can be half dead
        nodes — and counting dead nodes as "done" stops the walk
        before it reaches the live nodes that hold (or should hold)
        the item; that is exactly how the first live publishes ended
        up stored on almost nobody. So: dead candidates are skipped
        over, and the walk stops once the 8 closest responders are
        all queried and nothing unqueried is closer than the 8th of
        them (or the frontier runs out, or the deadline hits).
        Queries go out alpha=5 at a time in parallel so a round costs
        one timeout, not five. With stop_on_value, the walk breaks
        as soon as any response carries a value — right for immutable
        gets (content-addressed: any copy is the right copy); mutable
        gets deliberately do NOT use it, so the highest-seq manifest
        wins instead of the first one stumbled upon."""
        from concurrent.futures import ThreadPoolExecutor
        known: dict[bytes, tuple] = {}
        addr_id: dict[tuple, bytes | None] = {}
        for addr in self._seed_addrs():
            addr_id[addr] = None      # id unknown until it answers
        queried: set = set()
        responded: set = set()
        values: list[dict] = []
        end = time.time() + self.deadline

        def probe(addr):
            args = {b"id": self._node_id, b"target": target}
            resp = self._query(addr,
                               "get" if want_values else "find_node",
                               args)
            return addr, resp

        with ThreadPoolExecutor(max_workers=5) as pool:
            while time.time() < end and len(queried) < 128:
                # Next batch: unqueried addresses, closest first
                # (addresses whose node id is not yet known — the
                # bootstrap seeds — go first; we cannot rank them).
                def rank(addr):
                    nid = addr_id.get(addr)
                    return -1 if nid is None else _distance(nid, target)

                frontier = [a for a in addr_id if a not in queried]
                frontier.sort(key=rank)
                batch = frontier[:5]
                if not batch:
                    break
                for addr in batch:
                    queried.add(addr)
                for addr, resp in pool.map(probe, batch):
                    if not resp:
                        continue
                    responded.add(addr)
                    nid = resp.get(b"id")
                    if nid and len(nid) == 20:
                        known[nid] = (nid, addr[0], addr[1],
                                      resp.get(b"token"))
                        addr_id[addr] = nid
                    if resp.get(b"v") is not None:
                        values.append(resp)
                    nodes = resp.get(b"nodes")
                    if nodes:
                        for nid2, host2, port2 in _parse_nodes(nodes):
                            if nid2 != self._node_id \
                                    and nid2 not in known:
                                known[nid2] = (nid2, host2, port2, None)
                                addr_id[(host2, port2)] = nid2
                if stop_on_value and values:
                    break
                # Convergence on live nodes: with >=8 responders, if
                # every known node closer than the 8th-closest
                # responder has been queried, the live shortlist can
                # no longer improve — stop.
                live = sorted(
                    (n for n in known.values()
                     if (n[1], n[2]) in responded),
                    key=lambda n: _distance(n[0], target))
                if len(live) >= 8:
                    kth = _distance(live[7][0], target)
                    if all(_distance(n[0], target) >= kth
                           or (n[1], n[2]) in queried
                           for n in known.values()):
                        break
        ordered = sorted(known.values(),
                         key=lambda n: _distance(n[0], target))
        # Responders first: they are the only nodes a put can use or
        # a get can learn from, whatever the raw distances say.
        ordered.sort(key=lambda n: (n[1], n[2]) not in responded)
        return ordered[:16], values

    # -- BEP 44 gets --------------------------------------------------------
    def _get_mutable(self, target: bytes):
        """Returns (k, seq, v) of the best (highest-seq) verified mutable
        item at *target*, or None."""
        _nodes, values = self._closest(target, want_values=True)
        best = None
        for resp in values:
            try:
                k, seq, v, sig = resp.get(b"k"), resp.get(b"seq"), \
                    resp.get(b"v"), resp.get(b"sig")
                if not k or v is None or sig is None or seq is None:
                    continue
                if hashlib.sha1(k).digest() != target:
                    continue
                signed = b"3:seqi" + str(seq).encode() + b"e1:v" \
                    + _bencode(v)
                nacl.signing.VerifyKey(k).verify(signed, sig)
                if best is None or seq > best[1]:
                    best = (k, seq, v)
            except Exception:
                continue
        return best

    def _get_immutable(self, target: bytes):
        _nodes, values = self._closest(target, want_values=True,
                                       stop_on_value=True)
        for resp in values:
            v = resp.get(b"v")
            if isinstance(v, bytes) \
                    and _immutable_target(v) == target:
                return v
        return None

    # -- BEP 44 puts --------------------------------------------------------
    def _harvest_token(self, addr, target: bytes):
        """Ask one node directly for a write token for *target*.

        BEP 44 tokens are issued per node, bound to the requester's
        IP, in response to a `get` (or get_peers). Nodes the walk only
        *learned about* from `nodes` blobs — or that it queried with
        find_node, whose responses carry no token — hold no token for
        us, and a put to them is not even attempted by well-behaved
        code (it would be rejected with error 203). The original
        client only kept tokens from the responses it happened to
        collect during the walk and selected its put candidates purely
        by distance, so on the real network the final closest set
        routinely carried zero tokens and NOT A SINGLE PUT WAS EVER
        SENT. Harvesting from each finalist immediately before the put
        is what libtorrent-style clients effectively do: the put set
        is the closest nodes, each freshly asked for its token."""
        resp = self._query(addr, "get",
                           {b"id": self._node_id, b"target": target})
        if resp:
            return resp.get(b"token")
        return None

    def _put(self, target: bytes, args_extra: dict) -> bool:
        from concurrent.futures import ThreadPoolExecutor
        nodes, _values = self._closest(target, want_values=True)
        # First pass: keep the tokens the walk already collected.
        # Second pass: harvest a fresh token from every finalist that
        # has none (in parallel — a dead finalist costs one timeout,
        # not one timeout each in series).
        missing = [(h, p) for _n, h, p, t in nodes if not t]
        harvested: dict[tuple, bytes] = {}
        if missing:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for addr, token in zip(
                        missing,
                        pool.map(lambda a: self._harvest_token(a, target),
                                 missing)):
                    if token:
                        harvested[addr] = token
        ok = False
        stored = 0
        for nid, host, port, token in nodes:
            if stored >= 8:
                break          # k=8 replicas is the BEP 44 convention
            token = token or harvested.get((host, port))
            if not token:
                continue
            args = {b"id": self._node_id, b"token": token}
            args.update(args_extra)
            if self._query((host, port), "put", args) is not None:
                ok = True
                stored += 1
        return ok

    def _put_immutable(self, chunk: bytes) -> bool:
        return self._put(_immutable_target(chunk), {b"v": chunk})

    def _put_mutable(self, identity, manifest: dict, seq: int) -> bool:
        sign_key = identity.sign_key
        k = bytes(sign_key.verify_key)
        signed = b"3:seqi" + str(seq).encode() + b"e1:v" \
            + _bencode(manifest)
        sig = bytes(sign_key.sign(signed).signature)
        args = {b"v": manifest, b"k": k, b"seq": seq, b"sig": sig}
        with self._lock:
            last = self._seq.get(k)
        if last is not None and seq > last:
            args[b"cas"] = last
        ok = self._put(hashlib.sha1(k).digest(), args)
        if ok:
            with self._lock:
                self._seq[k] = seq
        return ok

    # -- backend interface --------------------------------------------------
    def publish(self, identity, record) -> bool:
        try:
            raw = canonical_json(record)
            chunks = [raw[i:i + _CHUNK_SIZE]
                      for i in range(0, len(raw), _CHUNK_SIZE)]
            if len(chunks) > _MAX_CHUNKS:
                return False
            # Best effort per chunk, in parallel — each chunk routes to
            # a different part of the DHT, and serial traversals made a
            # single publication take minutes on a slow network.
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(self._put_immutable, chunks))
            manifest = {
                b"seq": int(record["seq"]),
                b"n": len(chunks),
                b"len": len(raw),
                b"exp": int(record["exp"]),
                b"h": b"".join(_immutable_target(c) for c in chunks),
            }
            return self._put_mutable(identity, manifest, int(record["seq"]))
        except Exception:
            return False

    def lookup(self, relay_id):
        try:
            target, _commit = parse_relay_id(relay_id)
            found = self._get_mutable(target)
            if found is None:
                return None
            _k, _seq, manifest = found
            count = int(manifest.get(b"n", 0))
            total = int(manifest.get(b"len", 0))
            hashes = manifest.get(b"h", b"")
            if not count or count > _MAX_CHUNKS \
                    or len(hashes) != 20 * count or total <= 0:
                return None
            parts = []
            for i in range(count):
                digest = hashes[i * 20:(i + 1) * 20]
                chunk = self._get_immutable(digest)
                if chunk is None:
                    return None
                parts.append(chunk)
            raw = b"".join(parts)
            if len(raw) != total:
                return None
            record = json.loads(raw)
            return record if isinstance(record, dict) else None
        except Exception:
            return None

    def available(self) -> bool:
        try:
            nodes, _ = self._closest(b"\x00" * 20)
            return bool(nodes)
        except Exception:
            return False


def default_backend():
    """The backend a real (non-test) client/daemon uses: the public
    Mainline DHT. Constructing it does no I/O."""
    return MainlineDHT()
