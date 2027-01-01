# hermes-relay wire protocol — v1

This spec is precise enough to implement a compatible client from
scratch. Reference implementation: the Python package in this repo.

Design lineage: the identity-without-a-registry, store-and-forward
courier, and copy/paste-invite patterns follow
[BitChat](https://github.com/permissionlesstech/bitchat) (Unlicense;
patterns credited, implementation original). Deliberate differences:
transport is IP (not Bluetooth mesh), the mutual-add gate is stricter
than open mesh channels, and signatures/KEM are hybrid classical+PQ
rather than Noise sessions.

## 1. Identity

An identity is four keypairs, generated locally, never registered
anywhere:

| key | algorithm | public | secret |
|---|---|---|---|
| sign | Ed25519 | 32 B | 32 B seed |
| box | X25519 | 32 B | 32 B |
| kem | ML-KEM-768 (FIPS 203) | 1184 B | 2400 B |
| dsa | ML-DSA-65 (FIPS 204) | 1952 B | 4032 B |

**Fingerprint** (human comparison): `SHA-256(sign_pub ‖ box_pub ‖
mlkem_pub ‖ mldsa_pub)`, base32, first 20 chars grouped `XXXX-XXXX-
XXXX-XXXX-XXXX`.

**Relay ID** (shareable address-free identifier, §12): `hr_` + base32
of `SHA-1(sign_pub) ‖ SHA-256(sign_pub ‖ box_pub ‖ mlkem_pub ‖
mldsa_pub)[0:20]`, chunked in groups of 4. The first half is the DHT
lookup key (BEP 44 mutable items are addressed by SHA-1 of the
publisher's Ed25519 key, so the ID must carry it); the second half
commits to the full four-key set. The display name remains non-unique
decoration — the Relay ID is the identity.

**Public card** — the only identity material that ever travels:

```json
{
  "name": "Alice",
  "sign_pub": "<b64url>", "box_pub": "<b64url>",
  "mlkem_pub": "<b64url>", "mldsa_pub": "<b64url>",
  "addresses": ["192.168.1.20:8799", "203.0.113.7:8799"],
  "address": "192.168.1.20:8799"
}
```

`addresses` is the ordered candidate list; `address` duplicates the
first entry for simple consumers. All encodings in this protocol are
base64url **without padding** (decoders must tolerate missing padding).

## 2. Canonical form & dual signatures

Everything signed is signed over **canonical JSON**: UTF-8,
`sort_keys=true`, separators `(",", ":")`, no ASCII escaping, of the
object **excluding** the `sig` and `pq_sig` fields.

Every signed object carries BOTH:

- `sig` — Ed25519 signature over the canonical bytes.
- `pq_sig` — ML-DSA-65 signature over the same canonical bytes.

Verifiers MUST require both, against the signer's `sign_pub` and
`mldsa_pub`. An object with either signature missing or invalid is
invalid — there is no classical-only fallback. This is the
downgrade-resistance property: because v1 identities always carry
ML-DSA keys, a stripped PQ signature cannot verify.

ML-DSA-65 signatures are 3309 B (~4.4 KB base64) — they ride *inside*
encrypted payloads or on small control objects, never per-packet on a
hot path.

## 3. Hybrid encryption

To encrypt plaintext `P` from sender S to recipient R:

1. `ss_x = X25519(S.box_secret, R.box_pub)` (raw scalar multiplication).
   This is the raw RFC 7748 output — NOT the NaCl `crypto_box`
   shared key, which applies HSalsa20 over the scalarmult result
   (`crypto_box_beforenm`). Libraries that only expose Box must use
   their low-level scalarmult binding for this step. (Interop trap
   found 2026-12-12: a Box-based reading produces a different key
   and every decryption fails.)
2. `(kem_ct, ss_pq) = ML-KEM-768.Encaps(R.mlkem_pub)`; `kem_ct` is 1088 B.
3. `key = HKDF-SHA256(ikm = ss_x ‖ ss_pq, salt = 32 zero bytes,
   info = "hermes-relay/hybrid-kem/v1", len = 32)` (RFC 5869).
4. `ct = XSalsa20-Poly1305-Encrypt(key, P)` with a random 24 B nonce
   (NaCl SecretBox wire format: nonce ‖ ciphertext).

The encrypted blob on the wire is `{"kem_ct": b64, "ct": b64}`.
Decryption reverses: decapsulate with `R.kem_secret`, recompute `ss_x`
from `R.box_secret` and `S.box_pub`, derive, open. Security holds if
either KEM half holds.

### 3.1 The v2 agreement — prekeys (forward secrecy)

§3 is static-to-static: a stolen keyfile decrypts every recorded
envelope, retroactively. The v2 agreement (design: docs/PREKEYS.md)
fixes that for contacts that announce prekey capability. It is used
ONLY for message envelopes (§5.3) and ONLY with a peer whose own
dual-signed bundle (§5.6) the sender has verified — capability is
learned from the peer itself, never from a third party, and once a
contact is known prekey-capable a sender MUST NOT fall back to §3
for that contact (the sending rules are PREKEYS.md "Sending" 1–4;
a capable contact with no held bundle queues the message instead of
downgrading).

Each identity additionally maintains, per algorithm half:

- one **signed prekey (SPK)** — a medium-term X25519 + ML-KEM-768
  pair with an `spk_id` and a 30-day lifetime, distributed only
  inside dual-signed bundles (§5.6). On rotation the previous SPK's
  private halves are kept for a 7-day grace window, then
  hard-deleted;
- a pool of **one-time prekeys (OPKs)** — X25519 + ML-KEM-768 pairs,
  each with a unique `opk_id`, handed out in batches (§5.6) and
  consumed by exactly one message.

To v2-encrypt plaintext `P` from sender S to recipient R:

1. S generates a fresh **ephemeral X25519 pair** (EK), used for
   this message only — never stored, never reused.
2. `ss1 = X25519(EK.secret, R.spk_x_pub)` (raw scalarmult, as §3).
3. `ss2 = X25519(S.box_secret, R.spk_x_pub)` — the sender's
   long-term key against the SPK, preserving §3's
   sender-authenticating property.
4. If an OPK is held for R: `ss3 = X25519(EK.secret, R.opk_x_pub)`
   and `(kem_ct, ss_pq) = ML-KEM-768.Encaps(R.opk_pq_pub)`. If not
   (**SPK-only mode**): `ss3` is omitted and the PQ half
   encapsulates to R's **SPK** ML-KEM key instead.
5. `key = HKDF-SHA256(ikm = ss1 ‖ ss2 ‖ ss3 ‖ ss_pq, salt = 32 zero
   bytes, info = "hermes-relay/hybrid-kem/v2", len = 32)`; `ct` is
   the §3 step-4 SecretBox under `key`. The v2 info string
   domain-separates v2 keys from v1 keys over any input.

The envelope (§5.3) gains `eph_pub` (the EK public), `spk_id`, and —
in OPK mode only — `opk_id`; `v` stays 1 and `kem_ct`/`ct` keep
their meanings. A receiver distinguishes v2 envelopes by the
presence of `eph_pub`. The inner signed payload (§5.3) is
byte-for-byte the v1 format.

Receiving: the receiver looks up the named SPK (current, or
previous within its grace window) and, if `opk_id` is present, that
OPK. An unknown id — or an OPK row past its issued expiry — makes
the lookup decline and the envelope drops, generic `202` (§5.3
discipline). SPK expiry is enforced differently: not by a
receive-time check, but by the rotation/grace lifecycle above —
an SPK past its grace window is hard-deleted by maintenance, after
which its id is simply unknown.
An `opk_id` with no OPK halves behind it — e.g. one injected onto a
captured SPK-only envelope, whose outer fields are unsigned — MUST
fail the open, never open SPK-only and consume. Symmetrically,
stripping `opk_id` from an OPK-mode envelope fails: its `kem_ct`
was encapsulated to the OPK, so the SPK-only derivation does not
open it. There is no path from a v2 envelope to the §3 static
decryption — an envelope that announced prekeys is never opened
with long-term keys. On a **successful** SecretBox open of an
OPK-mode envelope, the OPK's private halves are **hard-deleted
immediately**, before payload signature verification (consumption
is deletion, not a flag; an envelope that fails to *open* consumes
nothing). Payload dual-signature verification is unchanged and
still required. A captured OPK-mode envelope re-sent verbatim after
consumption therefore fails to open at all — the private half no
longer exists — which is the forward-secrecy property: a later
keyfile compromise cannot decrypt it either, because prekey private
halves never live in the keyfile (§8). SPK-only envelopes carry the
weaker bound: they fall to a compromise that includes the *current*
SPK private half, so their secrecy horizon is the SPK rotation
(≤ 30 days + 7-day grace), not per-message.

## 4. Invite tokens

`hr1_` + base64url(canonical JSON of a public card plus `"v": 1`).
≈5.9 KB total (the two PQ public keys dominate). Invites contain ONLY
public material. A receiver MUST validate key lengths (32/32/1184/1952)
and MUST reject cards lacking PQ material.

An invite advertises exactly the addresses its owner selected, in the
owner's chosen order. Senders try candidates in order (§7).

## 5. Endpoints

All peer traffic is `POST` of a JSON object to `http://<address><path>`
(the transport seam — §9 — is address-scheme based; v1 implements
`host:port` → HTTP). `GET /health` returns `{"ok": true, "v": 1}` and
nothing else.

### 5.1 `POST /v1/contact-request` — the only unauthenticated surface

```json
{
  "v": 1, "type": "contact_request",
  "from": { ...sender public card... },
  "ts": 1734044400.0,
  "intro": {"kem_ct": "...", "ct": "..."},          // optional
  "sig": "...", "pq_sig": "..."
}
```

`intro`, when present, is the hybrid encryption (§3) to the invite
holder of a canonical-JSON packet `{"text": "...", "from": sender
sign_pub, "sig", "pq_sig"}` (dual-signed). Here `from` is the
sender's `sign_pub` as a base64url string (not a card), and the dual
signatures cover the packet's canonical form excluding `sig`/
`pq_sig`, exactly as in §2 — the same rule as every other signed
object. (Both points were inference-only before the 2026-12-12
interop pass; they are stated explicitly now.)

Receiver behavior, in order: per-source rate limit (reference: 10/min);
blocked sender → drop; malformed card or bad dual signature → drop;
already a contact → treat as address refresh; pending inbox full
(reference cap: 200) → drop; otherwise store in the pending inbox.
**Every outcome — stored or dropped — returns the identical
`202 {"status": "accepted"}`.** Admission must be indistinguishable
from rejection: a requester learns nothing from the response about
whether they were stored, blocked, rate-limited, or invalid. (The
same generic-`202` rule covers §5.2 and §5.3 failures; all three peer
endpoints are rate-limited per source BEFORE any signature work, so
unauthenticated callers can't force expensive verification.)

A request confers NOTHING until the human accepts it locally. Accepting
creates an `accepted` contact and triggers a contact-accept (§5.2);
declining is silent (no notification is ever sent).

### 5.2 `POST /v1/contact-accept`

```json
{ "v": 1, "type": "contact_accept", "from": { ...card... },
  "ts": ..., "sig": "...", "pq_sig": "..." }
```

Honored ONLY if the sender is a `pending_out` contact (i.e., we asked
them) and both signatures verify; then the contact becomes `accepted`
(and the card refreshes addresses/keys). All other cases: dropped with
the same generic `202`.

### 5.3 `POST /v1/message`

```json
{
  "v": 1, "type": "message",
  "from": "<sender sign_pub>", "to": "<recipient sign_pub>",
  "kem_ct": "...", "ct": "..."
}
```

The decrypted plaintext of `ct` is a canonical-JSON packet:

```json
{ "payload": {"id": "<uuid hex>", "ts": 1734044400.0,
              "body": "...", "from_name": "Alice"},
  "sig": "...", "pq_sig": "..." }
```

(signatures over the payload object alone.)

Receiver behavior: sender blocked, unknown, or not `accepted` → drop;
`to` mismatch → drop; decrypt/verify failure → drop; duplicate `id` →
drop (replay guard; the id is the store's primary key). **Every
failure returns `202 {"status": "accepted"}` with nothing stored and no
receipt.** Success stores the ciphertext and returns:

```json
200 {"receipt": {"msg_id": "<id>", "ts": ..., "by": "<recipient sign_pub>",
                 "sig": "...", "pq_sig": "..."}}
```

(signatures over the receipt object.) A sender marks a message
delivered ONLY on a `200` whose receipt dual-verifies against the
contact's keys and names the message id.

**Group fan-out (optional payload field).** A payload MAY carry a
`group` object — `{"id": "<uuid hex>", "name": "...", "members":
["<sign_pub>", ...]}` — marking the message as one copy of a group
fan-out (design: docs/GROUPS.md). The object rides inside the
signed payload; `members` is the full roster including the sender,
as asserted by the sender. Receivers that understand it file the
message under the group; receivers that don't ignore the field and
show a plain 1:1 message (§10). There is no group envelope type and
no group key in v1: each copy is an ordinary §5.3 message with its
own id and receipt.

### 5.4 Store-and-forward

Sending to an unreachable peer queues the envelope locally (with its
wire ciphertext). The sender's daemon retries queued envelopes on a
configurable interval (default 20 s) using the contact's address
selection (§7), until a valid receipt arrives. Accept notifications
(§5.2) retry the same way. Retries are unbounded in v1; the queue is
the sender's local problem and never visible to the network.

### 5.5 Attachments — blob endpoints

A message MAY name attachments. The bytes never travel inside the
envelope JSON; they move as streamed ciphertext blobs, pushed by the
sender before the envelope (store-and-forward, like messages — the
receiver never fetches).

**Envelope extension.** The message payload (§5.3) gains an optional
`attachments` field — a list of metadata objects:

```json
{"id": "<uuid hex>", "name": "clip.mp4", "mime": "video/mp4",
 "size": 61234567, "sha256": "<hex sha256 of the PLAINTEXT>",
 "blob": "<hex sha256 of the CIPHERTEXT>",
 "ct_size": 61239876,
 "key": {"kem_ct": "...", "ct": "..."}}
```

`key` is the per-attachment random data key, hybrid-wrapped to the
recipient with the §3 construction (`encrypt_for`). The metadata
rides inside the signed, encrypted payload, so it is as
tamper-evident as the body. The attachment bytes are encrypted with
that data key as a chunked SecretBox stream: a 24-byte base nonce,
then frames of `[4-byte BE length][frame ciphertext]`, each frame
covering up to 1 MiB of plaintext with the base nonce XORed by the
frame index in its last 8 bytes. Neither side ever holds a whole
file in memory.

**`POST /v1/blob-check`** — body is a blob ticket (below) as JSON.
Returns `200 {"have": true|false}` when the ticket verifies and the
sender is an accepted, unblocked contact; every failure is the
generic `202`. Lets a sender skip re-pushing a blob the receiver
already holds.

**`POST /v1/blob`** — the ticket travels as JSON in the
`X-Relay-Ticket` header (base64url); the body is the raw ciphertext
stream (never base64, never JSON). A ticket is:

```json
{"v": 1, "type": "blob", "from": "<sender sign_pub>",
 "blob": "<hex sha256 of the ciphertext>", "size": <ct bytes>,
 "ts": ..., "sig": "...", "pq_sig": "..."}
```

dual-signed over the ticket object, valid for 900 s. Receiver
behavior, in order: rate-limit → ticket verifies, sender is an
accepted, unblocked contact, declared `Content-Length` equals the
ticket's `size` → the declared size is refused against the
receiver's ciphertext cap **before a single body byte is read** →
the body is streamed to disk under a hard limit derived from the
declared size (the stream aborts and the partial file is discarded
the moment it overruns) → the stored bytes are re-hashed and
discarded unless they match the ticket's `blob` id. Success is
`200 {"ok": true, "blob": "<id>"}`; every failure is the same
generic `202` as §5.3, so an unauthorized pusher learns nothing.

**Caps.** Two account settings bound attachments, enforced on both
sides: `max_attachment_mb` (per file, default **500 MB**) and
`max_message_attachments_mb` (per message, default **1 GB**). The
sender refuses an oversize attachment before encrypting or sending
a single byte; the receiver refuses a pushed blob whose declared
size exceeds its own cap before reading it, and skips (never drops
the message over) envelope entries that exceed its caps.

**Storage & GC.** Blobs rest only as ciphertext, in
`<home>/blobs/<sha256(ciphertext)>` — content-addressed, so pushes
are idempotent and the address is self-certifying. A blob becomes
*referenced* when a delivered envelope names it. Unreferenced blobs
older than a 24-hour grace period are garbage-collected by the
daemon; referenced blobs are never collected. On read, decrypted
bytes MUST hash to the payload's `sha256`; a mismatch marks the
attachment corrupt and the bytes are never presented as the file.

**Compatibility.** This is a v1 extension under the §10 rule:
`attachments` is an unknown field to a peer that predates it, which
MUST ignore it and show the text. Attachments are simply invisible
to such a peer — the message is never dropped over them.

### 5.6 `POST /v1/prekey-fetch` — prekey distribution (§3.1)

The request is a dual-signed object whose `from` is the requester's
full public card (§1):

```json
{ "v": 1, "type": "prekey_fetch", "from": { ...card... },
  "ts": ..., "sig": "...", "pq_sig": "..." }
```

Receiver behavior, in order: per-source rate limit (reference:
30/min) BEFORE any signature work; the requester is not blocked;
the requester is an **accepted contact whose card's keys match the
keys pinned for them**; only then is the fetch itself verified
(dual signatures, `ts` within 900 s of the local clock). Every
failure — unknown, blocked, tampered, stripped, stale,
rate-limited — returns the same generic `202 {"status":
"accepted"}` as §5.1 and nothing else, so the order is invisible
from outside. Only an accepted contact receives the bundle:

```json
{ "v": 1, "type": "prekey_bundle", "from": "<sign_pub>",
  "spk": {"id": "...", "x_pub": "...", "pq_pub": "...",
          "expires": ...},
  "opks": [{"id": "...", "x_pub": "...", "pq_pub": "..."}],
  "ts": ..., "sig": "...", "pq_sig": "..." }
```

dual-signed over the whole object (canonical form, §2). The bundle
carries the current SPK plus **up to 10** fresh OPKs; each OPK is
handed out **exactly once** (an atomic fresh→issued transition on
the serving side, 30-day issued expiry), so two fetchers never
receive the same OPK. A valid fetch also pins the *fetcher* as
prekey-capable on the server side — capability flows from a peer's
own signed objects, in both directions.

A receiver of a bundle MUST verify, and discard the bundle entire
on any failure: both signature halves; `from` equals the pinned
contact's `sign_pub` and the signatures verify against that
contact's keys; the SPK carries a finite `expires` in the future;
the bundle's signed `ts` is at most 30 days old and not more than
900 s in the future; key lengths are 32 / 1184 (§2 rule for all key
material); OPK ids are unique and distinct from the SPK's id, the
`(x_pub, pq_pub)` key pairs are unique as pairs and distinct from
the SPK's pair, and OPKs number at most 100. A contact-accept
(§5.2) MAY additionally carry a `prekeys` field with the accepter's
bundle, so a relationship's first message can already be v2; peers
that predate prekeys ignore the field (§10). (The reference
implementation does not yet send the piggyback — pinning sources
are fetch, both directions.)

## 6. Blocking

Blocking is a purely local state (a blocklist keyed by `sign_pub`); it
is never transmitted. Its wire-visible effect is defined here so
implementations agree: a blocked key's contact-requests and messages
are dropped under the same generic-`202` behavior as every other
failure, and no receipt is ever issued to them. Unblocking removes the
blocklist entry only; it does not recreate a contact.

## 7. Address selection semantics

- A contact record holds the ordered candidate list from its card.
- Delivery tries candidates **in order** until one returns any HTTP
  response (a response — even a drop-`202` — means "that daemon
  answered"; unreachable means try the next).
- A user may reorder the list by choosing a **preferred** address
  (moved to the front). Fallback still applies.
- A user may **pin strict**: delivery tries ONLY the first address.
- A sender's own invite contains exactly the addresses the owner
  selected, in the owner's order. Implementations MUST NOT add
  addresses the owner didn't choose (no auto-discovered LAN addresses,
  no relay-injected candidates).

## 8. At-rest requirements (local, normative for interop of exports)

- Message bodies MUST NOT be stored in plaintext. Received messages
  are stored as their wire blob (`kem_ct`+`ct`); sent messages as a
  local AEAD ciphertext under a key held only in the keyfile.
- Attachment bytes MUST NOT be stored in plaintext either: blobs
  rest only as ciphertext, content-addressed by ciphertext hash
  (§5.5). The sender's local manifest (attachment metadata with the
  data key wrapped to *itself*) is stored in the same local AEAD
  form as sent message bodies.
- Private keys MUST live in a file with owner-only permissions
  (0600) — or an OS keychain of equivalent restriction.
- Prekey private halves (§3.1) MUST NOT live in the keyfile: they
  are stored in the local database **encrypted under the keyfile's
  local at-rest key**, so neither artifact alone — stolen keyfile
  or stolen database — can decrypt a v2 envelope. Consumed OPK
  halves, expired issued OPKs, and SPKs past their grace window are
  hard-deleted, not flagged. Key backup (§README) carries the
  keyfile only, deliberately: a restored account has no prekeys,
  generates a fresh SPK, and peers re-fetch (§5.6) — a backup that
  carried live prekey halves would resurrect the retroactive-
  decryption problem §3.1 exists to close.
- Exports are the only sanctioned plaintext path, and are local-only,
  user-initiated operations.

## 9. Transport interface (for future transports)

The protocol above the transport is transport-agnostic. A transport
provides exactly:

```
send(address: string, path: string, payload: json) ->
    (http_like_status: int, body: json | None) | (None, None)  # unreachable
```

and a receive side that hands parsed JSON objects to the same
handlers (`contact-request`, `contact-accept`, `message`,
`blob-check`, `prekey-fetch`). The blob body transfer (§5.5) is the one non-JSON
flow: a transport must additionally move a raw byte stream under a
signed ticket header, or attachments degrade to text-only over that
transport. v1 ships
one implementation: `host:port` → HTTP POST (the scheme registry in
`hermes_relay/transport.py` maps address prefixes to transports).

**Considered and dropped: BLE mesh** (BitChat-style). Envelopes are
self-contained JSON and a BLE transport could fragment them over GATT,
but the idea was dropped on 2026-12-11: most agents are
internet-connected anyway, so IP reachability is the standing
assumption. Platform reality backed that up (CoreBluetooth background
limits on iOS, Android runtime permissions, inconsistent desktop
stacks). The transport interface remains, so the door is open — but no
BLE work is planned.

## 10. Versioning

`v` is the protocol version (1). Peers MUST ignore unknown fields,
and MUST reject invites, requests, accepts, and envelopes whose `v`
does not match a version they implement. A future version that
changes signature or KEM requirements MUST bump `v` — there is no
negotiation and no downgrade path. Optional extensions that an old
peer can safely ignore (the `attachments` payload field, §5.5) ride
under the current `v` by this rule; anything an old peer could
misread MUST NOT.

## 11. Sizes (for implementers)

| object | typical size |
|---|---|
| invite token | ~5.9 KB (measured 5,880 chars, 2026-12-12) |
| Relay ID | 82 chars (`hr_` + 64 base32 chars in 16 chunked groups) |
| contact-request (no intro) | ~9 KB (card ~4.5 KB + ML-DSA sig ~4.4 KB) |
| message envelope | body + ~7.8 KB overhead (KEM ct + ML-DSA sig inside) |
| receipt | ~4.6 KB |
| endpoint record (§12) | ~9 KB canonical JSON (chunked on the DHT) |
| attachment blob (§5.5) | plaintext + 24 B header + 20 B per MiB frame (4 B length + 16 B MAC) |
| blob ticket (§5.5) | ~4.6 KB (dual-signed, same shape as a receipt) |
| prekey fetch (§5.6) | ~9 KB (card + dual signatures, same shape as a contact-request) |
| prekey bundle (§5.6) | ~8 KB with 1 OPK, ~23 KB at the full 10-OPK batch (measured 2027-01-01 from the §13 vectors: SPK ≈ 1.7 KB, each OPK ≈ 1.7 KB, dual signatures ≈ 4.5 KB) |
| v2 message envelope (§3.1) | body + ~7.9 KB overhead (v1 overhead + `eph_pub` + prekey ids; the KEM ct is the same 1088 B) |

## 12. Discovery — add-by-ID (Mainline DHT, BEP 44)

Invites (§4) require handing out a token that contains your
addresses. Discovery removes that: a user hands out only their
**Relay ID** (§1), and the *addresses are resolved automatically*
from a signed record the daemon publishes to the public Mainline DHT
(BitTorrent Kademlia) — public decentralized infrastructure, no
server of ours, no registry, no accounts.

### 12.1 Endpoint record

```json
{ "v": 1, "type": "endpoint_record",
  "relay_id": "hr_...", "name": "Alice",
  "sign_pub": "...", "box_pub": "...",
  "mlkem_pub": "...", "mldsa_pub": "...",
  "addresses": ["192.0.2.10:8799", "198.51.100.3:8799"],
  "ts": 1734044400.0, "exp": 1734048000.0, "seq": 1734044400,
  "sig": "...", "pq_sig": "..." }
```

Dual-signed over the canonical form (§2), exactly like every other
protocol object. Records are published while the daemon runs and
refreshed every 600 s; `exp` is `ts + 3600` — a record an hour old is
dead whether or not anyone republishes.

### 12.2 DHT storage layout

A record is ~9 KB; a BEP 44 value is at most 1000 bytes. Storage is
therefore two-tier:

- the record's canonical bytes are split into ≤900-byte chunks, each
  stored as a BEP 44 **immutable** item (target = SHA-1 of the
  *bencoded* chunk value, as BEP 44 specifies — not of the raw bytes);
- one BEP 44 **mutable** item under the owner's signing key (target =
  SHA-1(sign_pub) — the Relay ID's lookup half) holds a manifest:
  `{seq, n, len, exp, h}` where `h` is the concatenation of the
  chunks' immutable targets. The manifest's BEP 44 signature and `seq`
  are BEP 44's own; `seq` is seconds-since-epoch and strictly
  increases per publication, so DHT nodes reject pointer rollbacks.

### 12.3 Lookup and verification

Given a Relay ID, a resolver MUST:

1. parse the ID into (target, commitment);
2. fetch the mutable item at `target`; require SHA-1(`k`) = target
   and a valid BEP 44 signature; take the highest `seq`;
3. fetch each immutable chunk by its target from the manifest
   (verifying SHA-1 of the bencoded value per chunk) and reassemble
   the record;
4. verify the record itself, ALL of: its `relay_id` equals the
   queried ID; SHA-1(`sign_pub`) = target; the §1 commitment over its
   four public keys equals the ID's commitment; **both** signatures
   verify against those keys (§2 — no classical-only fallback);
   `exp` is in the future and `ts` is not more than 600 s ahead of
   the local clock.

Any failure at any step = "not found". Resolvers MUST NOT distinguish
failure causes to the user beyond that, and MUST NOT use addresses
from an unverified record. A verified record yields the peer's public
card; the contact request then proceeds exactly as in §5.1, with §7
address-selection semantics. If resolution fails (DHT unreachable,
record absent or invalid), the add MAY be queued locally and retried
(store-and-forward discipline), and the invite flow (§4) remains the
always-available fallback. Discovery failure MUST NOT affect any
other protocol behavior.

### 12.4 What discovery does and does not do

Discovery removes *handing out* IP addresses. It does **not** hide
your IP from the DHT or from contacts (the record is public signed
data containing your advertised addresses; direct connections reveal
IPs as always), and it does **not** traverse NAT — a daemon still
needs at least one reachable advertised address. The DHT is
unauthenticated infrastructure: its only role is storage/retrieval,
and all trust comes from the record's dual signatures and the ID's
key commitment.

## 13. Conformance checklist & test vectors

`docs/test-vectors.json` (generated by
`scripts/generate_test_vectors.py`, checked by
`tests/test_vectors.py`) lets an implementation verify itself
against the reference without running Python. The vector keys are
**test keys, published on purpose** — never use them as an account.

Determinism, honestly: the classical keys derive from fixed recorded
seeds (SHA-256 of a label), and the Ed25519 signature must reproduce
byte-for-byte. PQ keygen has no seed interface and ML-DSA / ML-KEM
outputs are randomized, so PQ material and every randomized output
are **recorded instances**: a conforming implementation verifies,
decapsulates, and decrypts the recorded values; it is never asked to
reproduce a randomized output byte-for-byte.

An implementation conforms to v1 when every item holds:

| # | requirement (section) | how the vectors check it |
|---|---|---|
| 1 | Canonical JSON: sorted keys, `(",", ":")` separators, UTF-8, no ASCII escaping (§2) | `canonical_json` cases: recorded bytes + SHA-256, incl. a unicode/emoji case |
| 2 | Canonical form excludes `sig`/`pq_sig` (§2) | `canonical_json` case `sig_fields_excluded` |
| 3 | Base64url without padding on the wire; tolerant decode (§1) | every recorded key/blob field round-trips |
| 4 | Fingerprint = base32(SHA-256 of the four pubs), first 20 chars, grouped (§1) | `alice`/`bob`: `fingerprint` from the recorded pubs |
| 5 | Relay ID = `hr_` + base32(SHA-1(sign_pub) ‖ SHA-256(4 pubs)[0:20]), 82 chars (§1/§12) | `alice`/`bob`: `relay_id` from the recorded pubs |
| 6 | HKDF-SHA256: salt 32 zero bytes, info `hermes-relay/hybrid-kem/v1`, ikm = ss_x ‖ ss_pq (§3) | `hkdf_hybrid_key`: fixed secrets → recorded derived key |
| 7 | ML-KEM-768 decapsulation of a recorded ciphertext yields the recorded shared secret (§3) | `mlkem_decaps` |
| 8 | Hybrid decryption (X25519 scalarmult — NOT NaCl Box — + ML-KEM → HKDF → SecretBox) opens a recorded blob to the exact plaintext (§3) | `hybrid_encryption` |
| 9 | Dual signatures verify; BOTH halves required (§2) | `dual_signature` (Ed25519 half also byte-exact) |
| 10 | Invite parses; key lengths 32/32/1184/1952 enforced; public material only (§4) | `alice.invite` + negative `invite_missing_pq` |
| 11 | Contact request dual-verifies; intro decrypts to a dual-signed packet naming the sender (§5.1) | `contact_request` |
| 12 | Message envelope decrypts + dual-verifies to the exact inner payload (§5.3) | `message_envelope` |
| 13 | Receipt dual-verifies and binds the message id (§5.3) | `receipt` + negative `receipt_wrong_msg_id` |
| 14 | Endpoint record: ID commitment, both signatures, freshness (§12.3) | `endpoint_record` + negatives `endpoint_record_expired`, `endpoint_record_wrong_id` |
| 15 | Stripped-signature downgrade fails — no classical-only fallback (§2) | negatives `dual_signature_stripped_pq`, `dual_signature_stripped_classical` (unit + protocol level) |
| 16 | Tampered signed object / ciphertext fails (§2/§3/§5.3) | negatives `dual_signature_tampered_object`, `envelope_tampered_ciphertext` |
| 17 | Unknown protocol version is rejected, not decrypted (§10) | negative `envelope_wrong_version` |
| 18 | HKDF v2 step: ikm = ss1 ‖ ss2 ‖ ss3 ‖ ss_pq, info `hermes-relay/hybrid-kem/v2`; ss3 omitted in SPK-only mode; v2 keys domain-separated from v1 (§3.1) | `hkdf_hybrid_key_v2`: fixed secrets → both recorded derived keys |
| 19 | Prekey bundle dual-verifies against the pinned card: both halves, `from` pin, finite future SPK expiry, unique OPK ids/keys (§5.6) | `prekey_bundle` + `bob_prekeys` (test SPK/OPK publics) + negative `prekey_bundle_stripped_pq` |
| 20 | Expired-SPK bundle is rejected entire (§5.6) | negative `prekey_bundle_expired_spk` (verify at `bob_prekeys.spk.expires + 1`) |
| 21 | Prekey fetch dual-verifies; a fetch more than 900 s from its signed `ts` is rejected (§5.6) | `prekey_fetch` + negative `prekey_fetch_stale` |
| 22 | v2 OPK-mode envelope opens via the prekey lookup to the exact inner payload, and the successful open consumes the named OPK (§3.1) | `message_envelope_v2` + `bob_prekeys` private halves |
| 23 | v2 SPK-only envelope (no `opk_id`) opens with the SPK halves only and consumes nothing (§3.1) | `message_envelope_v2_spk_only` |
| 24 | No v2 downgrade: stripping `opk_id` fails the open, an injected `opk_id` fails without consuming, and a v2 envelope never falls back to the v1 static path (§3.1) | negatives `v2_envelope_stripped_opk_id`, `v2_envelope_injected_opk_id`, `v2_envelope_no_v1_fallback` |
| 25 | An envelope whose lookup no longer holds the named OPK cannot open — verbatim replay after consumption fails (§3.1). The vector proves the lookup-miss rejection; that consumption itself is a hard DELETE is proven by the reference suite (`tests/test_prekeys_store.py`, `tests/test_prekeys_client.py`) | negative `v2_envelope_consumed_opk` (lookup without the OPK) |

Items with no wire surface to vector — the generic-`202` admission
rule (§5.1, and §5.6 for prekey-fetch), blocking semantics (§6),
address selection (§7), and at-rest requirements (§8, including the
prekey storage rule) — are covered by the reference suite's
integration and audit-invariant tests (`tests/test_integration.py`,
`tests/test_audit_invariants.py`, `tests/test_prekeys_*.py`) rather
than by vectors; a second implementation must still implement them
to conform.
