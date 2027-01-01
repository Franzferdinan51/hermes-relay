# Forward secrecy via one-time prekeys — design

Status: design (2026-12-14); implementation steps 1–2 (crypto v2
agreement + store tables) landed 2026-12-15, step 3 (protocol
objects + v2 envelope path) 2026-12-16, step 4 (daemon
`/v1/prekey-fetch` + SPK rotation / OPK refill) 2026-12-17 — with
one deliberate deferral: daemon ingress for v2 envelopes lands
with step 5, because consuming an OPK at ingress would leave the
stored wire ciphertext unreadable by the client's v1-only read
path (see ROADMAP). Step 5 (client send/read paths + daemon v2
ingress; incoming v2 payloads are stored re-encrypted under the
local data key) landed 2026-12-18. Step 6 (the full two-daemon
integration drill) landed 2026-12-29 and step 7 (PROTOCOL.md
§3.1/§5.6/§8/§11 + the v2 test vectors + §13 checklist items
18–25) landed 2027-01-01 — the design is fully implemented. This is
the design the ROADMAP's "Forward secrecy via one-time prekeys
(PQXDH-style)" item asked for, written before implementation, per
the project's design-first rule (the same way docs/GROUPS.md
preceded group messaging).

## Problem

v1 hybrid encryption (PROTOCOL §3) is static-to-static:

- `ss_x = X25519(S.box_secret, R.box_pub)` — both long-term keys.
- `(kem_ct, ss_pq) = ML-KEM-768.Encaps(R.mlkem_pub)` — recipient's
  long-term KEM key.

Every envelope a recipient ever receives is decryptable by exactly
one secret set: the recipient's keyfile (`box_seed` + `mlkem_secret`
in `identity.json`). Anyone who later obtains that keyfile — theft,
a leaked backup, a seized machine — can decrypt **all recorded
traffic, retroactively, forever**. The dual signatures authenticate
senders; they do nothing here. This is the harvest-now-decrypt-later
shape §3's hybrid KEM was supposed to blunt on the PQ axis, left wide
open on the key-compromise axis.

## Model: signed + one-time prekeys, PQXDH-flavoured

Adapted from Signal's PQXDH to this codebase's constraints: no
server, no always-online peer (store-and-forward, §5.4), plain-HTTP
transport, and the existing dual-signature rule for everything.

Each identity additionally maintains, per algorithm half:

- **One signed prekey pair (SPK)** — a medium-term X25519 pair and
  ML-KEM-768 pair, published as a dual-signed bundle (below) and
  rotated periodically. The SPK is what senders encapsulate to when
  no one-time prekey is available.
- **A pool of one-time prekeys (OPKs)** — X25519 + ML-KEM-768 pairs,
  each with a unique `opk_id`. A sender consumes exactly one OPK per
  message; the recipient deletes the private half the first time an
  envelope addressed to it is opened. Consumed means gone: a later
  keyfile compromise has nothing left to decrypt that envelope with.

### The v2 key agreement

Sender S → recipient R, per message:

1. S generates a fresh **ephemeral X25519 pair** (EK), used for this
   message only and deleted after the envelope is built.
2. `ss1 = X25519(EK.secret, R.spk_x_pub)` — ephemeral × signed prekey.
3. `ss2 = X25519(S.box_secret, R.spk_x_pub)` — sender long-term ×
   signed prekey. This keeps the sender-authenticating property the
   static DH half has today (only the real S could produce `ss2`),
   now bound to R's SPK instead of R's long-term key.
4. If an OPK is available: `ss3 = X25519(EK.secret, R.opk_x_pub)`,
   and the PQ half encapsulates to the **OPK's** ML-KEM key:
   `(kem_ct, ss_pq) = ML-KEM-768.Encaps(R.opk_pq_pub)`.
   If no OPK is available, `ss3` is omitted and the PQ half
   encapsulates to R's **SPK** ML-KEM key instead.
5. `key = HKDF-SHA256(ikm = ss1 ‖ ss2 ‖ ss3 ‖ ss_pq,
   info = "hermes-relay/hybrid-kem/v2", len = 32)`; `ct` is the
   usual NaCl SecretBox under `key` (§3 step 4, unchanged).

The envelope (§5.3 shape) gains three fields; `v` stays 1 and
`kem_ct`/`ct` are unchanged in meaning:

```json
{ "v": 1, "type": "message", "from": "...", "to": "...",
  "eph_pub": "<EK public>", "spk_id": "<id>",
  "opk_id": "<id>",                  // omitted in SPK-only mode
  "kem_ct": "...", "ct": "..." }
```

A receiver distinguishes v2 envelopes by the presence of `eph_pub`.
The inner signed payload (§5.3) is byte-for-byte the v1 format —
payload signatures, groups, attachments and receipts are untouched.

## Key material and storage

- SPK/OPK **public** halves travel in bundles (below). **Private**
  halves never leave the machine and are never put in the keyfile.
- Private halves live in two new store tables (`prekeys_own`,
  `peer_prekeys`), each private half **encrypted under the keyfile's
  `local_key`** (the existing at-rest key, identity.py) before it is
  written to `relay.db`. Neither stolen artifact alone decrypts
  anything: the keyfile has no prekey material, the DB's prekey rows
  are ciphertext under a key it doesn't hold — and consumed OPKs are
  absent from both.
- `prekeys_own` rows: `id, kind ('spk'|'opk'), x_pub, x_secret_wrapped,
  pq_pub, pq_secret_wrapped, state ('fresh'|'issued'|'consumed'),
  created_at, expires_at`. Deleting a row (consumption, expiry,
  rotation past grace) is a hard `DELETE`, not a flag — the point is
  that the bytes stop existing.
- `peer_prekeys` rows: `peer (sign_pub), spk_id, spk_x_pub,
  spk_pq_pub, spk_expires_at, opk_id, opk_x_pub, opk_pq_pub,
  used`. Sender-side consumption is marked when the envelope is
  *built* — §5.4 retries resend the identical envelope, so a retry
  must never consume a second OPK.
- Contacts gain a `prekey_capable` flag (column migration, same
  pattern as `messages.attachments` / `groups.left` in store.py),
  learned from the peer's own signed bundle or contact-accept —
  never from a third party.
- **Backup interaction (honest):** `hermes-relay backup` carries the
  keyfile only (backup.py). A restored account therefore has **no**
  prekeys: peers holding our old OPKs will fail to reach us in v2
  until they re-fetch (the fallback rules below make that a
  re-fetch, not a lost message — the sender's store-and-forward
  queue retries, and the failed v2 attempt triggers a bundle
  refresh). Our SPK rotates in fresh on first daemon start after
  restore. This is a deliberate trade: a backup that carried live
  prekey private halves would re-create the retroactive-decryption
  problem for every message sent while the backup was stale.

## Distribution

New peer endpoint, `POST /v1/prekey-fetch` (PROTOCOL §5.6 when
implemented):

- Request: `{"v": 1, "type": "prekey_fetch", "from": {card},
  "ts": ..., "sig", "pq_sig"}` — dual-signed like every other
  protocol object.
- Honored **only** for accepted, unblocked contacts, after the
  per-source rate limit. Everyone else gets the generic
  `202 {"status": "accepted"}` and nothing else — the §5.1 rule
  (admission indistinguishable from rejection) applies unchanged.
- Response (to an accepted contact): a **bundle** —

  ```json
  { "v": 1, "type": "prekey_bundle", "from": "<sign_pub>",
    "spk": {"id": "...", "x_pub": "...", "pq_pub": "...",
            "expires": ...},
    "opks": [{"id": "...", "x_pub": "...", "pq_pub": "..."}],
    "ts": ..., "sig": "...", "pq_sig": "..." }
  ```

  dual-signed over the whole object (canonical form, §2). A bundle
  that fails either signature half, names a different `from` than
  the contact's pinned keys, or is stale is discarded entire.
- A fetch returns the current SPK plus **up to 10** fresh OPKs
  (one OPK public set ≈ 1.6 KB base64; a 10-batch ≈ 16 KB — sized
  for the dumb HTTP transport, §11). Handed-out OPKs are marked
  `issued` with a 30-day expiry.
- **Piggyback:** a contact-accept (§5.2) MAY carry a `prekeys`
  field with the accepter's SPK + a starter batch of 10 OPKs, so
  the first message of a relationship can already be a v2/OPK
  message. Peers that predate prekeys ignore the field (§10).

## Sending

`RelayClient` send path, per message, per recipient (group fan-out
copies are independent 1:1 envelopes, GROUPS.md — prekeys apply per
copy, unchanged semantics):

1. Contact not `prekey_capable` → v1 static envelope, exactly as
   today. (Interop: v2 is only ever used with peers that announced
   it themselves.)
2. Capable, and we hold an unused OPK for them → v2 envelope with
   OPK (the strong mode). Mark the OPK used at build time.
3. Capable, OPKs exhausted → v2 envelope, SPK-only mode, and queue
   a prekey-fetch for the next daemon flush cycle.
4. Capable, but we hold no SPK for them at all → **do not send in
   v1**. Fetch a bundle first; if the fetch fails, the message
   queues (store-and-forward) like an unreachable-peer message.
   Silently downgrading a prekey-capable contact to static v1 is
   the prekey analogue of stripping the PQ signature half — §2
   forbids it there, and it is forbidden here.

## Receiving and consumption

`open_message_envelope` dispatches on `eph_pub`:

- v2 envelope: look up the named SPK (current, or previous within
  its grace window) and, if `opk_id` is present, that OPK. Unknown
  or expired ids → drop, generic 202 (§5.3 failure discipline).
- Derive per the v2 agreement; open the SecretBox. **On a
  successful open, the OPK row is deleted immediately** — before
  payload signature verification. Rationale: the prekey has done
  its one job; keeping it because the payload was junk would leave
  recorded-traffic value in a key that was already spent. (An
  envelope that fails to *open* does not consume: garbage sprayed
  at guessed `opk_id`s must not burn the pool. `opk_id`s are only
  learnable by accepted contacts via fetch, and fetches are
  rate-limited, so targeted burning is bounded to a misbehaving
  contact — who can be blocked, §6.)
- Payload dual-signature verification is unchanged and still
  required; failure → drop, as today.
- **Replay:** the message-id primary-key guard (§5.3) already drops
  exact replays. A *re-encrypted* replay is impossible for the
  attacker (no keys), and a captured envelope re-sent verbatim
  after its OPK was consumed fails to open at all — there is no
  private half left to decapsulate with. This is the ROADMAP's
  "old envelopes rejected" criterion, and it falls out of deletion
  rather than a replay list.

## Rotation and expiry

- SPK lifetime: 30 days, or 1,000 received v2 messages, whichever
  first. On rotation the previous SPK's private halves are kept
  for a **7-day grace window** (store-and-forward envelopes in
  flight to a peer who was offline), then hard-deleted.
- OPK pool: generated in batches of 100; `issued` OPKs expire
  after 30 days unused and are hard-deleted (a peer holding one
  gets a failed open → their client re-fetches and re-sends per
  the queue rules; senders MUST treat a v2 delivery failure
  followed by a successful bundle refresh as a re-encrypt-and-retry
  event, not a drop).
- All rotation/refill happens in the daemon's existing maintenance
  rhythm (the §5.4 flush loop) — no new daemon, no new service.

## What this does and does not prove

**Proves (the ROADMAP's done-when):**

- A captured envelope whose OPK was consumed cannot be decrypted
  by a later keyfile compromise — the OPK private half no longer
  exists anywhere. Test: the stolen-keyfile simulation exchanges
  messages, snapshots the keyfile, and attempts decryption of the
  captured envelopes with keyfile material only → all OPK-mode
  envelopes fail.
- Consumed prekeys are deleted (store inspection in tests, not
  just flags).
- Envelopes naming consumed/expired prekeys are rejected.

**Does not prove / honest limits:**

- SPK-only envelopes (mode 3) are decryptable by a compromise that
  includes the *current* SPK private half — FS for those is
  bounded by SPK rotation (≤ 30 days + 7-day grace), not per
  message. The surfaces should not claim per-message FS when a
  message went SPK-only.
- This is **not** a ratchet. There is no per-message key evolution
  within a conversation and no post-compromise security (a live,
  ongoing compromise keeps reading until keys rotate and the
  attacker is evicted). A Double-Ratchet-style chain is a separate
  future design, deliberately out of scope here.
- Metadata (who talks to whom, when, how much) is as exposed as in
  v1 — unchanged, and still stated in the README threat model.
- Group membership still has no shared key (GROUPS.md); prekeys
  change per-copy transport secrecy only.

## Implementation steps (each landable, suite green at each step)

1. **crypto.py** — `generate_prekey_pair()` helpers for both halves;
   `encrypt_for_v2(peer_bundle_view, plaintext, opk=None)` /
   `decrypt_from_v2(...)` beside the v1 pair; HKDF info
   `hermes-relay/hybrid-kem/v2`. Unit tests incl. wrong-OPK and
   stripped-`opk_id` failures.
2. **store.py** — `prekeys_own` / `peer_prekeys` tables +
   `contacts.prekey_capable` migration; issue/consume/delete
   methods with the store's existing RLock discipline.
3. **protocol.py** — `build_prekey_bundle` / `verify_prekey_bundle`,
   `build_prekey_fetch`; `build_message_envelope` gains the v2
   path; `open_message_envelope` dispatches on `eph_pub`.
4. **daemon.py** — `/v1/prekey-fetch` endpoint (accepted contacts
   only, rate-limited before signature work, generic 202 otherwise);
   SPK rotation + OPK refill in the flush loop.
5. **client.py** — capability pinning on contact add/accept/fetch;
   send-path mode selection (rules 1–4 above); re-encrypt-and-retry
   on v2 failure after bundle refresh.
6. **Integration tests** — two-daemon drill: OPK-mode exchange,
   consumption assertions, captured-envelope + stolen-keyfile
   simulation, SPK-only fallback, downgrade refusal (capable
   contact, no SPK held → queued, never v1), old-build interop
   (v1-only peer unaffected).
7. **Docs** — PROTOCOL.md §3.1 (v2 agreement), §5.6 (prekey-fetch),
   §8 (prekey at-rest note), §11 (bundle sizes); a v2 KEM test
   vector in docs/test-vectors.json via the generator script;
   §13 checklist gains the prekey items.

## Open questions for the owner

- OPK batch size on fetch (10 here) and pool size (100) are
  guesses tuned to the HTTP transport; revisit if fetches become
  chatty for high-volume pairs.
- Whether SPK-only mode should warn in the UI per message, or only
  be visible in message details — a surfaces decision, not a
  protocol one.
