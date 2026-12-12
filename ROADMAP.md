# hermes-relay roadmap

Concrete, separately-grabbable work items. Each item is scoped so one
worker can pick it up cold: what to build, where it lives, and what
"done" looks like. Checkboxes track state; v1-shipped work is listed
first so the history is visible.

## Shipped in v1 (2026-12-11)

- [x] Core library: identity (Ed25519 + X25519 + ML-KEM-768 +
      ML-DSA-65), hybrid-KEM encryption, dual signatures, SQLite store
      (ciphertext only), protocol objects
- [x] Daemon: peer endpoints, rate-limited contact requests, generic-202
      silent drops, store-and-forward outbox with signed receipts,
      loopback-only owner API + fallback web page
- [x] CLI (`hermes-relay`): account, config, daemon control, contacts,
      requests, messaging, export, delete-account
- [x] MCP server (stdio): 22 tools mirroring the CLI
- [x] Hermes plugin: chat tools, `/relay` command, settings form
      (plugin config_schema), desktop sidebar page (ROUTES_AREA +
      SIDEBAR_NAV_AREA) backed by `dashboard/plugin_api.py`
- [x] Contact management + blocking in all three interfaces (silent
      drop semantics, unblock ≠ restore)
- [x] Address selection in all three interfaces: multi-candidate
      invites, preferred address, strict pin; owner-chosen advertised
      addresses only
- [x] Post-quantum hybrid crypto in v1 (not staged): hybrid KEM +
      dual signatures, downgrade-resistant verification
- [x] Test suite: unit (crypto/store/protocol/client/MCP) + two-daemon
      localhost integration (full flow, store-and-forward, fallback,
      pinning, blocking, delete)
- [x] Docs: README (threat model, BitChat credit), docs/PROTOCOL.md

## Next — grabbable items

### Add-by-ID discovery (DHT) — shipped 2026-12-12
- [x] **What shipped:** users hand out a **Relay ID** (`hr_` + base32
  of SHA-1(sign_pub) ‖ SHA-256 key commitment, 82 chars) instead of
  an IP. The daemon publishes a dual-signed endpoint record to the
  Mainline DHT (BEP 44: immutable chunks + a mutable manifest under
  the owner's key), refreshed every 10 min, 1 h expiry. Add-by-ID in
  CLI (`contacts add --id`), MCP (`add_contact_by_id`), plugin tool
  (`relay_add_contact`), and both pages (paste box auto-detects ID /
  invite / raw address); unresolved adds queue as pending lookups and
  the daemon retries them. Verification is total: ID↔key commitment,
  both signatures, freshness — a record for different keys can never
  resolve. Spec: PROTOCOL.md §12. Suite covers publish→lookup→add→
  message via ID only, forgery, tampering, PQ-strip, expiry,
  rollback, and DHT-down fallback, all against an in-memory fake DHT.
- **Follow-ups (separate future items, NOT built):**
  - [ ] Optional user-chosen **rendezvous relays**: a contact agrees
        out-of-band on a mailbox relay (any volunteer's daemon or a
        future public good relay) for users whose DHT is blocked by
        their ISP/network.
  - [ ] **Onion addresses** as first-class advertised addresses
        (`*.onion` candidates in cards/records) for users who want
        NAT-free reachability and IP hiding from contacts.
  - [ ] NAT hole-punching / relayed transport for daemons with no
        reachable advertised address at all.
  - [ ] Live-Mainline interop watch: periodic real-network publish/
        lookup smoke (kept out of CI by design — the suite is
        hermetic against the fake). First attempt 2026-12-12
        (`scripts/dht_smoke.py`, written by Muse Ember): publish did
        not complete within the script's 240 s watchdog from the
        author's network — the BEP 44 immutable-target bug Codex found
        the same night (fixed in the follow-up commit) was one cause;
        traversal speed on the real network is the open question this
        item exists to answer. Nothing gates on it: failures degrade
        to queued lookups + the invite flow.

### Forward secrecy via one-time prekeys (PQXDH-style)
- **What:** contacts exchange batches of signed one-time prekeys
  (X25519 + ML-KEM) via a new protocol object; each message consumes
  one, so a later keyfile compromise doesn't decrypt recorded traffic.
- **Where:** `hermes_relay/crypto.py`, `protocol.py`, store schema
  (prekey table), PROTOCOL.md §3/§5 additions.
- **Done when:** interop tests show old envelopes rejected, consumed
  prekeys are deleted, and a stolen-keyfile simulation cannot decrypt
  a captured envelope. Reference: BitChat's Noise + prekey courier
  design; Signal PQXDH.

### Hermes plugin live-load verification
- **What:** install the plugin into a scratch HERMES_HOME, enable it,
  and prove: tools register, `/relay` answers, the config_schema form
  renders, the desktop page mounts and its nav row appears, and the
  plugin_api routes respond. Fix whatever the real loader rejects.
- **Where:** `hermes_plugin/`; verification script under `scripts/`.
- **Done when:** a scripted run against a temp HERMES_HOME passes end
  to end and the steps are documented in `hermes_plugin/README.md`
  (note: plugin_api remounts need a gateway/desktop restart; desktop
  plugin.js hot-reloads).

### Clean-clone quickstart + docs hardening
- **What:** from a fresh clone on a clean machine/VM: `pip install`,
  two accounts on localhost, full message round trip — following ONLY
  the README. Fix every place the docs and reality disagree; add a
  `scripts/quickstart_demo.sh` that runs the two-daemon demo.
- **Done when:** the demo script passes on a clean clone and the
  README quickstart matches it command-for-command.

### Protocol-spec interop verification
- **What:** publish test vectors (fixed seeds → identity, invite,
  signed request, envelope, receipt) generated from the reference
  implementation, plus a conformance checklist derived from
  docs/PROTOCOL.md; verify a second implementation (even a minimal
  one in another language) can exchange messages with the reference.
- **Where:** `docs/test-vectors.json`, `tests/test_vectors.py`.
- **Done when:** vectors are in CI and the checklist in PROTOCOL.md is
  verified item by item.

### Group messaging — design doc first
- **What:** design only: membership = mutual-add with every member?
  Sender-keys vs. pairwise fan-out at relay scale (small groups);
  how receipts, blocking, and address selection compose. Decide and
  write `docs/GROUPS.md` with wire changes sketched.
- **Done when:** the design doc answers membership changes, a blocked
  member's visibility, and history/export semantics. No code in this
  item.

### Attachment support — design doc first
- **What:** design only: chunked hybrid-encrypted blobs, size caps,
  at-rest layout (ciphertext files next to the DB?), export behavior,
  daemon request-size limits. Write `docs/ATTACHMENTS.md`.
- **Done when:** the doc fixes a max size, a chunking/reassembly
  scheme, and failure semantics for partial transfers.

### Key backup / recovery flow
- **What:** export an encrypted backup of the keyfile (passphrase-
  wrapped, e.g. age-style or scrypt+SecretBox), restore command in
  CLI + settings page; document what a restore does to contacts
  (nothing — public cards are re-derivable) and to history (messages
  decrypt again only with the same keys).
- **Where:** `hermes_relay/identity.py`, CLI `backup`/`restore`,
  MCP `export` extension.
- **Done when:** round-trip test: create → backup → wipe → restore →
  old messages decrypt, fingerprint unchanged.

### Passphrase-locked keyfile
- **What:** optional passphrase wrapping of the keyfile secrets
  (scrypt KDF), daemon unlock flow, plugin/MCP behavior when locked.
- **Done when:** locked accounts refuse tool calls with a clear error,
  unlocked flow is unchanged, tests cover both.

### Safety-number verification UX
- **What:** show fingerprints as words/emoji grid in CLI + page;
  "verify contact" flow that pins the fingerprint and warns loudly if
  a contact's keys ever change (key-change = possible impersonation).
- **Done when:** key-change on an accepted contact blocks messaging
  until the user re-verifies, in all three interfaces.

### Invite ergonomics
- **What:** chunked invite format for chat apps that mangle long
  strings, optional QR code of the invite on the page, paste-detection
  in the add-contact flow.
- **Done when:** a 4.5 KB invite survives a round trip through two
  common chat apps via chunking, and the page shows a scannable QR.

### Packaging for the daemon
- **What:** `hermes-relay daemon install-service` generating a systemd
  user unit (Linux) / launchd plist (macOS) so the daemon survives
  reboots; status integrated into `daemon status`.
- **Done when:** reboot persistence verified on one Linux and one
  macOS machine.

## Dropped

- **BLE mesh transport — dropped 2026-12-11** (Duckets' call): most
  people's agents are internet-connected anyway, so mesh reachability
  solves a problem the user base doesn't have; platform caveats
  (CoreBluetooth background limits, Android permissions, desktop stack
  variance) made it the most expensive transport for the least reach.
  The pluggable transport interface stays (it's cheap and keeps the
  door open); no BLE design or conformance work is planned. History
  kept here deliberately — don't re-add without a new decision.
