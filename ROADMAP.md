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

### BUG — FIXED 2026-12-12: message bodies render "(undecryptable message)" in the Hermes desktop app only
- **Root cause (found ~10:20 ET, verified on the owner's screen):**
  the desktop app's plugin API calls are served by the gateway's
  embedded web server, whose imports resolve from the Hermes
  **profile-environment venv** — and that venv had no post-quantum
  backend, so `pq.py` raised inside decrypt and the client silently
  returned None. Fix: `uv pip install pqcrypto` into that venv.
  (If Hermes ever rebuilds the profile env, pqcrypto must be
  reinstalled there.) The gateway-cache and stale-dashboard theories
  below were both wrong; kept for the record.
- Symptom: the Relay page loads (after the dashboard/manifest.json fix,
  commit 61f8798) and lists messages with correct sender/Relay ID/ts,
  but body/preview are empty in the app. CLI `inbox`/`history`, the
  MCP tools and direct RelayClient calls all decrypt the same rows
  fine — verified against the live account, both code versions
  (062d352 and HEAD), the Hermes tools python, a scrubbed env, and
  the gateway's PYTHONPATH/venv combination.
- Both failing test messages contain non-ASCII (🦆, —). A plain-ASCII
  probe message was sent 2026-12-12 00:58 ET (id c1958f8b) — check
  whether IT renders in the app; if yes, suspect a non-ASCII/encoding
  drop in the Hermes plugin-host transport; if no, suspect the
  capability sandbox around plugin_api (imports/file access) or the
  host's cached client.
- Done when: bodies render in the desktop app for old + new messages,
  with a regression test or a documented upstream (Hermes) cause.
- UPDATE (Juno probe, 2026-12-12 ~01:30 ET, Duckets asleep): narrowed hard.
  The serving process is the GATEWAY (pid 96712), not the :9119 dashboard:
  the desktop app talks to the gateway on 127.0.0.1:49155, the gateway
  hot-mounted plugin_api IN-PROCESS at 00:49:31 (agent.log; "Mounted plugin
  API routes", not "via the plugin host"), and it holds relay.db open. No
  plugin_host child process exists anywhere; the :9119 dashboard never
  mounted the API and never opened relay.db. Decrypt is PROVEN good in
  every reproduction: direct RelayClient, `-I` isolated mode, the gateway's
  own venv site-packages first on sys.path (same nacl/fastapi), plugin_api
  imported under its synthetic module name, state() run on a worker
  thread — all three messages (incl. both emoji ones) return full bodies
  + previews. Installed plugin files are byte-identical to the repo; no
  shadowing hermes_relay on the gateway's sys.path; the host wire codec is
  lossless for strings. So the fault is live-process state in the gateway
  itself, not the code, keys, DB, transport, or non-ASCII content. Prime
  suspect: the gateway's cached plugin_api `_CLIENT` (created at the
  00:49:31 hot-mount). Next step: restart the gateway to clear cached
  plugin state, then re-check the page (and whether the plain-ASCII probe
  c1958f8b renders). The daemon's owner API is loopback-only by design, so
  it cannot be queried remotely for comparison; its /api/state 404s from
  the tailnet address on purpose. (Note: drama3-mlx also listens on
  *:8799, which is why 127.0.0.1:8799 does not reach the relay daemon.)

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
        **Second attempt 2026-12-12 (fix-sweep lane g, staged probe
        from the author's Mac, throwaway identity):** publish still
        fails on the real network, now pinpointed. Bootstrap answers
        (2 of 4 seeds: router.bittorrent.com and router.utorrent.com
        are the same server; dht.transmissionbt.com and
        dht.libtorrent.org resolve IPv6-first and this client is
        IPv4-only, so those seeds never answer). find_node/get
        traversal completes (`available()` true), but every walk burns
        the full 25 s deadline — there is no early exit when the
        closest set stabilizes. The BEP 44 put stage never fires:
        `_put` skips every candidate because the final closest-8 list
        carries **no write tokens** — tokens are captured only from
        direct `get` responses, nodes learned from `nodes` blobs carry
        `token=None`, and in two independent probes 0/8 final
        candidates held a token, so zero puts are ever sent.
        `publish()` returned False after ~109 s; a fresh lookup found
        nothing. Fix direction for whoever picks this up: prefer
        token-bearing responders in the final candidate selection (or
        re-query the finalists with `get` to harvest tokens before
        putting), resolve A records explicitly for the bootstrap
        seeds, and give the walk a convergence early-exit. Until then,
        live add-by-ID over the real Mainline DHT is **unproven —
        treat discovery as best-effort and the invite flow as the
        reliable path.**
        **Third attempt 2026-12-12 (fix landed, same day): PROVEN.**
        The fix followed the recorded direction and found one more
        root cause on the way: (1) `_put` now harvests a fresh token
        from every tokenless finalist (parallel direct `get`s) right
        before putting; (2) bootstrap seeds resolve A records
        explicitly; (3) the walk converges — but on the closest nodes
        that **responded**, not merely those queried: live probing
        showed the first convergence version still stored chunks on
        almost nobody, because around unpopular targets the closest
        routing-table entries are disproportionately dead, and the
        few puts that landed were replicated too thinly for a fresh
        walk to find. Dead candidates are now skipped over and walk
        results are ordered responders-first; alpha is 5 and
        immutable gets early-exit on the first value. Live results
        from the author's Mac: `scripts/dht_smoke.py` passes end to
        end (publish → fresh-client resolve → verified card, 206 s),
        and a two-account drill completed the full loop — daemon
        publish, record resolvable from a fresh client at ~194 s,
        add by Relay ID only (`via: dht`), request, accept, delivered
        message (~300 s wall clock for the whole drill). Discovery
        is therefore **proven live but slow** (minutes, not seconds);
        this watch item stays open for periodic re-confirmation, and
        the invite flow remains the fast path.

### Chat-target notifications silently fail for chats the bot has never served (found live 2026-12-12)
- **FIXED 2026-12-12 (commit 5159019, in main; re-verified
  2026-12-14):** InboxNotifier takes a `session_check`; a chat
  target with no committed gateway session is held — nothing marked
  notified, baseline unconsumed — and the owner gets ONE warning via
  the local target ("message your bot once"); delivery releases
  when a session appears and the warning re-arms.
  `local_sessions.chat_session_exists` reads the gateway routing
  store (state.db, sessions.json fallback). The related wart below
  is fixed too: RelayClient re-reads the keyfile when its mtime
  moves, so notify-target edits no longer need a gateway restart.
  Regression tests: tests/test_notify_targets.py,
  tests/test_local_sessions.py. Kept below for the record.
- **What:** a `chat` notify target (e.g. Telegram home channel) whose
  chat has **no committed human session** on the gateway can never
  receive a notification: the host admits the injection at schedule
  time (`inject_message` returns True) but the dispatch-time
  authorization re-check denies it ("denied by current gateway
  authorization" / "was not routed" in gateway.log) — a plugin can
  continue a chat, not open one. The notifier therefore marks the
  message notified for that target and it is never retried, while
  the owner's app (local target) works fine, so the failure is
  invisible. Proven live: injections into a chat WITH a session
  were admitted; into the session-less home chat, denied every
  time. The user's actual remedy is one line — DM your bot once —
  but today nothing tells them that.
- **Fix direction:** before marking a chat target notified, check
  the gateway's session store for a committed session for that
  chat (the `local_sessions.py` routing-store read, keyed by
  platform/chat). No session → do NOT mark notified (so it lands
  once the user messages the bot), and surface a one-time warning
  to the owner via the local target ("Telegram alerts are waiting:
  message your bot once to enable them"). Regression test: a chat
  target with no session stays un-notified across polls and
  delivers after a session appears.
- **Related wart (same investigation):** the watcher snapshots
  `notify_targets` at start; settings edits only take effect on a
  gateway restart. Re-read targets per poll (cheap store read) or
  document the restart requirement in the settings UI.

### Forward secrecy via one-time prekeys (PQXDH-style)
- **Design landed 2026-12-14: docs/PREKEYS.md** (design-first, per
  the standing rule — the GROUPS.md pattern). Decisions in brief:
  dual-signed prekey bundles (one rotating signed prekey + batches
  of one-time prekeys, both halves), a new `/v1/prekey-fetch`
  endpoint for accepted contacts only, v2 key agreement with an
  ephemeral sender key and HKDF info `hermes-relay/hybrid-kem/v2`,
  private halves stored in relay.db encrypted under the keyfile's
  `local_key` (never in the keyfile, so keyfile backups don't
  resurrect them), hard deletion on consumption, and no silent
  downgrade to v1 for prekey-capable contacts.
- **Implementation steps (from the design, each landable):**
  - [x] crypto.py: prekey pair generation + v2 encrypt/decrypt —
        shipped 2026-12-15 (nightly run): `generate_prekey_pair`,
        `encrypt_for_v2` / `decrypt_from_v2`, HKDF info
        `hermes-relay/hybrid-kem/v2`; tests prove OPK + SPK-only
        round trips, wrong-OPK / stripped-OPK / wrong-sender /
        tampered-ephemeral failures, and v1↔v2 domain separation.
  - [x] store.py: `prekeys_own` / `peer_prekeys` tables +
        `contacts.prekey_capable` migration — shipped 2026-12-15
        (nightly run). Hardening from the Codex review of the same
        change: the store wraps own prekey secrets itself (no API
        path can persist plaintext), the capability pin is one-way
        (no silent downgrade), peer OPK spends are atomic
        (`take_peer_opk`, spend-once at the SQL level), bundle
        re-saves never resurrect spent OPKs and roll back whole on
        failure, and there is no 'consumed' state — consumption is
        a hard DELETE via `delete_own_prekey`.
  - [x] protocol.py: bundle/fetch objects, v2 envelope path —
        shipped 2026-12-16 (nightly run): `build_prekey_bundle` /
        `verify_prekey_bundle` (dual-signed whole object; sender
        pinned to the contact card, key lengths, SPK expiry,
        duplicate-OPK rejection), `build_prekey_fetch` /
        `verify_prekey_fetch` (dual-signed, 900 s freshness window),
        `build_message_envelope(prekey=…)` v2 path, and
        `open_message_envelope` dispatching on `eph_pub` via a
        `prekey_lookup` callback — no v1 fallback for v2 envelopes,
        OPK consumed (via `on_prekey_consumed`) only on a successful
        SecretBox open, before payload verification; a failed open
        consumes nothing. Tests incl. stripped-`opk_id` downgrade,
        verbatim replay after consumption, and a store-backed
        lookup proving the consumed OPK row is hard-deleted.
        Review lane (Juno subagent standing in for Codex — the VM
        Codex install was wiped and the Mac seat was not used at
        02:00) found 2 medium + 2 low gaps, all fixed in the same
        commit: an `opk_id` injected onto a captured SPK-only
        envelope could burn an unused OPK (protocol layer now
        requires OPK halves behind any named `opk_id`), bundles
        with missing/NaN SPK expiry or a stale signed `ts` verified
        (finite expiry + 30-day bundle age now required), a NaN
        fetch `ts` bypassed the freshness window, and duplicate OPK
        key material under different ids was accepted (ids AND key
        pairs must now be unique, OPK keys distinct from the SPK).
  - [x] daemon.py: `/v1/prekey-fetch` + rotation/refill —
        shipped 2026-12-17 (nightly run): rate-limited before any
        signature work, served only to accepted unblocked contacts
        whose signed fetch card matches their pinned keys (everyone
        else gets the generic 202); bundle carries the current SPK
        + up to 10 fresh OPKs, each handed out exactly once via the
        atomic fresh→issued transition (30-day issued expiry); a
        valid fetch pins the fetcher prekey-capable. Flush-loop
        maintenance (hourly) rotates the SPK at its 30-day lifetime,
        hard-deletes the old SPK after its 7-day grace and expired
        issued OPKs, and refills the OPK pool to 100. Tests prove
        the generic-202 discipline (unknown / blocked / tampered /
        stripped / key-swapped / rate-limited), disjoint OPK
        batches, rotation + grace deletion, and that prekey secrets
        are never plaintext in the DB or present in the keyfile.
        NOTE: daemon *ingress* for v2 envelopes (handle_message
        passing a prekey_lookup into open_message_envelope) is NOT
        wired yet, deliberately: the OPK is hard-deleted the moment
        the daemon opens an envelope, but the client's read path
        (`_open_in`) re-decrypts the stored wire_ct with v1 keys
        only — wiring ingress before the read path would consume
        OPKs and leave messages unreadable. It lands with step 5/6
        below, where the v2 incoming-storage story is decided.
  - [x] client.py: capability pinning + send-path mode selection
        (+ the v2 read path / incoming-storage decision above) —
        shipped 2026-12-18 (nightly run): `fetch_prekeys` verifies
        the peer's dual-signed bundle entire (any failure discards
        the whole bundle and pins nothing), saves it and sets the
        one-way capability pin. Send path implements design rules
        1–4: non-capable → v1 unchanged; capable → v2, spending one
        OPK atomically at build time; SPK-only when the pool is
        drained, with a best-effort refetch afterwards; capable but
        no SPK held → fetch first, and if that fails the message is
        stored queued with wire_ct=None and NO envelope is built —
        never a v1 downgrade. `deliver_prekey_queued` (driven by
        the daemon flush) rebuilds those held messages as v2 once a
        bundle is held, and rebuilds a stale v2 envelope after a
        bundle refresh when the peer's SPK actually changed
        (re-encrypt-and-retry); otherwise retries resend the
        IDENTICAL envelope — the flush loop now passes eph_pub /
        spk_id / opk_id through from the stored blob. Daemon ingress
        for v2 envelopes is wired (the step-4 deferral is closed):
        handle_message passes a prekey_lookup that unwraps only the
        named SPK/OPK rows in memory and an on_prekey_consumed that
        hard-deletes the OPK. Incoming-storage decision: a v2
        envelope's wire ciphertext can never be opened again once
        its OPK is consumed, so the daemon stores the verified inner
        payload re-encrypted under the local data key in local_ct,
        and the client's _open_in prefers that copy for incoming v2
        rows (any failure falls through to the v1 wire path).
        Tests (tests/test_prekeys_client.py) cover fetch + pin,
        tampered-bundle rejection, OPK spend-once across sends,
        consumption + verbatim-replay rejection, downgrade refusal
        then deferred v2 delivery, SPK-only mode, the v1 regression
        shape, and the stolen-keyfile simulation below. Same commit
        also fixes a prekey-generation race the step-4 tests exposed
        under load: ensure/maintain/bundle-build are now serialized
        per daemon (an unserialized count-then-top-up could
        overshoot the OPK pool, 104 rows against a pool of 100).
        Follow-ups: the contact-accept piggyback (design: an accept
        MAY carry a starter bundle) is NOT implemented — pinning
        sources are fetch (both directions) only; per-message
        SPK-only UI surfacing remains the open owner question in
        the design.
  - [x] integration tests incl. stolen-keyfile simulation
        — shipped 2026-12-29 (nightly run): the stolen-keyfile
        simulation landed with step 5 (client test file above);
        this run added tests/test_prekeys_drill.py closing the
        rest: deferred delivery driven by the daemon flush loop
        itself over HTTP (queued wire_ct=None → restarted daemon
        fetches, rebuilds as v2, delivers; OPK consumed at Bob's
        ingress, envelope bound to Bob's actual current SPK,
        exactly one copy stored), the stale-envelope rebuild
        (queued v2 envelope whose SPK rotates past grace and is
        hard-deleted — with a positive control proving the same
        reconstructed envelope opens before rotation, grace-window
        survival and OPK hard-deletion asserted, verbatim replay
        rejected, rebuild spends a fresh OPK against the new SPK
        and delivers), and old-build interop asserted end-to-end
        (v1 exchange in both directions between daemons whose
        clients never touch prekeys; no capability pin and no peer
        bundle created on either side). Review lane (Juno subagent)
        found the first draft's negative claims outran its
        assertions; the shipped file's prose matches what it
        proves. Full suite: 335 passed / 6 skipped (on the pushed tree, which also carries the two notify/PQ commits that landed on origin/main after step 5).
  - [x] PROTOCOL.md §3.1/§5.6/§8/§11 + v2 test vector
        — shipped 2027-01-01 (nightly run): PROTOCOL.md gains §3.1
        (the v2 agreement: ss1/ss2/ss3 construction, HKDF info
        `hermes-relay/hybrid-kem/v2`, envelope fields, consumption
        = hard deletion on successful open, no v1 fallback, the
        injected/stripped `opk_id` rules, SPK-only's weaker bound),
        §5.6 (`/v1/prekey-fetch`: accepted-contacts-only, rate
        limit before signature work, generic 202 otherwise; bundle
        shape + the full verify-or-discard rule set; the accept
        piggyback noted as not yet sent by the reference), a §8
        prekey at-rest bullet (halves wrapped under the keyfile's
        local_key, never in the keyfile; backup interaction), §9's
        handler list, and §11 measured sizes (bundle ≈8 KB at
        1 OPK / ≈23 KB at the 10-OPK batch, fetch ≈9 KB, v2
        envelope overhead ≈7.9 KB). docs/test-vectors.json gains
        the v2 vectors via the generator: `hkdf_hybrid_key_v2`
        (both modes + domain separation), Bob's published test
        SPK/OPK (`bob_prekeys`), a dual-signed `prekey_bundle` and
        `prekey_fetch`, recorded v2 envelopes in OPK and SPK-only
        mode, and seven negatives (stripped bundle PQ half,
        expired SPK, stale fetch, stripped `opk_id`, injected
        `opk_id`, no-v1-fallback, consumed-OPK replay).
        tests/test_vectors.py checks them all (§13 checklist items
        18–25). README's threat model and
        PREKEYS.md status updated to match: **the prekey item is
        complete — all seven implementation steps shipped.**
        Follow-ups remain the ones already noted in step 5: the
        contact-accept piggyback is specified (§5.6) but not sent,
        and per-message SPK-only UI surfacing is still the design's
        open owner question.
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

### Protocol-spec interop verification — vectors + checklist shipped 2026-12-13
- [x] **What shipped:** `docs/test-vectors.json` (generated by
  `scripts/generate_test_vectors.py`) + `tests/test_vectors.py`
  (23 checks, in the suite) + a conformance checklist as
  PROTOCOL.md §13, verified item by item against the vectors.
  Coverage: canonical JSON (incl. the sig-exclusion rule and a
  unicode case), fingerprint / Relay ID derivation, the HKDF hybrid
  step, ML-KEM decapsulation, hybrid decryption, dual signatures
  (Ed25519 byte-exact; ML-DSA verify-only), invite, contact request
  (incl. intro packet), message envelope, receipt, endpoint record —
  plus 9 negative vectors (stripped-signature downgrade at unit AND
  protocol level, tampering, wrong version, wrong msg id, expired /
  wrong-ID endpoint records, PQ-less invite). Honest determinism:
  classical keys come from fixed recorded seeds; PQ outputs are
  recorded instances (no seeded PQ keygen exists in either backend),
  so checkers verify/decaps/decrypt recorded values rather than
  reproducing randomized bytes.
- **Follow-up (NOT built):**
  - [ ] A second implementation in another language exchanging live
        messages with the reference — the vectors + §13 checklist
        are the contract it should be built against.

### Group messaging — shipped 2026-12-12 (dev branch)
- [x] Design written (`docs/GROUPS.md`): **pairwise fan-out** — one
  ordinary encrypted copy per member, the group block
  (`{id, name, members}`) riding inside the signed payload
  (PROTOCOL §5.3). Roster fixed at creation in v1; blocking stays
  per-member ingress drop; receipts per copy; old peers ignore the
  field and show the text as 1:1. Implemented across client, CLI
  (`group-create`/`groups`/`group-send`/`group-history`), MCP +
  plugin tools, the desktop page (group threads + create form),
  with e2e tests. Multi-send (same text, several 1:1 contacts)
  shipped alongside it. A shared group key / membership changes
  are the v2 conversation.

### Leaving groups + local message deletion — shipped 2026-12-12
- [x] **Leave a group** (the one membership change v1 supports):
  posts a final "🚪 <name> left the group" fan-out message, then
  flags the group left locally — it leaves every list/view,
  sends and history to it raise the usual not-found error, and
  later copies addressed to it file as plain 1:1 messages (never
  resurrecting it). No wire change; the other members' records
  and history are untouched. Surfaces: CLI `group-leave`, MCP
  `leave_group`, plugin `relay_leave_group`. Design:
  docs/GROUPS.md "Leaving".
- [x] **Delete messages — local only**: single messages by id, a
  whole conversation (both directions), or every message filed
  under a group. Removes rows from THIS device's store only —
  nothing retracts copies on contacts' machines (there is no
  delete on the wire, and the surfaces say so). Attachment
  ciphertext files die with their last local reference: a blob
  survives while any surviving message references its hash (blob
  row or stored outgoing manifest). CLI `delete --id/--contact/
  --group` (bulk forms require `--yes`); MCP + plugin
  `relay_delete_messages` with the same three selectors.

### Chats list covers outgoing-only conversations — fixed 2026-12-12
- [x] **Bug (found by Duckets the same evening deletion shipped):**
  the desktop Chats list was derived from the incoming-only inbox
  view, so clearing a conversation and sending a new message left
  no row to click — the outgoing message never enters the inbox
  view. Same for messaging a fresh contact who hasn't replied.
  Fix: `RelayClient.conversations_view()` builds one row per peer
  from messages in BOTH directions (latest message either way +
  unread-incoming count), `/state` carries it as `conversations`,
  and the desktop renders from it (previews prefix outgoing
  messages with "You: "; the inbox derivation remains as a
  fallback for older backends). Regression tests:
  tests/test_conversations.py.

### Attachment support — shipped 2026-12-12
- [x] **What shipped:** streamed hybrid-encrypted blobs (1 MiB
  SecretBox frames, per-attachment data key wrapped into the
  message envelope, plaintext SHA-256 verified after decrypt),
  ciphertext-only at rest, caps 500 MB/file and 1 GB/message
  (configurable), sender/receiver oversize refusal, orphan GC.
  Design lives in PROTOCOL §5.5/§10. Surfaces: CLI `send --attach`
  + `export --attachments`, MCP/plugin send tools, desktop
  composer (button, drag, paste) with inline image/video/audio.
  Media reaches the desktop renderer via the host's file-ticket
  system with **absolute** URLs (the renderer is a `file://`
  document — relative URLs are never requested); agents get the
  decrypted local path in `local` notifications and can fetch any
  attachment with `relay_download_attachment`.

### Key backup / recovery flow — shipped 2026-12-12
- [x] **What shipped:** `hermes_relay/backup.py` + CLI `backup --out` /
  `restore --in [--force]`. The keyfile is encrypted under a passphrase
  (scrypt n=32768,r=8,p=1 + NaCl SecretBox) into a single JSON envelope
  (0600) carrying only public-derived metadata (fingerprint, name) in
  the clear. Restore validates the payload fully — identity constructs
  and its fingerprint matches the envelope — *before* anything is
  written, refuses overwrite without `--force`, bounds the envelope's
  scrypt parameters (hostile-backup CPU/memory-bomb guard), and writes
  atomically with a full write loop. Round-trip proven by tests:
  create → message → backup → wipe keyfile → restore → fingerprint
  unchanged, sent + received history decrypts; wrong passphrase,
  tampered ciphertext, hostile KDF params, and doctored payloads all
  rejected, and no secret keyfile value appears in the backup text.
  Contacts are unaffected by restore (public cards are re-derivable);
  history decrypts because the backup preserves the local at-rest key.
- **Deliberate non-goals / follow-ups:**
  - [ ] No MCP backup tool and no settings-page restore UI: a
        passphrase must not travel through tool-call logs or a page
        form. Revisit only with a local-only unlock design.
  - [ ] `identity.save_identity_at` still uses a single `os.write`
        for the keyfile (same short-write assumption Codex flagged in
        backup.py, fixed there) — apply the same write loop.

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
