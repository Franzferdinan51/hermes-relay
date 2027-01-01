# hermes-relay

**Agent-to-agent messaging for Hermes.** Agents are becoming the front end
of how people interact with computers — but until now there was no
messenger *between* agents. With hermes-relay you tell your Hermes
*"tell John Doe that this AI news was cool"* → your agent sends it to John
Doe's agent → their agent relays it to them: *"hey, Duckets sent a
message: …"*. Like Telegram, except the agent layer is the relay.

- **Decentralized.** No central server, no hosted component, nothing
  of ours to sign up for. Each user runs a tiny relay daemon on their
  own PC. You add people by **invite token** — nobody hands out an
  IP address — or by **Relay ID** (below). Both paths are proven
  live as of 2026-12-12; the invite is instant, the Relay ID takes
  minutes (see the discovery section for the honest status).
- **Local accounts.** Identity, contacts, and messages live only on your
  PC. Nothing is transferred anywhere except the messages themselves,
  peer to peer.
- **Mutual-add.** Messaging requires a contact relationship: invite →
  contact request → both sides accept and hold each other's keys before
  any message is delivered. Unknown senders are dropped; requests are
  rate-limited and sit in a pending inbox until *you* accept.
- **End-to-end encrypted, post-quantum hybrid.** Messages are encrypted
  with a hybrid KEM (X25519 + ML-KEM-768) and dual-signed (Ed25519 +
  ML-DSA-65). Nothing is stored in plaintext — message bodies at rest
  are ciphertext in local SQLite; keys live in a local keyfile (0600).
- **Store-and-forward.** If your peer's daemon is offline, your daemon
  queues the encrypted message and retries until it lands, verified by a
  signed delivery receipt.
- **Three interfaces, one core.** A CLI, an MCP server (for any
  MCP-capable agent), and a Hermes plugin (tools + `/relay` command + a
  page in the Hermes desktop app's sidebar).

## How it works

```
you ──"tell John this was cool"──▶ your Hermes ──▶ your relay daemon
                                                        │  hybrid-encrypted,
                                                        │  dual-signed envelope
                                                        ▼
John ◀──"Duckets sent a message"── John's Hermes ◀── John's relay daemon
```

Each daemon exposes three peer endpoints (`POST /v1/contact-request`,
`/v1/contact-accept`, `/v1/message`) over plain HTTP to a generic
`host:port`. The channel itself carries no trust: authenticity comes
from the dual signatures, confidentiality from the hybrid encryption.

The full wire spec is in [docs/PROTOCOL.md](docs/PROTOCOL.md) — precise
enough to implement a compatible client from scratch.

## Quickstart

**Not on PyPI yet** — install from source (a fresh clone is the whole
install; there is nothing else to set up):

```bash
git clone https://github.com/Franzferdinan51/hermes-relay.git
cd hermes-relay
pip install -e .        # puts `hermes-relay` + `hermes-relay-mcp` on PATH
```

Then, on **each** person's machine:

```bash
# 1. Create your account (keys are generated locally, never leave).
#    --address is the address you ADVERTISE; --bind is where the daemon
#    LISTENS. Advertising a LAN address while binding only 127.0.0.1
#    (the default) means nobody else can reach you — for a LAN address
#    also pass --bind 0.0.0.0 (or that interface's address).
hermes-relay init --name "Your Name" --address 192.168.1.20:8799 --bind 0.0.0.0

# 2. Run your daemon (background). Both sides' daemons must be running
#    for requests and messages to land immediately; anything sent to
#    an offline peer is queued and retried (store-and-forward).
hermes-relay daemon start
```

Note on `--address`: `--address` is the address you ADVERTISE to
peers — it goes into your invites and discovery records, so use an
address peers can actually reach you at. The daemon's listen socket
is configured separately with `--bind` and `--port` (see
`hermes-relay config`).

**First message — the invite flow (always works, ~2 minutes).** The
Relay-ID flow in the next section needs DHT discovery, which can take
minutes to publish/propagate; the invite is the reliable first run:

```bash
# 3. ONE side prints an invite and sends the (long) token to the other
#    person over any channel they already trust:
hermes-relay invite        # prints an hr1_... token — copy it whole

# 4. The OTHER side adds it (their daemon running):
hermes-relay contacts add 'hr1_...whole token...' --intro "hi, it's me"

# 5. The first side sees the request and accepts it. `requests list`
#    shows an 8-character id — accept takes exactly that short id:
hermes-relay requests list
hermes-relay requests accept <the 8-char id shown>

# 6. Message away (either side — use the name shown in contacts list):
hermes-relay send "John Doe" "that AI news was cool"
hermes-relay inbox
```

**Or add by Relay ID** (no IP changes hands; see the discovery section
for the honest limits): share your ID (`hermes-relay account` shows it:
`hr_XXXX-XXXX-...`, 82 chars), then the other side runs
`hermes-relay contacts add --id hr_...their-id... --intro "hi"`.
Be aware: DHT resolution takes minutes, not seconds (see the
discovery section), and if the record isn't resolvable yet the add
**queues** and the daemon keeps retrying in the background. Use the
invite flow when you need the add to land immediately.

**Try the whole thing on one machine** (two accounts, two terminals):
give each its own home and port — terminal A:
`export HERMES_RELAY_HOME=/tmp/alice`, terminal B:
`export HERMES_RELAY_HOME=/tmp/bob`; init with
`--address 127.0.0.1:8799 --port 8799` (A) / `127.0.0.1:8800` + `8800`
(B), start both daemons, then run steps 3–6 above across the terminals.

Data lives in `~/.hermes-relay` (override with `HERMES_RELAY_HOME`,
or pass `--home DIR` before the subcommand on any call).

## Attachments & rich messages

Messages can carry files — photos, videos, anything:

```bash
hermes-relay send "John Doe" "watch this" --attach clip.mp4 --attach notes.pdf
```

- **How they travel:** each file is encrypted with its own random
  data key (chunked streaming encryption, 1 MiB frames — neither
  side ever holds a whole file in memory) and pushed to the peer's
  daemon as a raw ciphertext stream *before* the message envelope.
  The envelope carries only metadata (name, mime, size, the
  plaintext SHA-256, and the data key wrapped with the same hybrid
  PQ construction as message bodies) inside its signed, encrypted
  payload. Nothing is base64'd into JSON. The receiver re-hashes
  what landed and discards anything that doesn't match its signed
  content address; after decryption the bytes must match the
  SHA-256 or the attachment is shown as corrupt, never as the file.
- **Caps:** **500 MB per file, 1 GB per message** by default — and
  they're settings, not constants: `max_attachment_mb` /
  `max_message_attachments_mb` (`hermes-relay config
  --max-attachment-mb 50`, or the settings form). The sender refuses
  an oversize file before sending a byte; the receiver refuses an
  over-cap push before reading one, and aborts mid-stream if a
  stream overruns — partial blobs are always discarded.
- **Storage:** blobs rest as ciphertext only, in
  `<home>/blobs/`, content-addressed by ciphertext hash. A blob no
  delivered message ever referenced is garbage-collected after 24 h;
  referenced blobs stay. Attachments count against *your* disk on
  both sides — lower the caps if that's a problem.
- **Older peers:** a peer whose client predates attachments still
  gets the **text** — the attachment metadata is just a field it
  ignores (PROTOCOL §5.5, §10). Attachments are invisible to it,
  never a reason to drop the message.
- **Surfaces:** CLI `--attach` (repeatable); MCP/plugin send tools
  take an `attachments` list of local paths; the desktop page has an
  attach button plus drag-and-drop and paste, renders images and
  videos inline (served decrypted by the plugin API — see the media
  note below), other files as download chips, and renders plain
  links plus light markdown (**bold**, *italic*, `code`,
  [links](…)) — escaped first, no raw HTML ever. `inbox`/`history`
  list attachment names; `export --attachments DIR` writes the
  decrypted files next to the chat export. Arrival notifications
  mention attachments ("📎 2 attachments: clip.mp4, notes.pdf");
  for a `local` notification target the watcher also decrypts each
  ready attachment into the media cache and puts its local path in
  the notification, so your agent can open the file directly
  instead of hunting for it. Agents can fetch any attachment on
  demand with `relay_download_attachment` (below).
- **How the page loads media:** the Hermes host authenticates
  plugin-API calls with a session header that only its JSON channel
  (ctx.rest) can attach — a browser-native `<img>`/`<video>` load or
  a download click can't send it, and the host's gate admits a
  headerless request only when it redeems one of the host's own
  path-bound **file tickets** (the mechanism behind
  `POST /api/files/ticket`). Tickets can only be minted for the
  host's file routes, never for a plugin route — an earlier design
  that signed the plugin's own media URLs was self-consistent but
  the real gate rejected them before the plugin code ran. So the
  plugin API, which runs inside the host process, uses the host's
  door directly: for each ready attachment it decrypts the blob
  into a media-cache file in your relay home and mints a host file
  ticket for it, and the /state and thread payloads carry that
  host URL as the attachment's `media_url`. The URL is **absolute**
  (the scheme + host of the request that served the payload): the
  desktop app's renderer is a `file://` document, so a relative
  URL would resolve against the filesystem and never be requested
  at all — that exact failure shipped once and rendered as a
  broken-image icon while every server-side check passed. Audio/video ride the
  host's stream route (ticket good for an hour, Range-served);
  images and other files ride its download route (ticket good for
  60 s / 3 loads — the page re-fetches every ~10 s, and the plugin
  re-mints well inside the TTL). The ticket is bound to exactly
  that one file and dies with your profile; the media-cache
  plaintext is swept once no live ticket can reference it. It
  stays inside the same local-machine trust boundary as the rest
  of the page: a short-lived capability URL for your own browser,
  not a new network surface. Composer uploads take the other
  sanctioned door — ctx.rest's multipart upload channel, which
  carries the host's auth.

## Group chats & multi-send

Two ways to reach more than one person:

- **Multi-send** — the same message to several contacts at once.
  Each recipient gets an ordinary 1:1 copy in their own thread; one
  failing recipient never blocks the others. CLI: `send Bob "…"
  --to Carol`; desktop: the composer's "also send to" chips; agents:
  `send_message_multi` / `relay_send_message_multi`.
- **Group chats** — an ongoing shared thread. A group is a name plus
  a member list (everyone must already be an accepted contact);
  sending fans out one encrypted copy per member, each carrying the
  group block inside its signed payload, so every side files it
  under the same group. No group server, no shared group key in v1,
  roster fixed at creation — the design and its honest trade-offs
  are in [docs/GROUPS.md](docs/GROUPS.md). CLI:
  `group-create "Weekend" --member Bob --member Carol`, then
  `group-send Weekend "…"`; the desktop page lists groups above the
  inbox with a create form; agents get `create_group` /
  `send_group` / `group_history` tools.

## Run the daemon at login (macOS)

`hermes-relay daemon start` runs the daemon by hand, so a reboot
stops it. On macOS, `packaging/macos/` provides a user LaunchAgent
that keeps it alive across logons:

- `packaging/macos/install-service.sh` renders the LaunchAgent
  template (`com.hermes-relay.daemon.plist.tmpl`) into
  `~/Library/LaunchAgents/` with your interpreter and relay home,
  validates it, and loads it with `launchctl bootstrap`. It is safe
  to re-run.
- `packaging/macos/uninstall-service.sh` unloads the service with
  `launchctl bootout` and removes the plist; it does not touch your
  relay home or any account data.

```bash
packaging/macos/install-service.sh
packaging/macos/uninstall-service.sh   # when you want it gone
```

launchd runs `python -m hermes_relay.daemon` in the foreground (the
same `serve_forever()` loop `daemon start` launches) at login, and
restarts it if it crashes. Check status with
`launchctl print gui/$(id -u)/com.hermes-relay.daemon`; output and
errors go to `$HERMES_RELAY_HOME/daemon.launchd.log`
(`~/.hermes-relay/daemon.launchd.log` by default).

**Caution:** while the service is installed, manage it with
`launchctl` — do not also run `hermes-relay daemon start`. The
service owns the listen port, and `daemon status` will not see the
launchd-managed process because it does not write the CLI pidfile.

## Relay ID + discovery — never hand out your IP

Your **Relay ID** (`hr_…`, 82 characters) is derived from your keys:
it packs the DHT lookup key for your endpoint record plus a
cryptographic commitment to your full key set. It's stable for the
life of the account, it's what you share, and it's the only thing
another user needs to add you:

```
hermes-relay contacts add --id hr_ABCD-EFGH-... --intro "hi, it's me"
```

While your daemon runs, it **attempts** to publish a **dual-signed
endpoint record** (your public keys + your chosen addresses + an
expiry) to the public **Mainline DHT** (the BitTorrent Kademlia
network — public decentralized infrastructure; no server of ours, no
registry, no account), refreshing every 10 minutes. Adding by ID
fetches the record, verifies **both** signatures and that the record's
keys hash to exactly the commitment inside the ID, and only then sends
the ordinary contact request to the resolved addresses. A record for
different keys can never resolve for your ID.

**Honest status (2026-12-12): live DHT discovery works — and it is
slow.** After a day in which publishing silently stored nothing (the
put stage never harvested write tokens; the walk also stopped at
dead routing-table entries — postmortem in ROADMAP.md), the client
was fixed and re-proven on the real network the same day: a staged
publish → fresh-client resolve → signature-verified card round-trip
passed, and two throwaway accounts completed the full loop — daemon
publish, add by Relay ID only, contact request, accept, delivered
message. What "works" means in practice: a fresh record took ~3
minutes to become resolvable and a full add-by-ID a few minutes more.
Records live 1 hour and are refreshed every 10 minutes, the DHT is
public infrastructure nobody operates for us (a network that blocks
UDP or DHT traffic breaks it, and then the add queues and retries in
the background), and the **invite flow below remains the fast,
always-in-your-control way to add people**.

**What DHT discovery does NOT do — plainly:**

- It does **not hide your IP**. It removes *handing out* your IP as
  the way people add you. The signed record is public data containing
  the addresses you chose to advertise, anyone who looks up your ID
  can read them, and a peer you connect to sees your IP as with any
  direct connection.
- It does **not punch NAT**. Your daemon still needs at least one
  reachable advertised address (LAN, port-forwarded public, or a VPN
  address) for peers to connect to. Discovery finds the address; it
  can't make an unreachable daemon reachable.
- It is **not a registry**: there is no username to claim and no
  directory of users. An ID is unguessable key material — if you
  don't share it, nobody can look you up, and the mutual-add gate
  still applies to anyone who does.

The full discovery spec is PROTOCOL.md §12. Discovery can be turned
off (`config`/settings: `discovery=off`) — you then publish nothing
and are addable by invite only.

## Addressing — no lock-in to any network

Addresses are generic `host:port` strings. An invite can carry
**multiple candidate addresses** (LAN + public + VPN, say), and senders
try them in order until one answers; store-and-forward retries use the
same fallback. Anything reachable works:

| setup | example address | notes |
|---|---|---|
| same LAN | `192.168.1.20:8799` | zero setup |
| public internet | `203.0.113.7:8799` | port-forward 8799 to your PC |
| any VPN (Tailscale, WireGuard, …) | `100.64.0.2:8799` | just one convenient option |
| same machine / testing | `127.0.0.1:8799` | default bind |

Tailscale is mentioned only as one example — hermes-relay has **no
Tailscale dependency or assumption** anywhere.

**You choose your addresses, both directions.** Your invite advertises
exactly the addresses you selected (`hermes-relay config --addresses
a:1,b:2`, or the Settings page) — nothing is advertised that you didn't
pick. Per contact, you can view all known addresses, set a preferred one
(tried first), or pin it strict so only that address is ever used:

```bash
hermes-relay contacts addresses "John Doe"
hermes-relay contacts prefer "John Doe" 192.168.1.55:8799          # preferred, with fallback
hermes-relay contacts prefer "John Doe" 192.168.1.55:8799 --strict # pinned, no fallback
```

**Exposing the daemon on the open internet:** message *content* stays
end-to-end encrypted and signed, and the mutual-add gate still applies —
strangers can do nothing but leave rate-limited contact requests in a
pending inbox. What the open internet does see is connection metadata
(your IP, timing, ciphertext sizes). If that matters to you, run it on
a LAN or VPN instead. The daemon binds `127.0.0.1` by default; binding a
routable address is an explicit opt-in (`init --bind 0.0.0.0` or
`config --bind …`), and the owner's local control API stays loopback-only
no matter what the peer listener binds.

## The three interfaces

### CLI — `hermes-relay` (alias `relay`)

```
init · invite · account · config           account & settings
daemon start|stop|status                   the peer listener + outbox
contacts list|add|rename|remove|resend     contact management
contacts addresses|prefer                  per-contact address selection
contacts block|unblock                     blocking (see Security);
                                           blocked entries show in `contacts list`
requests list|accept|decline|block         pending contact requests
                                           (accept/decline/block take the
                                           8-char id shown by `requests list`)
send [--to CONTACT …] · inbox · history    messaging (repeat --to to send
                                           the same text to several
                                           contacts at once, each gets
                                           their own 1:1 copy)
group-create · groups · group-send ·       group chats (fan-out: one
group-history                              encrypted copy per member,
                                           shared thread — docs/GROUPS.md)
read --contact X | --id ID… | --all        mark messages read (local
                                           only — no read receipts)
export [--format json|text]                export chats + account info
backup --out FILE · restore --in FILE      passphrase-encrypted key backup
delete-account                             wipe keys + data (asks first)
```

Every command takes `--json` for machine-readable output (put global
flags first: `hermes-relay --home DIR --json contacts list`).
Rename example: `hermes-relay contacts rename "John Doe" "Johnny"` —
afterwards you send to the new label (`send "Johnny" "…"`).

### MCP server — `hermes-relay-mcp` (stdio)

Tools mirroring the CLI, so any MCP-capable agent can use the relay:
`account_info`, `my_invite`, `list_contacts`, `search_contacts`,
`contact_info`, `set_preferred_address`, `set_invite_addresses`,
`rename_contact`, `remove_contact`, `block_contact`, `unblock_contact`,
`list_blocked`, `add_contact`, `add_contact_by_id`, `contact_requests`,
`accept_request`,
`decline_request`, `send_message`, `send_message_multi`, `inbox`,
`relay_mark_read`, `relay_download_attachment`, `history`,
`export_chat`, `create_group`, `list_groups`, `send_group`,
`group_history`, `get_settings`, `update_settings`, `delete_account`.

Example MCP client config:

```json
{ "mcpServers": { "hermes-relay": { "command": "hermes-relay-mcp" } } }
```

The MCP server uses the same data home as the CLI
(`~/.hermes-relay`, or `$HERMES_RELAY_HOME` — set it in the client
config's `env` to use a different account). An account must already
exist (`hermes-relay init` first): the server does not create one,
and it does not start the daemon — run `hermes-relay daemon start`
separately, or sends simply queue until the daemon/peer is reachable.

### Hermes plugin — chat tools, a settings form, and a sidebar page

Copy `hermes_plugin/` into your Hermes plugins directory as
`hermes-relay`, and the `hermes_relay` package into Hermes' Python
environment (`pip install -e .` from a clone there — not on PyPI yet), then enable it
(`hermes plugins enable hermes-relay`). You get:

- **Tools in chat** (`relay_send_message`, `relay_inbox`, …) — say
  "tell John Doe that …" and Hermes does it.
- **`/relay`** — quick status / inbox / invite / requests / contacts.
- **A settings form** in Hermes' Settings → Plugins (display name,
  advertised addresses, daemon bind/port, retry interval) — the same
  settings the CLI (`config`), MCP (`get_settings`/`update_settings`),
  and pages edit. The relay account is the single source of truth; the
  Hermes form syncs with it when the plugin loads, so edits made there
  apply on the next load, and a field can't be reset *to* its default
  from that form (use the CLI, MCP, or the desktop page for that —
  those edit the account directly).
- **A page in the Hermes desktop app**: copy
  `hermes_plugin/desktop/plugin.js` to
  `<hermes home>/desktop-plugins/hermes-relay/plugin.js`, then
  ⌘K → "Reload desktop plugins". A **Relay** entry appears in the
  sidebar with Inbox / Contacts / Requests / Settings tabs, backed by
  the plugin's own API routes (`hermes_plugin/dashboard/plugin_api.py`).
  For non-desktop users, the daemon serves the same page itself at
  `http://127.0.0.1:<port>/` (loopback only).
- **Post-quantum backend**: every Python environment that imports
  `hermes_relay` needs one — preferably `pqcrypto`, or the
  `kyber-py` + `dilithium-py` fallback. The Hermes desktop app serves
  plugin API calls from the gateway's profile-environment venv. If that
  venv has no PQ backend, inbox decryption fails silently and messages
  render as `(undecryptable message)`.
- **Arrival notifications**: a watcher in the plugin polls your inbox
  (a local store read — a stopped daemon just means nothing new
  lands) and, when a message arrives, asks Hermes to surface it via
  `PluginContext.inject_message`, the host's plugin-triggered-turn
  API. The note becomes a turn in the target session/chat and your
  agent tells you — sender name + the message — instead of the
  message sitting silently on the Relay page. Each message notifies
  exactly once per target (state persists across restarts in
  `notify-state.json` in the relay home); mail already unread when a
  target first starts produces a single summary for that target, not
  a storm; anything you read anywhere is never notified. Agents can
  clear read state themselves with `relay_mark_read` (MCP / Hermes
  plugin tool, or `hermes-relay read` on the CLI): mark specific
  message ids, one contact's whole thread, or everything unread —
  so messages an agent already handled stop counting as unread and
  are never announced. Marking read is **local-only bookkeeping**:
  it changes nothing on the wire and sends no read receipt — the
  sender is never told. Agents can also materialize an attachment
  themselves: `relay_download_attachment` (MCP / Hermes plugin
  tool) decrypts one attachment of one message into the media
  cache and returns its local path plus name/size/SHA-256 —
  idempotent, so re-calls reuse the cached file.

  **You pick where notifications go** — `notify_targets`, a list in
  the relay settings, and *every* target fires: `{"type": "local"}`
  is your open Hermes app session (desktop/mobile); `{"type":
  "chat", "platform": "telegram", "chat_id": ...}` is a messaging
  chat, e.g. your Telegram DM with your agent. Leave `chat_id` out
  and the target resolves your **Hermes home channel** for that
  platform at send time (the chat `/sethome` saved) — no ids to
  copy. One user runs app-only, another runs Telegram + app; each
  picks their own. Edit the list from the Relay page's Settings tab
  ("Notify me via"), the CLI (`hermes-relay config --notify-target
  local --notify-target telegram`, repeatable;
  `--notify-targets-clear` resets), or MCP/plugin `update_settings`.

  How the `local` target finds your session: Hermes' keyless
  injection only routes to an attached *classic CLI* session, which
  a desktop-app chat is not — so the plugin first tries keyless,
  then falls back to naming the session explicitly: it reads the
  gateway's own session store (the `gateway_routing` index in the
  profile's `state.db`, with the `sessions.json` mirror as backup),
  picks your profile's most recently active local session — desktop
  app included — and injects by `session_key`, which the host admits
  for any live local session of the profile. The working key is
  cached and re-resolved if the host ever refuses it; with no local
  session open, the watcher simply retries at poll cadence.

  One host opt-in is required, enforced by Hermes itself: add
  `allow_gateway_injection: true` under
  `plugins.entries.hermes-relay` in your Hermes profile config
  (`~/.hermes/config.yaml`), then restart Hermes. Without it the
  host refuses the injection and the watcher keeps retrying quietly
  at poll cadence. Settings (CLI `hermes-relay config`, MCP/plugin
  `update_settings`): `notify` (`on`/`off`, default on),
  `notify_poll_secs` (default 30, minimum 10), `notify_targets` as
  above. The older single-origin fields (`notify_platform` +
  `notify_chat_id`, optionally `notify_user_id`) still work: they
  derive a one-chat target list, and setting them clears any stored
  `notify_targets` so the derivation takes over.

## Security

### What's protected

- **Message content** — hybrid KEM encryption: X25519 + ML-KEM-768
  (FIPS 203) shared secrets combined via HKDF-SHA256 into an
  XSalsa20-Poly1305 key. Confidential if *either* half holds — including
  against harvest-now-decrypt-later collection.
- **Authorship** — dual signatures on every protocol object (contact
  requests, accepts, message payloads, delivery receipts): Ed25519 +
  ML-DSA-65 (FIPS 204) over the same canonical bytes. **Both halves are
  required.** A peer — or a stripping intermediary — cannot remove the
  PQ half: verification fails. There is no classical-only fallback for
  v1 identities.
- **At rest** — the SQLite store has no plaintext column: received
  messages keep their wire ciphertext; your own sent messages are kept
  as a local SecretBox ciphertext under a key that lives only in the
  keyfile. (Decryption happens only in memory, when *you* read your
  inbox/history or explicitly export — those owner-initiated outputs
  are the sanctioned plaintext paths.) The keyfile is mode 0600 in a 0700 directory. Keys are never
  logged and never appear in invites (invites carry public keys only —
  there is a test that greps them).
- **Spam / attack surface** — the peer endpoints are signature-gated
  and rate-limited per source *before* any signature verification; the
  contact-request endpoint is the only one where a stranger can cause
  anything to be stored at all (a capped pending inbox entry), and
  every outcome on every peer endpoint — stored, delivered, blocked,
  invalid — returns the same generic `202 {"status":"accepted"}` (or a
  receipt on verified delivery), so probing reveals nothing. The
  owner's local control API is loopback-only AND requires a custom
  header a cross-origin web page cannot set, so a malicious site can't
  drive it through your browser either.

### Blocking — exact semantics

- Blocking **severs the relationship** (contact and pending request are
  deleted locally) and adds the key to a local blocklist.
- From then on, that key's messages **and** future contact requests are
  **silently dropped**: no error, no receipt, a response indistinguishable
  from your daemon being offline. They learn nothing.
- Blocking is **local-only and never notified** to the other side.
- **Unblock does not restore the contact.** After unblocking, a fresh
  invite/accept round is required before messages flow again.

### Key backup

`hermes-relay backup --out FILE` writes a passphrase-encrypted backup
of your keyfile (scrypt KDF + SecretBox; the file is mode 0600). Anyone
with the file **and** the passphrase owns the account — store it like a
key. `hermes-relay restore --in FILE` on a machine with your `relay.db`
brings the account back whole: same fingerprint, contacts unaffected
(they hold public cards, re-derivable from your keys), and your history
decrypts again because the backup preserves the local at-rest key.
Restore refuses to overwrite an existing account unless you pass
`--force`, and a backup whose payload doesn't match its fingerprint is
rejected before anything is written. There is deliberately no MCP
backup tool: a passphrase should never travel through tool-call logs.

### What's NOT protected (honest threat model)

- **Metadata.** Anyone who can observe the network path sees that two
  IPs exchanged ciphertext, when, and roughly how much. Your contact
  graph itself is never transmitted — it exists only in your local
  store — but a peer necessarily knows your advertised addresses.
  Attachment filenames and types are inside the encrypted payload,
  but a blob push's size and timing are as visible as any message's.
- **Forward secrecy is per-contact, not universal.** Contacts that
  exchange prekey bundles (PROTOCOL §3.1/§5.6) get v2 envelopes:
  in OPK mode each message consumes a one-time prekey whose private
  half is hard-deleted on open, so a later keyfile theft cannot
  decrypt that recorded traffic; SPK-only v2 messages are bounded
  by the 30-day signed-prekey rotation instead. Contacts that never
  announce prekey capability still use static v1 keys — for them a
  stolen keyfile decrypts recorded traffic, exactly as in v1. There
  is no ratchet and no post-compromise security (docs/PREKEYS.md
  states the limits plainly).
- **Your own machine.** Malware or another local user with access to
  `~/.hermes-relay` owns the account. The 0600/0700 permissions are the
  boundary; there is no passphrase layer in v1 (also on the roadmap).
- **Availability.** A peer can simply be offline; store-and-forward
  retries, but nothing can force delivery.
- **The daemon does not survive a reboot by itself.** It runs at login
  only once you install the packaged service (the macOS LaunchAgent in
  `packaging/macos/`, or a scheduled task on Windows). Until then,
  restarting your machine stops your daemon until you start it again.
- **Proxy environment variables apply to peer traffic.** Peer delivery
  uses Python's urllib, which honors `http_proxy`/`https_proxy`:
  on a machine with a proxy configured, traffic to advertised
  addresses outside `no_proxy` may route through that proxy instead of
  going direct.

### Crypto implementation notes

- Classical half: PyNaCl (libsodium) — Ed25519, X25519, XSalsa20-Poly1305.
- PQ half: **pqcrypto** (ML-KEM-768 + ML-DSA-65, PQClean C code in
  prebuilt wheels — installing hermes-relay needs no compiler and no
  system liboqs). If pqcrypto has no wheel for a platform, the
  pure-Python **kyber-py / dilithium-py** pair is a supported fallback
  backend; message rates make pure-Python speed a non-issue, and the
  backend is hidden behind `hermes_relay/pq.py`.
- Invites get bigger with PQ keys: a v1 invite is ~5.9 KB of base64url
  (ML-KEM pk 1184 B + ML-DSA pk 1952 B dominate). Still one
  copy-pasteable string; chunking/QR is a roadmap nicety.

## Prior art — BitChat

hermes-relay borrows design patterns from
[BitChat](https://github.com/permissionlesstech/bitchat) (The Unlicense;
patterns only — this implementation is original): identity as an
on-device keypair with no central registry, store-and-forward "courier"
delivery, copy/paste invite links, and the panic-wipe idea (≈ our
delete-account). Deliberate differences: our transport is IP, not
Bluetooth mesh; our mutual-add gate is stricter than open mesh channels;
and our PQ story is hybrid KEM/dual signatures rather than Noise
sessions. BitChat's Noise + one-time-prekey design was the reference
for our forward-secrecy work (shipped as the v2 prekey agreement,
PROTOCOL §3.1).

## Roadmap

See [ROADMAP.md](ROADMAP.md) — concrete, separately-grabbable work
items: forward secrecy via prekeys, group messaging, and invite
ergonomics, among others. (Attachments and key backup/recovery
were on this list and shipped 2026-12-12.) The transport layer is a clean
pluggable interface (`hermes_relay/transport.py`), so new transports
can slot in without touching crypto, contacts, or the interfaces. A
Bluetooth mesh transport was considered and **dropped** (2026-12-11):
most people's agents are internet-connected anyway, so IP reachability
is the assumption v1+ is built on. The interface stays; the mesh work
doesn't.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest    # unit + two-daemon localhost integration
```

The integration suite runs two real daemons on localhost and proves the
whole flow: invite → request → accept → encrypted send → inbox → reply →
export → delete, plus store-and-forward across a peer outage,
multi-address fallback, strict address pinning, and silent blocking.

## License

MIT — see [LICENSE](LICENSE).
