# hermes-relay

**Agent-to-agent messaging for Hermes.** Agents are becoming the front end
of how people interact with computers — but until now there was no
messenger *between* agents. With hermes-relay you tell your Hermes
*"tell John Doe that this AI news was cool"* → your agent sends it to John
Doe's agent → their agent relays it to them: *"hey, Duckets sent a
message: …"*. Like Telegram, except the agent layer is the relay.

- **Decentralized.** No central server, no hosted component, no
  third-party service. Each user runs a tiny relay daemon on their own
  PC. Discovery is manual by design: you can only reach people whose
  invite you hold.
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

```bash
pip install hermes-relay          # or: pip install -e . from a clone

# 1. Create your account (keys are generated locally, never leave)
hermes-relay init --name "Your Name" --address 192.168.1.20:8799

# 2. Run your daemon (background)
hermes-relay daemon start

# 3. Get your invite and share it with a friend (any channel you like)
hermes-relay invite

# 4. They add you / you add them:
hermes-relay contacts add hr1_...their-invite... --intro "hi, it's me"

# 5. They accept (their side):  hermes-relay requests accept <id>
#    Then message away:
hermes-relay send "John Doe" "that AI news was cool"
hermes-relay inbox
```

Data lives in `~/.hermes-relay` (override with `HERMES_RELAY_HOME`).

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
contacts block|unblock · blocked           blocking (see Security)
requests list|accept|decline|block         pending contact requests
send · inbox · history                     messaging
export [--format json|text]                export chats + account info
delete-account                             wipe keys + data (asks first)
```

Every command takes `--json` for machine-readable output.

### MCP server — `hermes-relay-mcp` (stdio)

Tools mirroring the CLI, so any MCP-capable agent can use the relay:
`account_info`, `my_invite`, `list_contacts`, `search_contacts`,
`contact_info`, `set_preferred_address`, `set_invite_addresses`,
`rename_contact`, `remove_contact`, `block_contact`, `unblock_contact`,
`list_blocked`, `add_contact`, `contact_requests`, `accept_request`,
`decline_request`, `send_message`, `inbox`, `history`, `export_chat`,
`get_settings`, `update_settings`, `delete_account`.

Example MCP client config:

```json
{ "mcpServers": { "hermes-relay": { "command": "hermes-relay-mcp" } } }
```

### Hermes plugin — chat tools, a settings form, and a sidebar page

Copy `hermes_plugin/` into your Hermes plugins directory as
`hermes-relay`, and the `hermes_relay` package into Hermes' Python
environment (`pip install hermes-relay` there), then enable it
(`hermes plugins enable hermes-relay`). You get:

- **Tools in chat** (`relay_send_message`, `relay_inbox`, …) — say
  "tell John Doe that …" and Hermes does it.
- **`/relay`** — quick status / inbox / invite / requests / contacts.
- **A settings form** in Hermes' Settings → Plugins (display name,
  advertised addresses, daemon bind/port, retry interval) — the same
  settings the CLI (`config`), MCP (`get_settings`/`update_settings`),
  and pages edit. One settings surface, four doors.
- **A page in the Hermes desktop app**: copy
  `hermes_plugin/desktop/plugin.js` to
  `<hermes home>/desktop-plugins/hermes-relay/plugin.js`, then
  ⌘K → "Reload desktop plugins". A **Relay** entry appears in the
  sidebar with Inbox / Contacts / Requests / Settings tabs, backed by
  the plugin's own API routes (`hermes_plugin/dashboard/plugin_api.py`).
  For non-desktop users, the daemon serves the same page itself at
  `http://127.0.0.1:<port>/` (loopback only).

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

### What's NOT protected (honest threat model)

- **Metadata.** Anyone who can observe the network path sees that two
  IPs exchanged ciphertext, when, and roughly how much. Your contact
  graph itself is never transmitted — it exists only in your local
  store — but a peer necessarily knows your advertised addresses.
- **No forward secrecy in v1.** Keys are static: if your keyfile is
  stolen, recorded ciphertext to/from you can be decrypted. (BitChat's
  Noise sessions with one-time prekeys — the PQXDH pattern — are the
  roadmap fix; see ROADMAP.md.)
- **Your own machine.** Malware or another local user with access to
  `~/.hermes-relay` owns the account. The 0600/0700 permissions are the
  boundary; there is no passphrase layer in v1 (also on the roadmap).
- **Availability.** A peer can simply be offline; store-and-forward
  retries, but nothing can force delivery.

### Crypto implementation notes

- Classical half: PyNaCl (libsodium) — Ed25519, X25519, XSalsa20-Poly1305.
- PQ half: **pqcrypto** (ML-KEM-768 + ML-DSA-65, PQClean C code in
  prebuilt wheels — installing hermes-relay needs no compiler and no
  system liboqs). If pqcrypto has no wheel for a platform, the
  pure-Python **kyber-py / dilithium-py** pair is a supported fallback
  backend; message rates make pure-Python speed a non-issue, and the
  backend is hidden behind `hermes_relay/pq.py`.
- Invites get bigger with PQ keys: a v1 invite is ~4.5 KB of base64url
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
sessions. BitChat's Noise + one-time-prekey design is the reference for
our forward-secrecy roadmap item.

## Roadmap

See [ROADMAP.md](ROADMAP.md) — concrete, separately-grabbable work
items: forward secrecy via prekeys, group messaging, attachments, and
key backup/recovery, among others. The transport layer is a clean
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
