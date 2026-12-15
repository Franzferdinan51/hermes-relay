# hermes-relay — Hermes plugin

Gives Hermes Agent the relay tools, a `/relay` command, a settings
form, and a desktop sidebar page.

## Install

1. Install the core package into the Python environment Hermes runs in:

   ```bash
   pip install -e .        # from a clone of the repo (not on PyPI yet)
   ```

2. Create the local account once (terminal):

   ```bash
   hermes-relay init --name "Your Name" --address 192.168.1.20:8799 --bind 0.0.0.0
   hermes-relay daemon start
   # (--bind matters: advertising a LAN address while binding the
   # 127.0.0.1 default leaves you unreachable from other machines.)
   ```

3. Install the plugin (this directory) as a Hermes user plugin:

   ```bash
   cp -r hermes_plugin ~/.hermes/plugins/hermes-relay
   hermes plugins enable hermes-relay
   ```

   The account home defaults to `~/.hermes-relay`; set
   `HERMES_RELAY_HOME` in Hermes' environment to use another.

4. Desktop page (optional): copy `desktop/plugin.js` to
   `<hermes home>/desktop-plugins/hermes-relay/plugin.js`, then in the
   desktop app press ⌘K → **Reload desktop plugins**. A **Relay** row
   appears in the sidebar. The page talks to `dashboard/plugin_api.py`
   (mounted at `/api/plugins/hermes-relay/`); backend changes need a
   gateway/desktop restart to remount, while `plugin.js` hot-reloads.

## What you get

- **Desktop page (`/hermes-relay`)** — a native-feeling chat client built
  on the Hermes plugin UI kit:
  - **Chats**: searchable conversation list (unread-only filter), group
    rows, and a master–detail thread view with day separators, bubbles,
    per-message copy/delete, image/video/audio/file previews, drag-drop
    and paste attachments, and Enter-to-send replies that auto-refresh
    every 4 s.
  - **Start a conversation** composer (1:1 or multi-recipient), plus
    group creation and group threads (send, clear history, leave).
  - **Contacts**: add by Relay ID / invite token / address with paste
    detection, pending DHT lookups with cancel, searchable contact cards,
    inline manage panel (preferred address + strict pin, rename,
    resend request, block, remove) and blocked list with unblock.
  - **Requests**: accept / decline / block incoming contact requests with
    intro previews, fingerprints and Relay IDs.
  - **Settings**: dirty-tracked form (polling never clobbers edits) for
    profile, addresses, daemon bind/port, retry/discovery intervals,
    DHT discovery on/off, notification switches (local + Telegram),
    limits; plus Relay ID / invite copy buttons, JSON export to
    clipboard, and a two-step danger zone for account deletion.
  - **At a glance**: header daemon health pill and unread badge, a
    status-bar chip (daemon dot + unread count, click opens Relay) and a
    ⌘K command (“Open Hermes Relay”).
- Tools: `relay_send_message`, `relay_inbox`, `relay_mark_read`
  (mark messages read by id, by contact, or all — local-only, no
  read receipts), `relay_history`,
  `relay_list_contacts`, `relay_contact_info`, `relay_add_contact`
  (by Relay ID, invite token, or address — auto-detected),
  `relay_set_preferred_address`, `relay_set_invite_addresses`,
  `relay_contact_requests`, `relay_accept_request`,
  `relay_decline_request`, `relay_block_contact`, `relay_unblock_contact`,
  `relay_rename_contact`, `relay_remove_contact`, `relay_account_info`,
  `relay_my_invite` (returns the Relay ID as well as the invite),
  `relay_export_chat`, `relay_get_settings`, `relay_update_settings`.
- `/relay [status|inbox|invite|requests|contacts]`.
- A settings form under Settings → Plugins (name, advertised
  addresses, daemon bind/port, retry interval) — the same settings the
  CLI, MCP server, and pages edit.
