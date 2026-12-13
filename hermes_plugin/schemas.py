"""Tool schemas for the hermes-relay Hermes plugin — what the model sees.

Names are relay_-prefixed to avoid collisions with other plugins; the
operations mirror the CLI and the MCP server one-to-one.
"""


def _schema(name, description, properties, required=()):
    return {
        "name": name,
        "description": description,
        "parameters": {
            "type": "object",
            "properties": properties,
            "required": list(required),
        },
    }


_STR = {"type": "string"}

ACCOUNT_INFO = _schema(
    "relay_account_info",
    "Show the user's hermes-relay account: display name, fingerprint, "
    "advertised addresses, and contact/request/unread counts. hermes-relay "
    "is decentralized agent-to-agent messaging — no central server.",
    {})

MY_INVITE = _schema(
    "relay_my_invite",
    "Get the user's hermes-relay Relay ID and invite token. The Relay ID "
    "is the forward-facing way to be added — the user shares it outside "
    "the relay (any channel) and people add them by ID, with no IP "
    "address changing hands. The invite token is the fallback.",
    {})

ADD_CONTACT = _schema(
    "relay_add_contact",
    "Add a hermes-relay contact from a Relay ID (hr_...), an invite "
    "token (hr1_...), or a raw host:port address — auto-detected. A "
    "Relay ID is resolved via decentralized DHT discovery and verified "
    "before any request is sent; if it can't be resolved yet the add "
    "is queued and the daemon retries. Messaging unlocks when they "
    "accept the request.",
    {"relay_id": _STR, "invite": _STR, "intro": _STR}, [])

LIST_CONTACTS = _schema(
    "relay_list_contacts",
    "List hermes-relay contacts with status (accepted / pending_out). "
    "Optionally filter by status or search by name/label/fingerprint.",
    {"status": _STR, "search": _STR})

CONTACT_INFO = _schema(
    "relay_contact_info",
    "Full detail for one contact: status, fingerprint, ALL known "
    "addresses in try-order, and whether delivery is pinned strict.",
    {"contact": _STR}, ["contact"])

SET_PREFERRED_ADDRESS = _schema(
    "relay_set_preferred_address",
    "Choose which of a contact's addresses is tried first when sending. "
    "strict=true pins it: only that address is used, no fallback.",
    {"contact": _STR, "address": _STR, "strict": {"type": "boolean"}},
    ["contact", "address"])

SET_INVITE_ADDRESSES = _schema(
    "relay_set_invite_addresses",
    "Set exactly which of the user's own addresses their invite "
    "advertises, in order (e.g. LAN first, then public). Nothing is "
    "advertised that the user didn't choose.",
    {"addresses": {"type": "array", "items": _STR}}, ["addresses"])

RENAME_CONTACT = _schema(
    "relay_rename_contact",
    "Set a local display label for a contact (only changes what this "
    "user sees).",
    {"contact": _STR, "label": _STR}, ["contact", "label"])

REMOVE_CONTACT = _schema(
    "relay_remove_contact",
    "Remove a contact. Their messages will no longer be accepted; they "
    "are not notified.",
    {"contact": _STR}, ["contact"])

BLOCK_CONTACT = _schema(
    "relay_block_contact",
    "Block a contact, a pending requester, or an invite token. Severs "
    "the relationship: their messages AND future contact requests are "
    "silently dropped. Blocking is local-only and never notified.",
    {"target": _STR}, ["target"])

UNBLOCK_CONTACT = _schema(
    "relay_unblock_contact",
    "Remove a block. Does NOT restore the contact — a fresh invite/"
    "accept round is required before messages flow again.",
    {"target": _STR}, ["target"])

CONTACT_REQUESTS = _schema(
    "relay_contact_requests",
    "List pending incoming contact requests (people who used the user's "
    "invite and are waiting for the user to accept).",
    {})

ACCEPT_REQUEST = _schema(
    "relay_accept_request",
    "Accept a pending contact request by id. After accepting, both sides "
    "can message each other.",
    {"request_id": _STR}, ["request_id"])

DECLINE_REQUEST = _schema(
    "relay_decline_request",
    "Decline a pending contact request by id. Silent — the requester is "
    "not notified.",
    {"request_id": _STR}, ["request_id"])

SEND_MESSAGE = _schema(
    "relay_send_message",
    "Send an end-to-end encrypted message to one of the user's accepted "
    "hermes-relay contacts (address them by name, label, or "
    "fingerprint). Use this when the user asks to tell/message a person "
    "something via their agent. If the peer is offline the message is "
    "queued and delivered automatically later. attachments are local "
    "file paths on this machine (images, videos, any files) — streamed "
    "and encrypted like the text.",
    {"contact": _STR, "message": _STR,
     "attachments": {"type": "array", "items": _STR}},
    ["contact", "message"])

INBOX = _schema(
    "relay_inbox",
    "Read the user's unread hermes-relay messages from their contacts' "
    "agents. Present each as '<name> sent a message: <body>'.",
    {"limit": {"type": "integer"}})

DOWNLOAD_ATTACHMENT = _schema(
    "relay_download_attachment",
    "Fetch one attachment of one relay message as a readable local "
    "file: decrypts it into the shared media cache (idempotent — "
    "re-calling reuses the cached file) and returns JSON with "
    "path, name, size, sha256, and mime. Read the returned path "
    "to see the attachment; do not search the filesystem for it.",
    {"message_id": _STR, "attachment_id": _STR},
    ["message_id", "attachment_id"])

MARK_READ = _schema(
    "relay_mark_read",
    "Mark the user's incoming hermes-relay messages as read. Read "
    "state is LOCAL ONLY — the sender is never told (hermes-relay "
    "has no read receipts). Give exactly one selector: ids (specific "
    "message ids), contact (that contact's whole thread), or "
    "all=true (every unread message). Returns how many messages "
    "were marked. Use after reading or handling messages so unread "
    "badges clear and the arrival notifier stays silent about "
    "messages already dealt with.",
    {"ids": {"type": "array", "items": _STR}, "contact": _STR,
     "all": {"type": "boolean"}})

SEND_MESSAGE_MULTI = _schema(
    "relay_send_message_multi",
    "Send the SAME message to several of the user's accepted "
    "hermes-relay contacts at once. Each recipient gets their own "
    "1:1 copy — this is not a group chat (use relay_create_group for "
    "a shared thread). One recipient failing never blocks the "
    "others; the result lists sent and failed separately.",
    {"contacts": {"type": "array", "items": _STR}, "message": _STR,
     "attachments": {"type": "array", "items": _STR}},
    ["contacts", "message"])

CREATE_GROUP = _schema(
    "relay_create_group",
    "Create a hermes-relay group chat with at least two accepted "
    "contacts. Group messages fan out as ordinary encrypted copies "
    "to every member and are filed under one shared group thread on "
    "each side. The roster is fixed at creation in v1.",
    {"name": _STR,
     "members": {"type": "array", "items": _STR}},
    ["name", "members"])

LIST_GROUPS = _schema(
    "relay_list_groups",
    "List the user's hermes-relay group chats with their members.",
    {})

SEND_GROUP = _schema(
    "relay_send_group",
    "Send a message to a hermes-relay group chat (addressed by "
    "group name or id). Every member receives their own encrypted "
    "copy, filed under the group thread.",
    {"group": _STR, "message": _STR,
     "attachments": {"type": "array", "items": _STR}},
    ["group", "message"])

GROUP_HISTORY = _schema(
    "relay_group_history",
    "Read a hermes-relay group chat's history (by group name or "
    "id), chronological, with sender names.",
    {"group": _STR, "limit": {"type": "integer"}}, ["group"])

LEAVE_GROUP = _schema(
    "relay_leave_group",
    "Leave a hermes-relay group chat (addressed by group name or "
    "id). Posts a final '🚪 <name> left the group' message to the "
    "other members first, then removes the group from this side: "
    "it leaves the group list, sends and history to it fail, and "
    "later copies addressed to it arrive as plain 1:1 messages. "
    "Leaving is local — the other members' copies of the history "
    "are untouched.",
    {"group": _STR}, ["group"])

DELETE_MESSAGES = _schema(
    "relay_delete_messages",
    "Delete the user's hermes-relay messages from THIS device "
    "only — deletion is local and cannot retract copies on "
    "contacts' machines. Give exactly one selector: ids (specific "
    "message ids), contact (that contact's whole conversation, "
    "both directions), or group (every message filed under a "
    "group). Returns how many messages were deleted.",
    {"ids": {"type": "array", "items": _STR}, "contact": _STR,
     "group": _STR})

HISTORY = _schema(
    "relay_history",
    "Message history with one contact (or all contacts if omitted).",
    {"contact": _STR, "limit": {"type": "integer"}})

EXPORT_CHAT = _schema(
    "relay_export_chat",
    "Export the user's hermes-relay chats and account info (JSON or "
    "readable text), optionally for one contact only.",
    {"format": {"type": "string", "enum": ["json", "text"]},
     "contact": _STR})

GET_SETTINGS = _schema(
    "relay_get_settings",
    "Read hermes-relay settings: display name, advertised addresses, "
    "daemon bind/port, store-and-forward retry interval.",
    {})

_NOTIFY_TARGETS = {
    "type": "array",
    "description": "where arrival notifications go; every target "
                   "fires. Each item is {\"type\": \"local\"} (the "
                   "open Hermes app session) or {\"type\": \"chat\", "
                   "\"platform\": ..., \"chat_id\": ... (optional — "
                   "omitted means the platform's Hermes home "
                   "channel), \"user_id\": ... (optional)}. An empty "
                   "list resets to the local session only.",
    "items": {"type": "object",
              "properties": {
                  "type": {"type": "string", "enum": ["local", "chat"]},
                  "platform": _STR,
                  "chat_id": _STR,
                  "user_id": _STR},
              "required": ["type"]}}

UPDATE_SETTINGS = _schema(
    "relay_update_settings",
    "Update hermes-relay settings (only provided fields change). "
    "bind/port apply on daemon restart; the rest apply immediately. "
    "notify* fields control inbox arrival notifications in Hermes: "
    "notify on/off, notify_poll_secs, and notify_targets — the list "
    "of places notifications are delivered (the open local session "
    "and/or messaging chats such as the user's Telegram DM; every "
    "target fires). The legacy notify_platform/notify_chat_id/"
    "notify_user_id fields set a single chat origin and clear any "
    "stored target list.",
    {"name": _STR,
     "addresses": {"type": "array", "items": _STR},
     "bind": _STR,
     "port": {"type": "integer"},
     "flush_interval_secs": {"type": "integer"},
     "notify": {"type": "string", "enum": ["on", "off"]},
     "notify_poll_secs": {"type": "integer"},
     "notify_targets": _NOTIFY_TARGETS,
     "notify_platform": _STR,
     "notify_chat_id": _STR,
     "notify_user_id": _STR,
     "max_attachment_mb": {"type": "integer"},
     "max_message_attachments_mb": {"type": "integer"}})

ALL = [
    ACCOUNT_INFO, MY_INVITE, ADD_CONTACT, LIST_CONTACTS, CONTACT_INFO,
    SET_PREFERRED_ADDRESS, SET_INVITE_ADDRESSES, RENAME_CONTACT,
    REMOVE_CONTACT, BLOCK_CONTACT, UNBLOCK_CONTACT, CONTACT_REQUESTS,
    ACCEPT_REQUEST, DECLINE_REQUEST, SEND_MESSAGE, INBOX,
    DOWNLOAD_ATTACHMENT, MARK_READ, SEND_MESSAGE_MULTI, CREATE_GROUP,
    LIST_GROUPS, SEND_GROUP, GROUP_HISTORY, LEAVE_GROUP,
    DELETE_MESSAGES,
    HISTORY, EXPORT_CHAT, GET_SETTINGS, UPDATE_SETTINGS,
]
