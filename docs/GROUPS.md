# Group chats — design (v1, shipped on the dev branch)

Status: implemented. This is the design the ROADMAP's "Group
messaging — design doc first" item asked for; the decisions below
are the ones the code follows.

## Model: fan-out, no group key, no group server

A group is a **local record** — `{id, name, members}` where members
is a list of sign_pubs — plus a convention for messages:

- Sending to a group = sending one ordinary §5.3 message **per
  member**, each encrypted to that member exactly like a 1:1
  message, each with its own id, delivery state, and receipt.
- The decrypted payload of each copy carries one extra field:

  ```json
  "group": {"id": "<uuid hex>", "name": "Weekend",
            "members": ["<sign_pub>", "..."]}
  ```

  `members` is the FULL roster including the sender, asserted by
  the sender and covered by the payload's dual signatures — as
  trustworthy as the body itself, no more, no less.
- A receiver files the copy under `group.id` and learns the roster
  from the block — **first roster wins**: the first block seen for
  a group id sets the local roster, and later blocks (same id, any
  sender) file their message but never rewrite it. A signature
  proves a sender asserted a roster, not that they may change
  yours; without this rule a member could add a stranger to the
  roster and your next reply would fan out to them. A peer whose
  client predates groups ignores the field (§10) and shows a plain
  1:1 message — the text always arrives.

There is deliberately **no shared group key** in v1: fan-out reuses
the audited per-contact hybrid encryption, per-member receipts, the
store-and-forward queue, and attachment blobs unchanged. The cost
is O(members) envelopes per message and no cryptographic proof
that every member received the *same* roster (a malicious sender
can tell different members different rosters — the same trust a
sender already has over the bodies they sign). A group key with
sender-keys ratcheting is the v2 conversation, alongside prekeys.

## Membership

- The roster is **fixed at creation** in v1. There is no add/remove
  message type: "changing" a group means creating a new one. This
  keeps every member's view of history consistent — nobody can be
  silently added to a history they never received, and nobody
  removed keeps receiving copies under the same id.
- The creator needs every member to be an **accepted contact**
  first (the mutual-add rule is unchanged). A member who is not
  YOUR contact can still appear in a roster you receive — but
  fan-out uses the ordinary send path, so that member's copies to
  you are dropped at ingress like any other stranger message
  (§5.3) until you add each other. In practice a working group is
  a clique of mutual contacts; the surfaces say so when a group
  send partially fails.

## Blocking

Blocking a member works exactly as in 1:1 (§6): their copies to
you — group copies included — are dropped silently at ingress.
Your copies still fan out to them (they are a member of the roster
you hold) unless you also remove them, which in v1 means a new
group. Blocking is about what reaches YOU; it was never a
group-admin tool, and v1 doesn't pretend otherwise.

## Leaving

Leaving is the one membership change v1 supports, and — like
everything else here — it is **local**:

- `leave` first posts one final group message,
  "🚪 <your name> left the group", through the ordinary fan-out
  path, so the remaining members see the departure in the thread.
  If no member is reachable, the leave still happens; the farewell
  is a courtesy, not a precondition.
- Your side then flags the group **left**: it disappears from the
  group list, `group-send` / `group-history` fail with the usual
  "no group matches" error, and the roster you hold stops fanning
  out.
- The other members' rosters still include you (their records are
  theirs), so their group messages keep fanning a copy to you —
  but on your side those copies now file as **plain 1:1 messages**
  from the sender. A left group is never resurrected by incoming
  traffic.
- History already filed under the group stays in your store (it
  surfaces in the members' 1:1 threads without the group badge)
  until you delete it. Deletion is local too: `delete --group`
  removes every message filed under a group from YOUR device
  only — likewise `delete --id` / `delete --contact` for single
  messages and whole conversations. Nothing is ever retracted
  from another member's machine; there is no delete on the wire.
- There is no rejoin in v1: coming back means somebody creates a
  new group (a new id, a fresh roster) — consistent with the
  fixed-roster rule above.

## Receipts, read state, history, export

- Delivery receipts are per copy (per member), as in 1:1. The
  group thread shows each outgoing copy's own state.
- Read state is local, as everywhere in relay: opening the group
  thread marks its incoming messages read; there are no read
  receipts on the wire.
- History: each side's group thread is built from the copies that
  side actually sent/received — a member who was offline sees the
  messages once store-and-forward delivers their copies.
- Export includes group messages with their group id/name, like
  any other message.

## Multi-send is not a group

`send_multi` (CLI `--to`, MCP `send_message_multi`, the desktop
composer's "also send to") sends the same text to several contacts
as independent 1:1 messages — no group block, no shared thread.
Groups are for ongoing shared conversations; multi-send is for
announcements.
