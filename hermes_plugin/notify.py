"""Inbox notifications for the hermes-relay Hermes plugin.

The relay daemon delivers messages into the local store silently; this
watcher is what makes Hermes *tell* the user. It polls the account's
inbox (a local store read via RelayClient — the daemon being down just
means nothing new lands, so the watcher stays quiet) and, for every
new unread message, asks the Hermes host to surface it through
``PluginContext.inject_message`` — the host's plugin-triggered-turn API
(hermes_cli/plugins_injection.py). The injected text becomes a turn in
the target session/chat, so the agent itself relays the message to
its user — the product's core promise.

**Targets.** Notifications go to every target in the account's
``notify_targets`` setting (see RelayClient.get_settings): the open
local Hermes session (``{"type": "local"}``) and/or messaging chats
(``{"type": "chat", "platform": ..., "chat_id": ...}`` — a chat
target without a chat_id resolves the platform's Hermes home channel
at send time). Duckets gets app-only pings; Stephano gets Telegram
AND the app; each user picks their own list.

Delivery semantics — per target, independently:

- **Once per message per target.** Notified message ids persist per
  target in ``notify-state.json`` (v2) in the relay home, so a plugin
  reload never re-notifies a message it already surfaced anywhere.
- **Baseline, not a storm.** A target's first poll records the
  currently-unread messages as its baseline and surfaces ONE summary
  ("you have N unread relay messages…") instead of one turn per old
  message. The baseline is only persisted once that summary was
  accepted by the host — a refused injection (no session open,
  gateway-injection consent off) leaves the state untouched and is
  retried on a later poll. A target added later baselines fresh: one
  summary of its own, never a replay.
- **Read means silent.** A message read anywhere (Relay page, CLI,
  another client) before its notification landed is never notified;
  one already notified is never repeated.
- **Session-less chats hold, never drop.** A chat target whose
  chat has no committed session on the gateway can never receive
  an injection — the host admits the turn at schedule time but
  denies it at dispatch, because a plugin can continue a chat, not
  open one (found live 2026-12-12: Telegram home-channel alerts
  silently marked notified, never delivered). When a
  ``session_check`` is wired, a chat target with no session is
  skipped entirely — nothing is marked notified, the baseline is
  not consumed — and the owner gets ONE warning via the local
  target telling them the one action that fixes it (message the
  bot once). Once a session exists, delivery proceeds (baseline
  summary first) and the warning re-arms.
- **Failures retry, quietly, per target.** One target refusing breaks
  only its own round; the others still deliver, and the refused one
  retries next poll. Poll errors are logged and swallowed — the
  watcher must never take the plugin (or the agent loop) down.

State migration: v1 state (one global notified set + baselined flag,
from the single-target watcher) is migrated onto the target the v1
settings implied — the configured chat origin when platform+chat_id
were set, else the local session — so upgrading never re-notifies.

The host side has one hard requirement, enforced by Hermes itself:
gateway-routed injection needs ``allow_gateway_injection: true``
under ``plugins.entries.hermes-relay`` in the Hermes profile config.
Without it ``inject_message`` returns False and this watcher simply
keeps retrying at poll cadence (the host rate-limits its own refusal
logs).
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

try:
    from .media_cache import _ensure_media_file
except Exception:  # pragma: no cover - direct-module import shape
    from hermes_plugin.media_cache import _ensure_media_file  # noqa: E402

logger = logging.getLogger(__name__)

STATE_FILENAME = "notify-state.json"
_PREVIEW_CHARS = 280


def format_message_notification(msg: dict,
                                  local_paths: dict | None = None) -> str:
    """The injected turn text for one new relay message.

    Attachment names/count only in the base text — never contents.
    When *local_paths* maps an attachment id to a materialized
    local file (local targets only, see InboxNotifier), one line
    per such attachment gives its path. Either way, attachments
    carry a relay_download_attachment hint so the agent can fetch
    a local copy on demand; no local path is ever included unless
    it was materialized for this (local) target."""
    name = msg.get("peer_name") or "a relay contact"
    body = (msg.get("body") or "").strip()
    if len(body) > _PREVIEW_CHARS:
        body = body[:_PREVIEW_CHARS].rstrip() + "…"
    att_line = ""
    atts = [a for a in (msg.get("attachments") or [])
            if isinstance(a, dict)]
    if atts:
        names = ", ".join(str(a.get("name") or "file") for a in atts[:5])
        if len(atts) > 5:
            names += f", +{len(atts) - 5} more"
        att_line = f"\n\n📎 {len(atts)} attachment" \
                   f"{'s' if len(atts) != 1 else ''}: {names}"
        msg_id = msg.get("id") or ""
        hint_lines = []
        for a in atts:
            aname = str(a.get("name") or "file")
            aid = a.get("id") or ""
            hint_lines.append(
                f"- {aname}: relay_download_attachment can fetch "
                f"it again as a local file "
                f"(message_id={msg_id!r}, attachment_id={aid!r}).")
        if local_paths:
            path_lines = []
            for a in atts:
                aid = a.get("id") or ""
                local = local_paths.get(aid)
                if local:
                    path_lines.append(
                        f"- {a.get('name') or 'file'}: {local} — "
                        f"read this file to see it; do not search "
                        f"the filesystem for it. "
                        f"relay_download_attachment(message_id="
                        f"{msg_id!r}, attachment_id={aid!r}) can "
                        f"fetch it again.")
            if path_lines:
                att_line += "\nLocal copies:\n" + "\n".join(path_lines)
        att_line += "\n" + "\n".join(hint_lines)
    group = msg.get("group") or {}
    group_note = ""
    reply_hint = f"use relay_send_message to {name} or the Relay page"
    if group.get("id"):
        group_note = f" in the group \"{group.get('name') or 'group'}\""
        reply_hint = ("answer the group with relay_send_group "
                      f"(group={group['id']!r}) or the Relay page")
    return (
        f"[hermes-relay] New message from {name}{group_note}:\n\n"
        f"{body}{att_line}\n\n"
        f"(Delivered agent-to-agent over hermes-relay, end-to-end "
        f"encrypted. Let the user know it arrived; if they want to "
        f"answer, {reply_hint}.)"
    )


def format_summary_notification(unread: list[dict]) -> str:
    """The one-shot baseline summary for pre-existing unread mail."""
    count = len(unread)
    latest = unread[0] if unread else {}
    name = latest.get("peer_name") or "a relay contact"
    preview = (latest.get("preview") or "").strip()
    noun = "message" if count == 1 else "messages"
    text = (f"[hermes-relay] You have {count} unread relay {noun} "
            f"waiting (latest from {name}")
    if preview:
        text += f": \"{preview}\""
    text += ("). Let the user know; the full inbox is on the Relay "
             "page, or read it with relay_inbox.)")
    return text


def format_blocked_warning(platform: str, count: int) -> str:
    """The one-time owner warning for a session-less chat target."""
    label = (platform or "chat").strip() or "chat"
    noun = "message is" if count == 1 else "messages are"
    return (
        f"[hermes-relay] {label} alerts are waiting: {count} relay "
        f"{noun} in your inbox, but Hermes can't open a new {label} "
        f"chat on its own — it can only continue one you've started. "
        f"Send your {label} bot any message once (even \"hi\") and "
        f"relay alerts will land there from then on."
    )


def target_key(target: dict) -> str:
    """Stable state key for a notify target: ``local``, or
    ``chat:<platform>:<chat_id>`` — ``@home`` when the chat_id is
    resolved from the platform's home channel at send time."""
    if (target or {}).get("type") == "chat":
        platform = (target.get("platform") or "").strip().lower()
        chat_id = (target.get("chat_id") or "").strip() or "@home"
        return f"chat:{platform}:{chat_id}"
    return "local"


def _v1_implied_target_key(settings: dict) -> str:
    """The target v1's single-origin settings pointed at: the chat
    origin when platform AND chat_id were set (v1 injected keyless
    otherwise), else the local session."""
    platform = (settings.get("notify_platform") or "").strip()
    chat_id = (settings.get("notify_chat_id") or "").strip()
    if platform and chat_id:
        return target_key({"type": "chat", "platform": platform,
                           "chat_id": chat_id})
    return "local"


class _TargetState:
    __slots__ = ("baselined", "notified", "warned")

    def __init__(self, baselined: bool = False, notified=(),
                 warned: bool = False):
        self.baselined = bool(baselined)
        self.notified = set(notified)
        self.warned = bool(warned)


class InboxNotifier:
    """Polls a RelayClient inbox and injects one host turn per new
    unread message **per notify target**. ``client_factory()`` must
    return a RelayClient (or raise); ``inject(text, target) -> bool``
    performs the host injection for one target.
    ``session_check(target) -> bool | None`` (optional) reports
    whether a chat target's chat has a committed gateway session;
    False holds that target's notifications without marking them,
    None means unknown and delivery proceeds as before."""

    def __init__(self, client_factory, inject, *, state_path,
                 poll_secs: int = 30, log=None, session_check=None):
        self._client_factory = client_factory
        self._inject = inject
        self._session_check = session_check
        self._blocked: set[str] = set()
        self._state_path = Path(state_path)
        self._poll_secs = max(10, int(poll_secs))
        self._log = log or logger
        self._targets: dict[str, _TargetState] = {}
        self._pending_v1: _TargetState | None = None
        self._load_state()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._error_streak = 0

    # -- state ---------------------------------------------------------

    def _load_state(self) -> None:
        try:
            data = json.loads(self._state_path.read_text())
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        if data.get("v") == 2 and isinstance(data.get("targets"), dict):
            for key, raw in data["targets"].items():
                if isinstance(raw, dict):
                    self._targets[str(key)] = _TargetState(
                        raw.get("baselined"),
                        [str(x) for x in raw.get("notified", [])],
                        raw.get("warned"))
        elif "notified" in data or "baselined" in data:
            # v1 state: parked until the first poll, when the settings
            # say which target it belongs to.
            self._pending_v1 = _TargetState(
                data.get("baselined"),
                [str(x) for x in data.get("notified", [])])

    def _save_state(self) -> None:
        try:
            self._state_path.write_text(json.dumps({
                "v": 2,
                "targets": {
                    key: {"baselined": st.baselined,
                          "notified": sorted(st.notified),
                          "warned": st.warned}
                    for key, st in sorted(self._targets.items())
                },
            }))
        except OSError as exc:
            self._log.debug("relay notify: state save failed: %s", exc)

    def _migrate_v1(self, settings: dict) -> None:
        if self._pending_v1 is None:
            return
        key = _v1_implied_target_key(settings)
        existing = self._targets.get(key)
        if existing is None:
            self._targets[key] = self._pending_v1
        else:
            existing.baselined = existing.baselined or \
                self._pending_v1.baselined
            existing.notified |= self._pending_v1.notified
        self._pending_v1 = None
        self._save_state()

    # -- polling ---------------------------------------------------------

    def _try_inject(self, text: str, target: dict) -> bool:
        try:
            return bool(self._inject(text, target))
        except Exception as exc:
            self._log.debug("relay notify: inject to %s raised: %s",
                            target_key(target), exc)
            return False

    def _message_text(self, msg: dict, target: dict,
                      client=None) -> str:
        """Notification text for one message on one target. Local
        targets materialize ready attachments into the shared
        media cache first so the injected turn carries a readable
        local path per attachment; chat targets get names + the
        download hint only, never local paths. A materialization
        failure is logged and degrades to names + hint — the
        notification still goes out."""
        local_paths: dict[str, str] = {}
        if client is not None and target_key(target) == "local":
            msg_id = msg.get("id") or ""
            for att in msg.get("attachments") or []:
                if not isinstance(att, dict):
                    continue
                if att.get("state") != "ready" or not att.get("id"):
                    continue
                try:
                    path = _ensure_media_file(client, msg_id, att)
                except Exception as exc:
                    self._log.warning(
                        "relay notify: could not materialize "
                        "attachment %s of message %s: %s",
                        att.get("id"), msg_id, exc)
                    continue
                if path is None:
                    self._log.warning(
                        "relay notify: could not materialize "
                        "attachment %s of message %s",
                        att.get("id"), msg_id)
                    continue
                local_paths[str(att["id"])] = str(path)
        return format_message_notification(
            msg, local_paths=local_paths or None)

    def _poll_target(self, target: dict, unread: list[dict],
                     present_ids: set[str], client=None) -> int:
        """One target's round. Returns accepted notifications; a
        refusal stops only this target's round."""
        key = target_key(target)
        st = self._targets.setdefault(key, _TargetState())
        # Session gate: a chat target with no committed session on
        # the gateway can never receive the injection (the host
        # denies it at dispatch, invisibly to us). Hold everything
        # for this target — no baseline, nothing marked — and let
        # poll_once warn the owner once. Unknown (None) proceeds.
        if (target or {}).get("type") == "chat" \
                and self._session_check is not None:
            try:
                has_session = self._session_check(target)
            except Exception as exc:
                self._log.debug(
                    "relay notify: session check for %s raised: %s",
                    key, exc)
                has_session = None
            if has_session is False:
                self._blocked.add(key)
                return 0
            if has_session is True and st.warned:
                st.warned = False  # delivered — re-arm the warning
                self._save_state()
        # Prune ids the store no longer holds at all (deleted account
        # data, removed contacts); an id that merely flipped to read
        # is dropped by the same rule once it leaves the presented
        # window — it can never become unread again.
        pruned = st.notified - present_ids
        if pruned:
            st.notified -= pruned
            self._save_state()
        if not st.baselined:
            if not unread:
                st.baselined = True
                self._save_state()
                return 0
            if not self._try_inject(
                    format_summary_notification(unread), target):
                return 0  # retry the baseline next poll
            st.notified |= {m["id"] for m in unread}
            st.baselined = True
            self._save_state()
            return 1
        fresh = [m for m in unread if m["id"] not in st.notified]
        sent = 0
        # inbox_view is newest-first; notify oldest first so a burst
        # reads in conversation order.
        for msg in reversed(fresh):
            if not self._try_inject(
                    self._message_text(msg, target, client), target):
                break  # host refused — retry the rest next poll
            st.notified.add(msg["id"])
            sent += 1
            self._save_state()
        return sent

    def poll_once(self) -> int:
        """One poll round across all targets. Returns how many
        notifications the host accepted. Never raises."""
        try:
            client = self._client_factory()
            settings = client.get_settings()
            if settings.get("notify", "on") != "on":
                return 0
            view = client.inbox_view(limit=200)
        except Exception as exc:  # account gone, store locked, …
            self._error_streak += 1
            if self._error_streak == 1:
                self._log.info("relay notify: inbox poll failed (%s); "
                               "will keep retrying quietly", exc)
            return 0
        self._error_streak = 0

        targets = settings.get("notify_targets") or [{"type": "local"}]
        present_ids = {m["id"] for m in view}
        # Older stores can contain blank or unreadable rows. Keep them
        # out of both the baseline count and individual notifications.
        unread = [m for m in view if m.get("unread") and (
            (m.get("body") or "").strip() or any(
                isinstance(att, dict) and att.get("id")
                for att in (m.get("attachments") or [])))]
        sent = 0
        self._blocked = set()
        try:
            self._migrate_v1(settings)
            for target in targets:
                if not isinstance(target, dict):
                    continue
                try:
                    sent += self._poll_target(target, unread,
                                              present_ids, client=client)
                except Exception as exc:  # one target must not starve
                    self._log.warning(  # the others
                        "relay notify: target %s round failed: %s",
                        target_key(target), exc)
            if self._blocked and unread:
                self._warn_blocked(targets, len(unread))
            return sent
        except Exception as exc:  # malformed rows, …
            self._log.warning("relay notify: poll round failed: %s", exc)
            return sent

    def _warn_blocked(self, targets: list, unread_count: int) -> None:
        """One warning per blocked chat target, delivered via the
        local target when one is configured (otherwise a log line —
        there is no consented local surface to surface it on). The
        warned flag persists per target and re-arms once delivery
        succeeds, so a later lapse warns again — once."""
        local_target = next(
            (t for t in targets if isinstance(t, dict)
             and (t or {}).get("type") != "chat"),
            None)
        for target in targets:
            if not isinstance(target, dict):
                continue
            key = target_key(target)
            if key not in self._blocked:
                continue
            st = self._targets.setdefault(key, _TargetState())
            if st.warned:
                continue
            platform = (target.get("platform") or "chat").strip()
            if local_target is None:
                self._log.info(
                    "relay notify: %s target %s has no gateway "
                    "session; holding its notifications (no local "
                    "target configured to warn through)", platform,
                    key)
                st.warned = True
                self._save_state()
                continue
            if self._try_inject(
                    format_blocked_warning(platform, unread_count),
                    local_target):
                st.warned = True
                self._save_state()

    # -- thread ----------------------------------------------------------

    def run(self) -> None:
        while not self._stop.is_set():
            self.poll_once()
            try:
                settings = self._client_factory().get_settings()
                interval = max(10, int(settings.get(
                    "notify_poll_secs", self._poll_secs)))
            except Exception:
                interval = self._poll_secs
            self._stop.wait(interval)

    def start(self) -> bool:
        if self._thread is not None and self._thread.is_alive():
            return False
        self._stop.clear()
        self._thread = threading.Thread(
            target=self.run, name="hermes-relay-notify", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)
        self._thread = None
