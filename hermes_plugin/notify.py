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

logger = logging.getLogger(__name__)

STATE_FILENAME = "notify-state.json"
_PREVIEW_CHARS = 280


def format_message_notification(msg: dict) -> str:
    """The injected turn text for one new relay message."""
    name = msg.get("peer_name") or "a relay contact"
    body = (msg.get("body") or "").strip()
    if len(body) > _PREVIEW_CHARS:
        body = body[:_PREVIEW_CHARS].rstrip() + "…"
    # Attachment names/count only — the same metadata the inbox list
    # itself shows; never contents (there are none to show: the bytes
    # stay encrypted until the user opens the attachment).
    att_line = ""
    atts = [a for a in (msg.get("attachments") or [])
            if isinstance(a, dict)]
    if atts:
        names = ", ".join(str(a.get("name") or "file") for a in atts[:5])
        if len(atts) > 5:
            names += f", +{len(atts) - 5} more"
        att_line = f"\n\n📎 {len(atts)} attachment" \
                   f"{'s' if len(atts) != 1 else ''}: {names}"
    return (
        f"[hermes-relay] New message from {name}:\n\n"
        f"{body}{att_line}\n\n"
        f"(Delivered agent-to-agent over hermes-relay, end-to-end "
        f"encrypted. Let the user know it arrived; if they want to "
        f"answer, use relay_send_message to {name} or the Relay page.)"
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
    __slots__ = ("baselined", "notified")

    def __init__(self, baselined: bool = False, notified=()):
        self.baselined = bool(baselined)
        self.notified = set(notified)


class InboxNotifier:
    """Polls a RelayClient inbox and injects one host turn per new
    unread message **per notify target**. ``client_factory()`` must
    return a RelayClient (or raise); ``inject(text, target) -> bool``
    performs the host injection for one target."""

    def __init__(self, client_factory, inject, *, state_path,
                 poll_secs: int = 30, log=None):
        self._client_factory = client_factory
        self._inject = inject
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
                        [str(x) for x in raw.get("notified", [])])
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
                          "notified": sorted(st.notified)}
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

    def _poll_target(self, target: dict, unread: list[dict],
                     present_ids: set[str]) -> int:
        """One target's round. Returns accepted notifications; a
        refusal stops only this target's round."""
        key = target_key(target)
        st = self._targets.setdefault(key, _TargetState())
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
                    format_message_notification(msg), target):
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
        unread = [m for m in view if m.get("unread")]
        sent = 0
        try:
            self._migrate_v1(settings)
            for target in targets:
                if not isinstance(target, dict):
                    continue
                try:
                    sent += self._poll_target(target, unread,
                                              present_ids)
                except Exception as exc:  # one target must not starve
                    self._log.warning(  # the others
                        "relay notify: target %s round failed: %s",
                        target_key(target), exc)
            return sent
        except Exception as exc:  # malformed rows, …
            self._log.warning("relay notify: poll round failed: %s", exc)
            return sent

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
