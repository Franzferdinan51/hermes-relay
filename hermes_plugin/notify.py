"""Inbox notifications for the hermes-relay Hermes plugin.

The relay daemon delivers messages into the local store silently; this
watcher is what makes Hermes *tell* the user. It polls the account's
inbox (a local store read via RelayClient — the daemon being down just
means nothing new lands, so the watcher stays quiet) and, for every
new unread message, asks the Hermes host to surface it through
``PluginContext.inject_message`` — the host's plugin-triggered-turn API
(hermes_cli/plugins_injection.py). The injected text becomes a turn in
the user's open local session (or, when a notify origin is configured,
in that messaging chat), so the agent itself relays the message to its
user — the product's core promise.

Delivery semantics:

- **Once per message.** Notified message ids persist in
  ``notify-state.json`` in the relay home, so a plugin reload never
  re-notifies a message it already surfaced.
- **Baseline, not a storm.** The first poll after install records the
  currently-unread messages as the baseline and surfaces ONE summary
  ("you have N unread relay messages…") instead of one turn per old
  message. The baseline is only persisted once that summary was
  accepted by the host (or there was nothing unread) — a refused
  injection (no session open, gateway-injection consent off) leaves
  the state untouched and is retried on a later poll.
- **Read means silent.** A message read anywhere (Relay page, CLI,
  another client) before its notification landed is never notified;
  one already notified is never repeated.
- **Failures retry, quietly.** A refused/failed injection stops the
  current round; the message stays un-notified and is retried on the
  next poll. Poll errors are logged and swallowed — the watcher must
  never take the plugin (or the agent loop) down with it.

The host side has one hard requirement, enforced by Hermes itself:
gateway-routed injection needs ``allow_gateway_injection: true`` under
``plugins.entries.hermes-relay`` in the Hermes profile config. Without
it ``inject_message`` returns False and this watcher simply keeps
retrying at poll cadence (the host rate-limits its own refusal logs).
"""

from __future__ import annotations

import json
import logging
import threading
import time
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
    return (
        f"[hermes-relay] New message from {name}:\n\n"
        f"{body}\n\n"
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


class InboxNotifier:
    """Polls a RelayClient inbox and injects one host turn per new
    unread message. ``client_factory()`` must return a RelayClient (or
    raise); ``inject(text) -> bool`` performs the host injection."""

    def __init__(self, client_factory, inject, *, state_path,
                 poll_secs: int = 30, log=None):
        self._client_factory = client_factory
        self._inject = inject
        self._state_path = Path(state_path)
        self._poll_secs = max(10, int(poll_secs))
        self._log = log or logger
        self._notified: set[str] = set()
        self._baselined = False
        self._load_state()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._error_streak = 0

    # -- state ---------------------------------------------------------

    def _load_state(self) -> None:
        try:
            data = json.loads(self._state_path.read_text())
            self._notified = {str(x) for x in data.get("notified", [])}
            self._baselined = bool(data.get("baselined"))
        except (OSError, ValueError):
            self._notified = set()
            self._baselined = False

    def _save_state(self, present_ids: set[str] | None = None) -> None:
        # Prune ids the store no longer holds at all (deleted account
        # data, removed contacts) so the file stays bounded; an id that
        # merely flipped to read is dropped by the same rule once it
        # leaves the presented window — it can never become unread
        # again, so forgetting it is safe.
        if present_ids is not None:
            self._notified &= present_ids
        try:
            self._state_path.write_text(json.dumps({
                "v": 1,
                "baselined": self._baselined,
                "notified": sorted(self._notified),
            }))
        except OSError as exc:
            self._log.debug("relay notify: state save failed: %s", exc)

    # -- polling ---------------------------------------------------------

    def poll_once(self) -> int:
        """One poll round. Returns how many notifications the host
        accepted. Never raises."""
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

        present_ids = {m["id"] for m in view}
        unread = [m for m in view if m.get("unread")]
        sent = 0
        try:
            if not self._baselined:
                if not unread:
                    self._baselined = True
                    self._save_state(present_ids)
                    return 0
                if not self._inject(format_summary_notification(unread)):
                    return 0  # retry the baseline next poll
                self._notified |= {m["id"] for m in unread}
                self._baselined = True
                self._save_state(present_ids)
                return 1

            fresh = [m for m in unread if m["id"] not in self._notified]
            # inbox_view is newest-first; notify oldest first so a burst
            # reads in conversation order.
            for msg in reversed(fresh):
                if not self._inject(format_message_notification(msg)):
                    break  # host refused — retry the rest next poll
                self._notified.add(msg["id"])
                sent += 1
                self._save_state(present_ids)
            if not fresh:
                self._save_state(present_ids)  # prune pass
            return sent
        except Exception as exc:  # inject() raising, malformed rows, …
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
