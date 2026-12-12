#!/usr/bin/env python3
"""Standalone real-Mainline-DHT smoke test for hermes-relay discovery.

Creates a throwaway identity, publishes a signed endpoint record
advertising 127.0.0.1:8799 to the public Mainline DHT (BEP 44), then
looks it up from a second, fresh DHT instance and verifies the
returned card with ``resolve_card``.

Prints PASS/FAIL lines and exits 0 only if the verified card
round-trips exactly. A watchdog guarantees the script always exits
within 240 seconds, whatever the network does.

Usage (from the repo root):

    python3 scripts/dht_smoke.py

Requires outbound UDP to the Mainline DHT bootstrap nodes.
"""

from __future__ import annotations

import os
import signal
import sys
import threading
import time
from pathlib import Path

# Make the in-repo package importable when run as a plain script
# (sys.path[0] is scripts/, not the repo root, and the package may
# not be installed).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hermes_relay.crypto import new_identity
from hermes_relay.discovery import (
    MainlineDHT,
    build_endpoint_record,
    card_relay_id,
    identity_relay_id,
    resolve_card,
)

OVERALL_TIMEOUT_SECS = 240
ADVERTISED_ADDRESS = "127.0.0.1:8799"
IDENTITY_NAME = "dht-smoke"
LOOKUP_ATTEMPTS = 3
LOOKUP_RETRY_DELAY_SECS = 5
# Do not start a retry after this point; the first attempt always runs.
RETRY_CUTOFF_SECS = 180


def _log(message: str) -> None:
    print(message, flush=True)


def main() -> int:
    started = time.monotonic()

    # 1. Throwaway identity --------------------------------------------------
    try:
        identity = new_identity(name=IDENTITY_NAME)
    except Exception as exc:
        _log(f"FAIL: new_identity raised {exc!r}")
        return 1
    relay_id = identity_relay_id(identity)
    _log(f"[smoke] relay_id={relay_id}")

    # 2. Endpoint record advertising 127.0.0.1:8799 -------------------------
    try:
        record = build_endpoint_record(identity, [ADVERTISED_ADDRESS])
    except Exception as exc:
        _log(f"FAIL: build_endpoint_record raised {exc!r}")
        return 1
    if record.get("relay_id") != relay_id:
        _log("FAIL: endpoint record relay_id does not match identity")
        return 1
    _log(f"[smoke] built endpoint record seq={record.get('seq')}")

    # 3. Publish with the first MainlineDHT instance ------------------------
    publisher = MainlineDHT(deadline=60)
    try:
        published = publisher.publish(identity, record)
    except Exception as exc:
        _log(f"FAIL: publish raised {exc!r}")
        return 1
    if not published:
        _log("FAIL: publish returned False (DHT unreachable or put failed)")
        return 1
    _log("PASS: publish accepted by the Mainline DHT")

    # 4. Look up from a SECOND fresh instance and verify --------------------
    lookup_client = MainlineDHT(deadline=60)
    card = None
    for attempt in range(1, LOOKUP_ATTEMPTS + 1):
        if attempt > 1:
            elapsed = time.monotonic() - started
            if elapsed > RETRY_CUTOFF_SECS:
                _log(
                    f"[smoke] not retrying lookup after {elapsed:.0f}s "
                    f"(cutoff {RETRY_CUTOFF_SECS}s)"
                )
                break
            _log(f"[smoke] retrying lookup (attempt {attempt})")
            time.sleep(LOOKUP_RETRY_DELAY_SECS)
        try:
            card = resolve_card(lookup_client, relay_id)
        except Exception as exc:
            _log(f"FAIL: resolve_card raised {exc!r}")
            return 1
        if card is not None:
            break
        _log(f"[smoke] lookup attempt {attempt} returned no verified card")

    if card is None:
        _log("FAIL: resolve_card returned None (record not found/verified)")
        return 1
    _log("PASS: resolve_card returned a verified card")

    # 5. The verified card must round-trip exactly --------------------------
    expected = {
        "name": IDENTITY_NAME,
        "sign_pub": identity.sign_pub_b64,
        "box_pub": identity.box_pub_b64,
        "mlkem_pub": identity.mlkem_pub_b64,
        "mldsa_pub": identity.mldsa_pub_b64,
    }
    mismatches = [
        key for key, value in expected.items() if card.get(key) != value
    ]
    if card.get("addresses") != [ADVERTISED_ADDRESS]:
        mismatches.append("addresses")
    if card.get("address") != ADVERTISED_ADDRESS:
        mismatches.append("address")
    try:
        if card_relay_id(card) != relay_id:
            mismatches.append("relay_id")
    except Exception:
        mismatches.append("relay_id")

    if mismatches:
        _log(
            "FAIL: verified card does not round-trip "
            f"(mismatched fields: {', '.join(mismatches)})"
        )
        return 1

    _log(
        "PASS: card round-trips "
        f"(name={card.get('name')!r} addresses={card.get('addresses')!r})"
    )
    _log(f"PASS: DHT smoke test succeeded in {time.monotonic() - started:.1f}s")
    return 0


class _WatchdogTimeout(TimeoutError):
    pass


def _on_alarm(signum, frame):  # noqa: ANN001 - signal handler signature
    raise _WatchdogTimeout(
        f"watchdog fired after {OVERALL_TIMEOUT_SECS}s"
    )


def _on_timer() -> None:
    # Backstop for platforms without SIGALRM and for the case where the
    # alarm handler cannot interrupt what the main thread is doing.
    _log(
        f"FAIL: watchdog timeout after {OVERALL_TIMEOUT_SECS}s; forcing exit"
    )
    os._exit(124)


def run_with_watchdog() -> int:
    use_alarm = hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")
    if use_alarm:
        signal.signal(signal.SIGALRM, _on_alarm)
        signal.setitimer(
            signal.ITIMER_REAL, OVERALL_TIMEOUT_SECS, OVERALL_TIMEOUT_SECS
        )

    timer = threading.Timer(OVERALL_TIMEOUT_SECS, _on_timer)
    timer.daemon = True
    timer.start()
    try:
        try:
            return main()
        except _WatchdogTimeout:
            _log(
                f"FAIL: watchdog timeout after {OVERALL_TIMEOUT_SECS}s"
            )
            return 1
        except Exception as exc:
            _log(f"FAIL: unexpected error: {exc!r}")
            return 1
    finally:
        timer.cancel()
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == "__main__":
    sys.exit(run_with_watchdog())
