"""Regression test: CLI output must survive legacy console encodings.

On Windows (cp1252 console), printing the → in a send confirmation —
or an emoji in a message body — raised UnicodeEncodeError AFTER the
send had already completed (found during the first Windows install,
2026-12-12). main() reconfigures stdout/stderr to UTF-8 up front.
"""

import io
import sys

import hermes_relay.cli as cli


def test_utf8_streams_reconfigures_legacy_console(monkeypatch):
    raw = io.BytesIO()
    legacy = io.TextIOWrapper(raw, encoding="cp1252", write_through=True)
    monkeypatch.setattr(sys, "stdout", legacy)
    cli._utf8_streams()
    print("sent -> 🦆 ok", flush=True)
    assert "🦆".encode("utf-8") in raw.getvalue()


def test_utf8_streams_tolerates_streams_without_reconfigure(monkeypatch):
    class OddStream:
        def reconfigure(self, **kwargs):
            raise ValueError("nope")

    monkeypatch.setattr(sys, "stdout", OddStream())
    monkeypatch.setattr(sys, "stderr", OddStream())
    cli._utf8_streams()  # must not raise
