"""Regression tests for the `daemon status` health probe.

The probe used to hardcode 127.0.0.1, so a healthy daemon bound to a
specific non-loopback address (e.g. a tailnet IP) reported
'health: unreachable' (seen on the Grievous install, 2026-12-12).
The probe must target the configured bind address, falling back to
loopback for wildcard binds.
"""

import os
import threading
from types import SimpleNamespace

import pytest

from hermes_relay.cli import _health_probe_host, _health_url, cmd_daemon
from hermes_relay.client import RelayClient
from hermes_relay.daemon import RelayDaemon
from hermes_relay.discovery import NullDiscovery
from hermes_relay.identity import update_keyfile_at


@pytest.mark.parametrize("bind,expected", [
    ("0.0.0.0", "127.0.0.1"),
    ("::", "127.0.0.1"),
    ("", "127.0.0.1"),
    (None, "127.0.0.1"),
    ("127.0.0.1", "127.0.0.1"),
    ("127.0.0.2", "127.0.0.2"),
    ("100.68.208.113", "100.68.208.113"),
    ("192.168.1.20", "192.168.1.20"),
])
def test_health_probe_host(bind, expected):
    keyfile = {} if bind is None else {"bind": bind}
    assert _health_probe_host(keyfile) == expected


def test_health_url_brackets_ipv6_bind():
    assert _health_url({"bind": "::1", "port": 8799}) == \
        "http://[::1]:8799/health"
    assert _health_url({"bind": "0.0.0.0", "port": 8799}) == \
        "http://127.0.0.1:8799/health"


def test_status_reports_health_on_specific_bind(tmp_path, capsys):
    """Live regression: daemon bound to 127.0.0.2 (not 127.0.0.1) must
    read healthy via `daemon status`."""
    home = tmp_path / "relay"
    RelayClient.create(home, name="Probe", addresses=["127.0.0.2:0"],
                       port=0, bind="127.0.0.2")
    daemon = RelayDaemon(home, host="127.0.0.2", port=0,
                         discovery=NullDiscovery())
    try:
        server = daemon.start()
    except OSError as exc:
        # macOS has no 127.0.0.2 alias configured out of the box
        # (EADDRNOTAVAIL); the probe logic is still covered by the
        # parametrized _health_probe_host tests above.
        pytest.skip(f"loopback alias 127.0.0.2 unbindable here: {exc}")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        update_keyfile_at(home, port=daemon.port)
        (home / "daemon.pid").write_text(str(os.getpid()))
        rc = cmd_daemon(SimpleNamespace(home=str(home), action="status"))
        out = capsys.readouterr().out
        assert rc == 0
        assert '"ok": true' in out
        assert "unreachable" not in out
    finally:
        daemon.stop()
        thread.join(timeout=5)
