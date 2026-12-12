"""Regression tests for the daemon pidfile liveness probe.

On Windows, os.kill(pid, 0) raises OSError (WinError 87) instead of
probing, which crashed `hermes-relay daemon status` on a live daemon
(found installing on a Windows box, 2026-12-12). _pid_alive must answer
on every platform without raising.
"""

import os
import subprocess
import sys

from hermes_relay.cli import _daemon_pid, _pid_alive

PIDFILE = "daemon.pid"  # mirrors hermes_relay.cli.PIDFILE usage below


def test_own_pid_is_alive():
    assert _pid_alive(os.getpid()) is True


def test_reaped_child_pid_is_not_alive():
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    assert _pid_alive(proc.pid) is False


def test_daemon_pid_reads_live_pidfile(tmp_path, monkeypatch):
    import hermes_relay.cli as cli

    monkeypatch.setattr(cli, "PIDFILE", PIDFILE)
    (tmp_path / PIDFILE).write_text(str(os.getpid()))
    assert _daemon_pid(tmp_path) == os.getpid()


def test_daemon_pid_ignores_dead_pidfile(tmp_path, monkeypatch):
    import hermes_relay.cli as cli

    monkeypatch.setattr(cli, "PIDFILE", PIDFILE)
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    (tmp_path / PIDFILE).write_text(str(proc.pid))
    assert _daemon_pid(tmp_path) is None


def test_daemon_pid_missing_or_garbage_pidfile(tmp_path, monkeypatch):
    import hermes_relay.cli as cli

    monkeypatch.setattr(cli, "PIDFILE", PIDFILE)
    assert _daemon_pid(tmp_path) is None
    (tmp_path / PIDFILE).write_text("not-a-pid")
    assert _daemon_pid(tmp_path) is None
