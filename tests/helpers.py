"""Shared fixtures/helpers for the hermes-relay test suite."""

import threading

from hermes_relay.client import RelayClient
from hermes_relay.daemon import RelayDaemon


class Peer:
    """One account + (optionally) a running daemon on an ephemeral port."""

    def __init__(self, home, name, start_daemon=True, flush_interval=0.2):
        self.home = home
        RelayClient.create(home, name=name, addresses=["127.0.0.1:9"])
        self.daemon = None
        self.port = None
        if start_daemon:
            self.start_daemon(flush_interval=flush_interval)
        self.client = RelayClient(home)

    def start_daemon(self, flush_interval=0.2, port=None):
        self.daemon = RelayDaemon(self.home, host="127.0.0.1",
                                  port=port or 0,
                                  flush_interval=flush_interval)
        server = self.daemon.start()
        self.port = self.daemon.port
        self._thread = threading.Thread(target=server.serve_forever,
                                        daemon=True)
        self._thread.start()
        # Advertise our real address now that the port is known.
        RelayClient(self.home).set_invite_addresses(
            [f"127.0.0.1:{self.port}"])
        self.client = RelayClient(self.home)

    def stop_daemon(self):
        if self.daemon:
            self.daemon.stop()
            self.daemon = None

    def invite(self):
        return RelayClient(self.home).invite_token()


def make_peers(tmp_path, names=("Alice", "Bob")):
    return [Peer(tmp_path / name.lower(), name) for name in names]


def befriend(a: Peer, b: Peer):
    """Run the full invite -> request -> accept dance between two peers."""
    b.client.add_contact(a.invite(), intro="hi, it's me")
    requests = a.client.list_requests()
    assert len(requests) == 1
    a.client.accept_request(requests[0]["id"])
    assert a.client.list_contacts()[0]["status"] == "accepted"
    assert b.client.list_contacts()[0]["status"] == "accepted"
