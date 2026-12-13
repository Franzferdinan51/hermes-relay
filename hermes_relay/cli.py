"""hermes-relay command line interface.

One core (RelayClient), three shells — this is shell #1.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from .backup import create_backup, inspect_backup, restore_backup
from .client import RelayClient, RelayError
from .identity import PIDFILE, data_home, load_keyfile_at, update_keyfile


def _home(args) -> Path:
    if getattr(args, "home", None):
        return Path(args.home)
    return data_home()


def _client(args) -> RelayClient:
    try:
        return RelayClient(_home(args))
    except FileNotFoundError as exc:
        raise RelayError(str(exc))


def _print(obj, as_json: bool):
    if as_json:
        print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))
    elif isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def _fmt_ts(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


# ---------------------------------------------------------------------------
# account
# ---------------------------------------------------------------------------

def cmd_init(args):
    home = _home(args)
    client = RelayClient.create(
        home, name=args.name, addresses=args.address, port=args.port,
        bind=args.bind)
    info = client.account_info()
    print(f"account created: {info['name']}  {info['fingerprint']}")
    print(f"home:        {info['home']}")
    print(f"advertising: {', '.join(info['addresses'])}  "
          f"(daemon binds {info['bind']}:{info['port']})")
    print(f"your Relay ID: {info['relay_id']}")
    print(f"your invite: {client.invite_token()}")
    print("\nshare your Relay ID with people you want to message with "
          "(they add you by ID — no IP changes hands), or share the "
          "invite as a fallback; start the daemon with: "
          "hermes-relay daemon start")
    return 0


def cmd_invite(args):
    client = _client(args)
    if args.json:
        info = client.account_info()
        _print({"invite": client.invite_token(),
                "relay_id": info["relay_id"],
                "fingerprint": info["fingerprint"],
                "address": info["address"]}, True)
    else:
        print(client.invite_token())
    return 0


def cmd_account(args):
    _print(_client(args).account_info(), args.json)
    return 0


def cmd_config(args):
    from .identity import addresses_of, update_keyfile_at
    home = _home(args)
    data = load_keyfile_at(home)
    changed = False
    fields = {}
    if args.name:
        fields["name"] = args.name
    if args.port:
        fields["port"] = args.port
    if args.bind:
        fields["bind"] = args.bind
    # Address selection: exactly what goes into our invite, in order.
    addrs = addresses_of(data)
    if args.addresses is not None:
        addrs = [a.strip() for a in args.addresses.split(",") if a.strip()]
        changed = True
    if args.add_address:
        if args.add_address not in addrs:
            addrs.append(args.add_address)
        changed = True
    if args.remove_address:
        addrs = [a for a in addrs if a != args.remove_address]
        changed = True
    if args.flush_interval:
        fields["flush_interval_secs"] = args.flush_interval
    if args.notify:
        fields["notify"] = args.notify
    if args.notify_poll_secs:
        fields["notify_poll_secs"] = max(10, args.notify_poll_secs)
    if args.notify_platform is not None:
        fields["notify_platform"] = args.notify_platform
    if args.notify_chat_id is not None:
        fields["notify_chat_id"] = args.notify_chat_id
    if args.notify_user_id is not None:
        fields["notify_user_id"] = args.notify_user_id
    if any(v is not None for v in (args.notify_platform,
                                   args.notify_chat_id,
                                   args.notify_user_id)):
        # Legacy single-origin fields win: clear any stored target
        # list so derivation from them takes over again.
        fields["notify_targets"] = None
    if args.notify_targets_clear:
        fields["notify_targets"] = []
    elif args.notify_target:
        from .client import parse_notify_target_spec
        fields["notify_targets"] = [
            parse_notify_target_spec(spec) for spec in args.notify_target]
    if args.max_attachment_mb:
        if args.max_attachment_mb < 1:
            raise RelayError("max-attachment-mb must be at least 1")
        fields["max_attachment_mb"] = args.max_attachment_mb
    if args.max_message_attachments_mb:
        if args.max_message_attachments_mb < 1:
            raise RelayError("max-message-attachments-mb must be at "
                             "least 1")
        fields["max_message_attachments_mb"] = \
            args.max_message_attachments_mb
    if changed:
        if not addrs:
            raise RelayError("invite must advertise at least one address")
        fields["addresses"] = addrs
    if not fields:
        from .client import derive_notify_targets
        targets = derive_notify_targets(data)
        first_chat = next((t for t in targets if t["type"] == "chat"),
                          None)
        _print({"name": data.get("name"), "addresses": addresses_of(data),
                "port": data.get("port"), "bind": data.get("bind"),
                "flush_interval_secs": data.get("flush_interval_secs", 20),
                "notify": data.get("notify", "on"),
                "notify_poll_secs": data.get("notify_poll_secs", 30),
                "notify_targets": targets,
                "notify_platform": first_chat["platform"] if first_chat
                                   else "",
                "notify_chat_id": first_chat.get("chat_id", "")
                                  if first_chat else "",
                "notify_user_id": first_chat.get("user_id", "")
                                  if first_chat else "",
                "max_attachment_mb": data.get("max_attachment_mb", 500),
                "max_message_attachments_mb": data.get(
                    "max_message_attachments_mb", 1024)},
               args.json)
        return 0
    update_keyfile_at(home, **fields)
    print("config updated (restart the daemon for bind/port changes; "
          "new invites use the new address list immediately)")
    return 0


def cmd_delete_account(args):
    home = _home(args)
    if not (home / "identity.json").exists():
        raise RelayError(f"no account at {home}")
    if not args.yes:
        answer = input(
            f"DELETE the hermes-relay account at {home}?\n"
            "This wipes your keys, contacts and all messages, permanently.\n"
            "Type 'delete' to confirm: ").strip()
        if answer != "delete":
            print("aborted")
            return 1
    _daemon_stop(home)
    client = RelayClient(home)
    client.delete_account()
    print("account deleted — keys, contacts and messages wiped")
    return 0


# ---------------------------------------------------------------------------
# backup / restore
# ---------------------------------------------------------------------------

_BACKUP_PASSPHRASE_ENV = "HERMES_RELAY_BACKUP_PASSPHRASE"


def _backup_passphrase(confirm: bool = False) -> str:
    """Passphrase from $HERMES_RELAY_BACKUP_PASSPHRASE, else a getpass
    prompt (with a confirmation prompt when *confirm* is true)."""
    env = os.environ.get(_BACKUP_PASSPHRASE_ENV)
    if env:
        return env
    passphrase = getpass.getpass("backup passphrase: ")
    if confirm:
        again = getpass.getpass("confirm backup passphrase: ")
        if passphrase != again:
            raise RelayError("passphrases do not match")
    return passphrase


def cmd_backup(args):
    home = _home(args)
    passphrase = _backup_passphrase(confirm=True)
    try:
        text = create_backup(home, passphrase)
    except (ValueError, FileNotFoundError) as exc:
        raise RelayError(str(exc)) from exc
    out = Path(args.out)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(out, 0o600)
    fingerprint = inspect_backup(text)["fingerprint"]
    if args.json:
        _print({"out": str(out), "fingerprint": fingerprint}, True)
    else:
        print(f"backup written to {out}  {fingerprint}")
    return 0


def cmd_restore(args):
    passphrase = _backup_passphrase()
    try:
        backup_text = Path(args.in_file).read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise RelayError(str(exc)) from exc
    try:
        result = restore_backup(_home(args), backup_text, passphrase,
                                force=args.force)
    except (ValueError, FileExistsError) as exc:
        raise RelayError(str(exc)) from exc
    if args.json:
        _print(result, True)
    else:
        print(f"restored: {result['name']}  {result['fingerprint']}")
        print("note: contacts and message history in the database are "
              "unaffected — restore only replaces the account keys")
    return 0


# ---------------------------------------------------------------------------
# daemon control
# ---------------------------------------------------------------------------

def _pid_alive(pid: int) -> bool:
    """Cross-platform process liveness probe.

    os.kill(pid, 0) is the POSIX probe, but on Windows it raises
    OSError (WinError 87) instead of probing — ask the kernel for the
    process exit code there (STILL_ACTIVE = 259).
    """
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned by someone else
    except OSError:
        return False


def _daemon_pid(home: Path):
    pidfile = home / PIDFILE
    if not pidfile.exists():
        return None
    try:
        pid = int(pidfile.read_text().strip())
    except ValueError:
        return None
    return pid if _pid_alive(pid) else None


def _daemon_stop(home: Path):
    pid = _daemon_pid(home)
    if pid:
        os.kill(pid, signal.SIGTERM)
        for _ in range(50):
            if not _pid_alive(pid):
                break
            time.sleep(0.1)
    pidfile = home / PIDFILE
    if pidfile.exists():
        pidfile.unlink()


def _health_probe_host(keyfile):
    """Where `daemon status` should send its /health probe.

    The daemon listens on its configured bind address, so probing
    127.0.0.1 only reaches loopback or wildcard binds — a daemon bound
    to one specific address (e.g. a tailnet IP) reported
    'health: unreachable' while perfectly healthy (seen on the
    Grievous install, 2026-12-12). Wildcard binds are probed via
    loopback; anything else is probed at the bind address itself."""
    bind = str(keyfile.get("bind") or "").strip()
    if bind in ("", "0.0.0.0", "::"):
        return "127.0.0.1"
    return bind


def _health_url(keyfile):
    host = _health_probe_host(keyfile)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"  # IPv6 literal
    return f"http://{host}:{keyfile.get('port')}/health"


# The status probe talks to the owner's own daemon at its bind
# address; an http_proxy inherited from the environment must never
# route it (proxies drop or refuse such requests, which read as
# 'unreachable' — and 127.0.0.1 being in no_proxy while the actual
# bind address is not made the old probe fail inconsistently).
_NO_PROXY_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}))


def cmd_daemon(args):
    home = _home(args)
    if args.action == "start":
        if _daemon_pid(home):
            print("daemon already running")
            return 0
        env = dict(os.environ, HERMES_RELAY_HOME=str(home))
        log = open(home / "daemon.log", "ab")
        proc = subprocess.Popen(
            [sys.executable, "-m", "hermes_relay.daemon"],
            env=env, stdout=log, stderr=log, start_new_session=True)
        (home / PIDFILE).write_text(str(proc.pid))
        time.sleep(0.6)
        if _daemon_pid(home):
            keyfile = load_keyfile_at(home)
            print(f"daemon running (pid {proc.pid}) on "
                  f"{keyfile.get('bind')}:{keyfile.get('port')}, "
                  f"advertising {keyfile.get('address')}")
            return 0
        print("daemon failed to start — see daemon.log")
        return 1
    if args.action == "stop":
        if _daemon_pid(home):
            _daemon_stop(home)
            print("daemon stopped")
        else:
            print("daemon not running")
        return 0
    if args.action == "status":
        pid = _daemon_pid(home)
        if not pid:
            print("daemon: stopped")
            return 0
        keyfile = load_keyfile_at(home)
        health = "unreachable"
        try:
            with _NO_PROXY_OPENER.open(
                    _health_url(keyfile), timeout=3) as resp:
                health = resp.read().decode()
        except Exception:
            pass
        print(f"daemon: running (pid {pid}), health: {health}")
        return 0
    return 1


# ---------------------------------------------------------------------------
# contacts & requests
# ---------------------------------------------------------------------------

def cmd_contacts(args):
    client = _client(args)
    if args.action == "list":
        contacts = client.list_contacts(status=args.status,
                                        search=args.search)
        blocked = client.list_blocked()
        if args.json:
            _print({"contacts": contacts, "blocked": blocked,
                    "pending_lookups": client.pending_lookups()}, True)
            return 0
        if not contacts and not blocked:
            print("no contacts yet — add one with: "
                  "hermes-relay contacts add --id <their Relay ID>")
        for lk in client.pending_lookups():
            print(f"{lk['target']:<24} {'resolving…':<12} "
                  f"(queued {lk['kind']} lookup — daemon retries)")
        for c in contacts:
            print(f"{c['display']:<24} {c['status']:<12} "
                  f"{c['fingerprint']}  {c['address']}")
        for b in blocked:
            print(f"{b['display']:<24} {'blocked':<12} {b['sign_pub'][:20]}…")
        return 0
    if args.action == "add":
        if getattr(args, "relay_id", None):
            result = client.add_contact_by_id(args.relay_id,
                                              intro=args.intro)
        else:
            result = client.add_contact_any(args.invite, intro=args.intro)
        if args.json:
            _print(result, True)
            return 0
        if result.get("queued"):
            print(f"queued: {result.get('note') or 'will retry'}")
            return 0
        state = "request sent" if result["request_sent"] else \
            ("request queued — daemon will retry delivery"
             if result.get("request_queued") else
             "request recorded (peer offline — resend later)")
        print(f"{result.get('note') or state}: "
              f"{result.get('name') or result.get('fingerprint') or result.get('relay_id')} "
              f"[{result['status']}]")
        return 0
    if args.action == "rename":
        contact = client.rename_contact(args.contact, args.label)
        print(f"renamed: {contact['display']} ({contact['fingerprint']})")
        return 0
    if args.action == "remove":
        contact = client.remove_contact(args.contact)
        print(f"removed: {contact['display']}")
        return 0
    if args.action == "resend":
        result = client.resend_request(args.contact)
        print("request re-sent" if result["request_sent"]
              else "peer still unreachable")
        return 0
    if args.action == "addresses":
        contact = client.contact_info(args.contact)
        if args.json:
            _print(contact, True)
            return 0
        print(f"{contact['display']}  [{contact['status']}]  "
              f"{contact['fingerprint']}")
        for i, addr in enumerate(contact["addresses"]):
            marker = " <- preferred" if i == 0 else ""
            print(f"  {i + 1}. {addr}{marker}")
        if contact.get("pinned"):
            print("  pinned STRICT: only the preferred address is tried")
        else:
            print("  fallback on: others are tried in order if the "
                  "preferred fails")
        return 0
    if args.action == "prefer":
        contact = client.set_preferred_address(
            args.contact, args.address, strict=args.strict)
        mode = "pinned strict" if args.strict else "preferred, fallback on"
        print(f"{contact['display']}: {args.address} is now first "
              f"({mode})")
        return 0
    if args.action == "block":
        result = client.block(args.target)
        print(f"blocked {result['name'] or result['sign_pub'][:16]} — "
              "they will not be notified")
        return 0
    if args.action == "unblock":
        result = client.unblock(args.target)
        print(f"unblocked {result['sign_pub'][:16]} — note: the contact is "
              "NOT restored; a fresh invite/accept is required")
        return 0
    return 1


def cmd_requests(args):
    client = _client(args)
    if args.action == "list":
        requests = client.list_requests()
        if args.json:
            _print(requests, True)
            return 0
        if not requests:
            print("no pending contact requests")
        for r in requests:
            intro = f"  intro: {r['intro']}" if r.get("intro") else ""
            print(f"{r['id'][:8]}  {r['display']:<20} {r['fingerprint']}  "
                  f"{r['address']}{intro}")
        return 0
    if args.action == "accept":
        contact = client.accept_request(args.id)
        note = "" if contact["notified"] else \
            " (peer offline — they'll be notified when your daemon runs)"
        print(f"accepted: {contact['display']}{note}")
        return 0
    if args.action == "decline":
        ok = client.decline_request(args.id)
        print("declined (silently — they are not notified)" if ok
              else "no such request")
        return 0 if ok else 1
    if args.action == "block":
        req = client.store.get_request(args.id)
        if not req:
            raise RelayError(f"no pending request {args.id!r}")
        client.block(req["sign_pub"])
        print(f"blocked {req['display']} — request dropped, "
              "future requests and messages from this key are dropped too")
        return 0
    return 1


# ---------------------------------------------------------------------------
# messaging
# ---------------------------------------------------------------------------

def _fmt_atts(m) -> str:
    atts = m.get("attachments") or []
    if not atts:
        return ""
    parts = []
    for a in atts:
        note = f"📎 {a['name']} ({a['mime']}, {a['size']} bytes)"
        if a["state"] != "ready":
            note += " [not downloaded]"
        parts.append(note)
    return "\n    " + "\n    ".join(parts)


def cmd_send(args):
    client = _client(args)
    text = " ".join(args.message)
    if getattr(args, "extra_to", None):
        result = client.send_multi([args.contact, *args.extra_to], text,
                                   attachments=args.attach)
        if args.json:
            _print(result, True)
            return 0
        for sent in result["sent"]:
            print(f"[{sent['status']}] → {sent['to']}  "
                  f"(id {sent['id'][:8]})")
        for failed in result["failed"]:
            print(f"[failed] → {failed['to']}: {failed['error']}")
        return 0 if not result["failed"] else 1
    result = client.send(args.contact, text, attachments=args.attach)
    if args.json:
        _print(result, True)
    else:
        att_note = ""
        if result.get("attachments"):
            att_note = "  📎 " + ", ".join(
                a["name"] for a in result["attachments"])
        print(f"[{result['status']}] → {result['to']}  "
              f"(id {result['id'][:8]}){att_note}")
    return 0


def cmd_group_create(args):
    client = _client(args)
    group = client.create_group(args.name, args.member)
    if args.json:
        _print(group, True)
    else:
        names = ", ".join(m["name"] for m in group["members"])
        print(f"group created: {group['name']}  (id {group['id'][:8]})")
        print(f"members: {names}")
    return 0


def cmd_groups(args):
    client = _client(args)
    groups = client.list_groups()
    if args.json:
        _print(groups, True)
        return 0
    if not groups:
        print("no groups yet — create one with group-create")
    for g in groups:
        names = ", ".join(m["name"] for m in g["members"])
        print(f"{g['name']}  (id {g['id'][:8]}) — {names}")
    return 0


def cmd_group_send(args):
    client = _client(args)
    result = client.send_group(args.group, " ".join(args.message),
                               attachments=args.attach)
    if args.json:
        _print(result, True)
        return 0
    for sent in result["sent"]:
        print(f"[{sent['status']}] → {sent['to']}  "
              f"(id {sent['id'][:8]})")
    for failed in result["failed"]:
        print(f"[failed] → {failed['to']}: {failed['error']}")
    return 0 if not result["failed"] else 1


def cmd_group_leave(args):
    client = _client(args)
    result = client.leave_group(args.group)
    if args.json:
        _print(result, True)
        return 0
    note = "farewell sent" if result["announced"] else \
        "no member could be reached for the farewell"
    print(f"left group {result['group']['name']}  ({note})")
    return 0


def cmd_group_history(args):
    client = _client(args)
    data = client.group_thread(args.group, limit=args.limit)
    if args.json:
        _print(data, True)
        return 0
    messages = data["messages"]
    if not messages:
        print("no messages")
    for m in messages:
        who = "me" if m["direction"] == "out" else m["peer_name"]
        flag = "" if m["direction"] == "in" else f" [{m['status']}]"
        print(f"[{_fmt_ts(m['ts'])}] {who}: {m['body']}{flag}"
              f"{_fmt_atts(m)}")
    return 0


def cmd_inbox(args):
    client = _client(args)
    messages = client.inbox(limit=args.limit)
    if args.json:
        _print(messages, True)
        return 0
    if not messages:
        print("inbox empty")
    for m in messages:
        print(f"[{_fmt_ts(m['ts'])}] {m['peer_name']}: {m['body']}"
              f"{_fmt_atts(m)}")
    return 0


def cmd_read(args):
    client = _client(args)
    result = client.mark_read(ids=args.id, contact=args.contact,
                              all=args.all)
    if args.json:
        _print(result, True)
        return 0
    n = result["marked"]
    print(f"marked {n} message{'s' if n != 1 else ''} read")
    return 0


def cmd_delete(args):
    client = _client(args)
    if args.id:
        result = client.delete_messages(args.id)
    elif not args.yes:
        print("error: bulk delete (--contact/--group) needs --yes",
              file=sys.stderr)
        return 2
    elif args.contact:
        result = client.delete_conversation(args.contact)
    else:
        result = client.delete_group_messages(args.group)
    if args.json:
        _print(result, True)
        return 0
    n = result["deleted"]
    print(f"deleted {n} message{'s' if n != 1 else ''} "
          "(local only — copies on contacts' machines are unaffected)")
    return 0


def cmd_history(args):
    client = _client(args)
    messages = client.history(args.contact, limit=args.limit)
    if args.json:
        _print(messages, True)
        return 0
    if not messages:
        print("no messages")
    for m in messages:
        who = "me" if m["direction"] == "out" else m["peer_name"]
        flag = "" if m["direction"] == "in" else f" [{m['status']}]"
        print(f"[{_fmt_ts(m['ts'])}] {who}: {m['body']}{flag}"
              f"{_fmt_atts(m)}")
    return 0


def cmd_export(args):
    client = _client(args)
    text = client.export(fmt=args.format, query=args.contact,
                         attachments_dir=args.attachments)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"exported to {args.out}")
    else:
        print(text)
    return 0


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hermes-relay",
        description="Decentralized encrypted agent-to-agent messaging "
                    "(no central server).")
    parser.add_argument("--home", help="data home (default ~/.hermes-relay "
                                       "or $HERMES_RELAY_HOME)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable output")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create a new account")
    p.add_argument("--name", required=True, help="your display name")
    p.add_argument("--address", action="append", metavar="HOST:PORT",
                   help="a candidate address peers use to reach you; "
                        "repeat for multiple (LAN + public + VPN). "
                        "Default: 127.0.0.1:PORT")
    p.add_argument("--port", type=int, default=8799)
    p.add_argument("--bind", default="127.0.0.1",
                   help="daemon bind address (default 127.0.0.1; use a "
                        "routable interface address or 0.0.0.0 to be "
                        "reachable from other machines)")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("invite", help="print your invite token")
    p.set_defaults(fn=cmd_invite)

    p = sub.add_parser("account", help="show account info")
    p.set_defaults(fn=cmd_account)

    p = sub.add_parser("config", help="show or update account config, "
                                      "including which addresses your "
                                      "invite advertises")
    p.add_argument("--name")
    p.add_argument("--addresses", metavar="A,B,C",
                   help="replace the advertised address list (ordered)")
    p.add_argument("--add-address", metavar="HOST:PORT")
    p.add_argument("--remove-address", metavar="HOST:PORT")
    p.add_argument("--port", type=int)
    p.add_argument("--bind")
    p.add_argument("--flush-interval", type=int, metavar="SECS",
                   help="store-and-forward outbox retry interval")
    p.add_argument("--notify", choices=["on", "off"],
                   help="Hermes inbox arrival notifications")
    p.add_argument("--notify-poll-secs", type=int, metavar="SECS",
                   help="notification watcher poll interval (>=10)")
    p.add_argument("--notify-platform", metavar="PLATFORM",
                   help="deliver notifications to this messaging "
                        "platform (with --notify-chat-id) instead of "
                        "the open local session")
    p.add_argument("--notify-chat-id", metavar="ID",
                   help="chat id for --notify-platform")
    p.add_argument("--notify-user-id", metavar="ID",
                   help="optional user id for the notify origin")
    p.add_argument("--notify-target", action="append", default=None,
                   metavar="SPEC",
                   help="a notification target, repeatable — the given "
                        "targets replace the stored list. SPEC is "
                        "'local' (the open Hermes app session), "
                        "'PLATFORM' (that platform's Hermes home "
                        "channel), or 'PLATFORM:CHAT_ID[:USER_ID]'")
    p.add_argument("--notify-targets-clear", action="store_true",
                   help="clear the stored notification target list "
                        "(back to the default: local session only)")
    p.add_argument("--max-attachment-mb", type=int, metavar="MB",
                   help="per-file attachment cap in MB (default 500); "
                        "also the cap your daemon enforces on files "
                        "pushed to you")
    p.add_argument("--max-message-attachments-mb", type=int, metavar="MB",
                   help="per-message total attachment cap in MB "
                        "(default 1024)")
    p.set_defaults(fn=cmd_config)

    p = sub.add_parser("daemon", help="control the relay daemon")
    p.add_argument("action", choices=["start", "stop", "status"])
    p.set_defaults(fn=cmd_daemon)

    p = sub.add_parser("contacts", help="manage contacts")
    p.add_argument("action", choices=["list", "add", "rename", "remove",
                                      "resend", "block", "unblock",
                                      "addresses", "prefer"])
    p.add_argument("invite", nargs="?")
    p.add_argument("label", nargs="?")
    p.add_argument("--id", dest="relay_id", metavar="RELAY_ID",
                   help="with 'add': add by Relay ID (hr_...) — resolved "
                        "via DHT discovery; no IP changes hands")
    p.add_argument("--intro", help="intro message sent with a contact request")
    p.add_argument("--status", help="filter list by status")
    p.add_argument("--search", help="search list by name/label/fingerprint")
    p.add_argument("--strict", action="store_true",
                   help="with 'prefer': pin the address — no fallback")
    p.set_defaults(fn=cmd_contacts)

    p = sub.add_parser("requests", help="pending incoming contact requests")
    p.add_argument("action", choices=["list", "accept", "decline", "block"])
    p.add_argument("id", nargs="?")
    p.set_defaults(fn=cmd_requests)

    p = sub.add_parser("send", help="send a message to a contact")
    p.add_argument("contact")
    p.add_argument("message", nargs="*",
                   help="message text (may be empty with --attach)")
    p.add_argument("--attach", action="append", metavar="PATH",
                   help="attach a local file (repeatable; streamed "
                        "and end-to-end encrypted like the text)")
    p.add_argument("--to", action="append", metavar="CONTACT",
                   dest="extra_to",
                   help="ALSO send the same message to this contact "
                        "(repeatable — each recipient gets their own "
                        "1:1 copy; see group-create for a shared "
                        "group thread)")
    p.set_defaults(fn=cmd_send)

    p = sub.add_parser("group-create",
                       help="create a group chat (fan-out, shared "
                            "thread on every side)")
    p.add_argument("name")
    p.add_argument("--member", action="append", required=True,
                   metavar="CONTACT",
                   help="a member contact (repeatable; at least two)")
    p.set_defaults(fn=cmd_group_create)

    p = sub.add_parser("groups", help="list group chats")
    p.set_defaults(fn=cmd_groups)

    p = sub.add_parser("group-send", help="send a message to a group")
    p.add_argument("group", help="group name or id")
    p.add_argument("message", nargs="*",
                   help="message text (may be empty with --attach)")
    p.add_argument("--attach", action="append", metavar="PATH",
                   help="attach a local file (repeatable)")
    p.set_defaults(fn=cmd_group_send)

    p = sub.add_parser("group-history",
                       help="a group chat's history")
    p.add_argument("group", help="group name or id")
    p.add_argument("--limit", type=int, default=200)
    p.set_defaults(fn=cmd_group_history)

    p = sub.add_parser("group-leave",
                       help="leave a group chat (posts a farewell "
                            "message, then removes the group from "
                            "this side only)")
    p.add_argument("group", help="group name or id")
    p.set_defaults(fn=cmd_group_leave)

    p = sub.add_parser("inbox", help="read unread incoming messages")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(fn=cmd_inbox)

    p = sub.add_parser("read", help="mark incoming messages read "
                                    "(local only — no read receipts)")
    sel = p.add_mutually_exclusive_group(required=True)
    sel.add_argument("--contact",
                     help="mark this contact's whole thread read")
    sel.add_argument("--id", action="append", metavar="ID",
                     help="mark one message by id (repeatable)")
    sel.add_argument("--all", action="store_true",
                     help="mark every unread message read")
    p.set_defaults(fn=cmd_read)

    p = sub.add_parser("history", help="message history (one contact or all)")
    p.add_argument("contact", nargs="?")
    p.add_argument("--limit", type=int, default=200)
    p.set_defaults(fn=cmd_history)

    p = sub.add_parser("delete",
                       help="delete messages from THIS device only — "
                            "deletion is local and cannot retract "
                            "copies on contacts' machines")
    sel = p.add_mutually_exclusive_group(required=True)
    sel.add_argument("--id", action="append", metavar="ID",
                     help="delete one message by id (repeatable)")
    sel.add_argument("--contact",
                     help="delete the whole conversation with a contact")
    sel.add_argument("--group",
                     help="delete every message filed under a group")
    p.add_argument("--yes", action="store_true",
                   help="confirm a bulk delete (--contact/--group); "
                        "single --id deletes don't need it")
    p.set_defaults(fn=cmd_delete)

    p = sub.add_parser("export", help="export chats and account info")
    p.add_argument("--format", choices=["json", "text"], default="json")
    p.add_argument("--contact")
    p.add_argument("--out")
    p.add_argument("--attachments", metavar="DIR",
                   help="also write decrypted attachments under DIR "
                        "(one folder per contact, hash-verified)")
    p.set_defaults(fn=cmd_export)

    p = sub.add_parser("backup", help="write a passphrase-encrypted "
                                      "backup of the account keys")
    p.add_argument("--out", required=True, help="backup file to write")
    p.set_defaults(fn=cmd_backup)

    p = sub.add_parser("restore", help="restore account keys from a "
                                       "passphrase-encrypted backup")
    p.add_argument("--in", dest="in_file", required=True,
                   help="backup file to read")
    p.add_argument("--force", action="store_true",
                   help="overwrite an existing account's keys")
    p.set_defaults(fn=cmd_restore)

    p = sub.add_parser("delete-account", help="wipe keys, contacts, messages")
    p.add_argument("--yes", action="store_true", help="skip confirmation")
    p.set_defaults(fn=cmd_delete_account)

    return parser


def _utf8_streams() -> None:
    """Make CLI output survive legacy console encodings.

    Windows consoles default to cp1252, which cannot encode characters
    the CLI prints (the → in send confirmations, emoji in message
    bodies) — printing one crashed the command AFTER the work had
    already happened. Reconfigure stdout/stderr to UTF-8 with a
    replacement fallback; a no-op where streams don't support it.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv=None) -> int:
    _utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    # contacts rename/remove/block reuse positional slots; normalize here.
    if args.command == "contacts":
        if args.action == "rename":
            args.contact, args.label = args.invite, args.label
            if not args.contact or args.label is None:
                parser.error("contacts rename needs <contact> <label>")
        elif args.action == "prefer":
            args.contact, args.address = args.invite, args.label
            if not args.contact or not args.address:
                parser.error("contacts prefer needs <contact> <address>")
        elif args.action in ("remove", "resend", "addresses"):
            args.contact = args.invite
            if not args.contact:
                parser.error(f"contacts {args.action} needs <contact>")
        elif args.action in ("block", "unblock"):
            args.target = args.invite
            if not args.target:
                parser.error(f"contacts {args.action} needs <target>")
        elif args.action == "add" and not args.invite \
                and not getattr(args, "relay_id", None):
            parser.error("contacts add needs <invite>, a Relay ID, "
                         "an address, or --id <relay-id>")
    if args.command == "requests" and args.action != "list" and not args.id:
        parser.error(f"requests {args.action} needs <id>")
    try:
        return args.fn(args)
    except RelayError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
