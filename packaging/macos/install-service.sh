#!/usr/bin/env bash
set -euo pipefail

LABEL="com.hermes-relay.daemon"
RELAY_HOME="${HERMES_RELAY_HOME:-$HOME/.hermes-relay}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$SCRIPT_DIR/com.hermes-relay.daemon.plist.tmpl"
PLIST_PATH="$HOME/Library/LaunchAgents/com.hermes-relay.daemon.plist"
DOMAIN="gui/$(id -u)"

if [ ! -d "$RELAY_HOME" ]; then
    echo "error: relay home $RELAY_HOME does not exist — run \`hermes-relay init\` first" >&2
    exit 1
fi

# PYTHON: $HERMES_RELAY_PYTHON if set, else first python3 on PATH that can
# import hermes_relay.
if [ -n "${HERMES_RELAY_PYTHON:-}" ]; then
    PYTHON="$HERMES_RELAY_PYTHON"
else
    PYTHON=""
    old_ifs="$IFS"
    IFS=:
    # shellcheck disable=SC2086
    for dir in $PATH; do
        IFS="$old_ifs"
        [ -n "$dir" ] || dir="."
        candidate="$dir/python3"
        if [ -x "$candidate" ] && "$candidate" -c 'import hermes_relay' >/dev/null 2>&1; then
            PYTHON="$candidate"
            break
        fi
        IFS=:
    done
    IFS="$old_ifs"
    if [ -z "$PYTHON" ]; then
        echo "error: no python3 on PATH can import hermes_relay — install hermes-relay (pip install -e .) or set HERMES_RELAY_PYTHON to a suitable interpreter" >&2
        exit 1
    fi
fi

if [ ! -f "$TEMPLATE" ]; then
    echo "error: template not found: $TEMPLATE" >&2
    exit 1
fi

# Escape a value for XML text content, then for a sed replacement (| delimiter).
xml_and_sed_escape() {
    printf '%s' "$1" \
        | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' \
        | sed -e 's/\\/\\\\/g' -e 's/|/\\|/g' -e 's/&/\\&/g'
}

escaped_python="$(xml_and_sed_escape "$PYTHON")"
escaped_home="$(xml_and_sed_escape "$RELAY_HOME")"

mkdir -p "$HOME/Library/LaunchAgents"
sed -e "s|__PYTHON__|${escaped_python}|g" \
    -e "s|__RELAY_HOME__|${escaped_home}|g" \
    "$TEMPLATE" > "$PLIST_PATH"

plutil -lint "$PLIST_PATH"

# Warn (but continue) if a hand-started daemon seems to be running.
if [ -f "$RELAY_HOME/daemon.pid" ]; then
    pid="$(tr -d '[:space:]' < "$RELAY_HOME/daemon.pid" || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        echo "warning: a hand-started daemon is running (pid $pid) — stop it first with \`hermes-relay daemon stop\` to avoid a port clash" >&2
    fi
fi

if ! launchctl bootstrap "$DOMAIN" "$PLIST_PATH"; then
    launchctl bootout "$DOMAIN/$LABEL" || true
    launchctl bootstrap "$DOMAIN" "$PLIST_PATH"
fi

echo "Installed and loaded $LABEL."
echo "Check status: launchctl print gui/$(id -u)/$LABEL"
echo "Log: $RELAY_HOME/daemon.launchd.log"
