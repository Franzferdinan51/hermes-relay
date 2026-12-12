#!/usr/bin/env bash
set -uo pipefail

LABEL="com.hermes-relay.daemon"
PLIST_PATH="$HOME/Library/LaunchAgents/com.hermes-relay.daemon.plist"

launchctl bootout "gui/$(id -u)/$LABEL" || true
rm -f "$PLIST_PATH" || true

echo "Uninstalled $LABEL (relay home and account data were left untouched)."
