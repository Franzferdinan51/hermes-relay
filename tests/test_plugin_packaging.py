"""Packaging guards for the Hermes plugin surfaces.

Regression test for the 2026-12-12 live-install failure: the desktop
page loaded but every backend call 404'd because the plugin shipped
dashboard/plugin_api.py WITHOUT dashboard/manifest.json — and Hermes'
web server only mounts a plugin's API when the dashboard manifest
names it (discovery keys on dashboard/manifest.json, `api` field).
"""
import json
from pathlib import Path

PLUGIN = Path(__file__).resolve().parent.parent / "hermes_plugin"


def test_dashboard_manifest_mounts_the_api():
    manifest_path = PLUGIN / "dashboard" / "manifest.json"
    assert manifest_path.is_file(), (
        "dashboard/manifest.json is required — without it Hermes never "
        "mounts dashboard/plugin_api.py and the Relay page 404s")
    manifest = json.loads(manifest_path.read_text())
    assert manifest["name"] == "hermes-relay"
    api = manifest.get("api")
    assert api, "manifest must name its api module"
    assert (PLUGIN / "dashboard" / api).is_file()


def test_plugin_manifest_lists_every_tool():
    import re
    yaml_text = (PLUGIN / "plugin.yaml").read_text()
    listed = set(re.findall(r"^\s+-\s+(relay_\w+)\s*$", yaml_text, re.M))
    tools_text = (PLUGIN / "tools.py").read_text()
    block = re.search(r"HANDLERS\s*=\s*\{(.*?)\n\}", tools_text, re.S)
    assert block, "HANDLERS registry not found in tools.py"
    registered = set(re.findall(r"\"(relay_\w+)\"\s*:", block.group(1)))
    assert registered, "no tool registrations found in HANDLERS"
    missing = registered - listed
    assert not missing, f"provides_tools is missing: {sorted(missing)}"
