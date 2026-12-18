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


def test_plugin_pyproject_declares_pq_deps_portably():
    """The plugin pyproject must declare pqcrypto (the dep only Relay
    needs) WITHOUT any platform-specific path source.

    Regression for 2026-12-17 (Windows): a [tool.uv.sources] editable
    path hard-coded to "/Users/duckets/hermes-relay-src" could not
    resolve on Windows, PM dropped the whole plugin member from the
    rebuilt env union, and pqcrypto vanished with it -- every incoming
    message then rendered as a silent empty bubble.
    """
    raw = (PLUGIN / "pyproject.toml").read_text()
    # Only the TOML itself matters to uv -- strip comment lines (the
    # file documents the old failure in comments, paths included).
    text = "\n".join(
        line for line in raw.splitlines()
        if not line.lstrip().startswith("#"))
    assert "pqcrypto" in text, "pqcrypto must stay declared"
    assert "PyNaCl" in text, "PyNaCl must stay declared"
    assert "[tool.uv.sources]" not in text, (
        "no uv path sources in the plugin declaration -- an absolute "
        "path source is unresolvable on other machines and makes PM "
        "drop the member (and pqcrypto) from rebuilt envs")
    assert "/Users/" not in text, "no machine-specific absolute paths"
