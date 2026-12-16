"""The bundled plugins are a snapshot of the Hub's official folder (scripts/sync_hub_plugins.py)."""

import hashlib
import json
from pathlib import Path

PLUGINS = Path(__file__).resolve().parent.parent / "wafmap" / "plugins"


def test_bundled_plugins_match_the_recorded_hub_snapshot():
    manifest = json.loads((PLUGINS / "hub-snapshot.json").read_text(encoding="utf-8"))
    assert len(manifest["hub_commit"]) == 40
    bundled = {f"{folder}/{p.name}": hashlib.sha256(p.read_bytes()).hexdigest()
               for folder in ("attacks", "detection", "evasion") for p in sorted((PLUGINS / folder).glob("*.yaml"))}
    # Bundled plugins are copied from the Hub, never edited here: edit them in wafmap-hub, then
    # run scripts/sync_hub_plugins.py --hub ../wafmap-hub.
    assert bundled == manifest["files"]


def test_bundled_plugins_are_official_hub_plugins_under_apache():
    import yaml

    for path in sorted(PLUGINS.glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert data["author"] == "wafmap" and data["license"] == "Apache-2.0", path.name
        assert data["id"] == path.stem and data["references"], path.name
    assert "Apache License" in (PLUGINS / "LICENSE").read_text(encoding="utf-8")
