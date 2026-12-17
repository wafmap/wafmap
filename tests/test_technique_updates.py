"""Technique plugins from the Hub (1.4.0): the index's `techniques` list, its own folder, the
two-folder swap and its recovery, reset, --source bundled, and what older engines leave alone."""

import hashlib
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from wafmap import plugins as plugin_loader
from wafmap import updates
from tests.test_updates import NOW, Site, plugin_text


def technique_text(author="wafmap", pid="extra-technique", name="EXTRA_TECHNIQUE", version="1.0.0"):
    return "\n".join([
        'schema_version: "1"', f"id: {pid}", f'version: "{version}"', f"author: {author}", "license: Apache-2.0",
        'references: ["https://owasp.org/x"]', 'min_wafmap_version: "1.4.0"', f"name: {name}",
        "description: A test technique.", "family: syntax", "applies_to: any", "variants:",
        "  - id: upper", "    transforms:", "      - case: upper",
    ]) + "\n"


class TechniqueSite(Site):
    def __init__(self, root: Path):
        super().__init__(root)
        self.techniques = []

    def add_technique(self, author="wafmap", pid="extra-technique", text=None, **entry):
        text = text if text is not None else technique_text(author=author, pid=pid)
        path = f"techniques/{author}/{pid}.yaml"
        self.files[path] = text.encode()
        item = {"id": pid, "author": author, "version": "1.0.0", "path": path,
                "sha256": hashlib.sha256(text.encode()).hexdigest(),
                "channel": "official" if author == "wafmap" else "community", "kind": "technique",
                "min_wafmap_version": "1.4.0", "schema_version": "1"}
        item.update(entry)
        self.techniques.append(item)

    def write(self, sequence=100, **kwargs):
        index = json.dumps({"schema": 1, "sequence": sequence, "generated": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "plugins": self.entries, "techniques": self.techniques}).encode()
        return super().write(sequence=sequence, raw_index=index)


@pytest.fixture
def site(tmp_path, monkeypatch):
    import wafmap

    s = TechniqueSite(tmp_path / "site")
    s.root.mkdir()
    monkeypatch.setattr(updates, "UPDATE_KEYS", [s.public])
    monkeypatch.setattr(updates, "MIN_INDEX_SEQUENCE", 0)
    # Technique plugins need 1.4.0, whatever version the package under test reports.
    monkeypatch.setattr(wafmap, "__version__", "1.4.0")
    monkeypatch.setattr(plugin_loader, "_engine_version", lambda: "1.4.0")
    return s


def update(*args):
    from wafmap.cli import cli

    return CliRunner().invoke(cli, ["plugins", "update", *args])


def techniques():
    return {p["name"]: p for p in plugin_loader.load_evasion_plugins()}


def test_techniques_install_into_their_own_folder_and_load(site):
    site.add()
    site.add_technique()
    site.write()
    result = update("--from", str(site.root))
    assert result.exit_code == 0, result.output
    root = updates.data_dir()
    assert (root / "techniques/official/wafmap/extra-technique.yaml").is_file()
    assert (root / "plugins/official/wafmap/extra-one.yaml").is_file()
    assert not (root / "plugins/official/wafmap/extra-technique.yaml").exists()
    state = updates.read_state()
    assert state["installed"]["techniques/wafmap/extra-technique.yaml"] == "1.0.0"
    assert state["techniques_sequence"] == 100
    loaded = techniques()
    assert loaded["EXTRA_TECHNIQUE"]["_source"] == "official"
    assert loaded["PERCENT_ENCODING"]["_source"] == "bundled"


def test_an_index_without_techniques_still_installs(site):
    site.add()
    index = json.dumps({"schema": 1, "sequence": 100, "generated": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "plugins": site.entries}).encode()
    Site.write(site, raw_index=index)
    assert update("--from", str(site.root)).exit_code == 0
    assert not any((updates.data_dir() / "techniques").rglob("*.yaml"))


@pytest.mark.parametrize("change", [
    {"kind": "attack"},                                        # only techniques in this list
    {"path": "plugins/wafmap/extra-technique.yaml"},          # served from techniques/
    {"path": "techniques/wafmap/../x.yaml"},
    {"channel": "community"},                                  # official is author wafmap only
])
def test_technique_entries_are_checked_like_plugin_entries(site, change):
    site.add_technique(**change)
    site.write()
    result = update("--from", str(site.root))
    assert result.exit_code != 0 and "can't read" in result.output
    assert not (updates.data_dir() / "techniques").exists()


def test_a_technique_file_that_is_another_kind_is_skipped(site):
    site.add_technique(text=plugin_text(pid="extra-technique", name="NOT_A_TECHNIQUE"))
    site.write()
    result = update("--from", str(site.root))
    assert result.exit_code == 0 and "failed wafmap's plugin checks" in result.output
    assert not (updates.data_dir() / "techniques/official/wafmap/extra-technique.yaml").exists()


def test_a_failed_second_swap_keeps_the_old_techniques_and_the_next_update_completes_it(site, monkeypatch):
    site.add()
    site.add_technique()
    site.write(sequence=100)
    assert update("--from", str(site.root)).exit_code == 0
    root = updates.data_dir()
    old_technique = (root / "techniques/official/wafmap/extra-technique.yaml").read_bytes()

    # Version 2 of both; the techniques/ swap fails once.
    site.entries.clear(), site.techniques.clear(), site.files.clear()
    site.add(text=plugin_text(version="2.0.0"), version="2.0.0")
    site.add_technique(text=technique_text(version="2.0.0"), version="2.0.0")
    site.write(sequence=200)
    real = updates._swap_folder
    calls = []

    def flaky(r, staging, name):
        calls.append(name)
        if name == "techniques" and calls.count("techniques") == 1:
            raise OSError(13, "Permission denied")
        return real(r, staging, name)

    monkeypatch.setattr(updates, "_swap_folder", flaky)
    result = update("--from", str(site.root))
    assert result.exit_code != 0 and "run wafmap plugins update again" in result.output
    assert 'version: "2.0.0"' in (root / "plugins/official/wafmap/extra-one.yaml").read_text(encoding="utf-8")
    assert (root / "techniques/official/wafmap/extra-technique.yaml").read_bytes() == old_technique
    state = updates.read_state()
    assert state["installed"]["plugins/wafmap/extra-one.yaml"] == "2.0.0"
    assert state["installed"]["techniques/wafmap/extra-technique.yaml"] == "1.0.0"
    assert state["techniques_sequence"] == 100 and state["sequence"] == 200
    assert not list(root.glob(".old-*")) and not list(root.glob(".update-*"))

    # The same index again completes it, without downloading the plugin it already has.
    result = update("--from", str(site.root))
    assert result.exit_code == 0, result.output
    assert 'version: "2.0.0"' in (root / "techniques/official/wafmap/extra-technique.yaml").read_text(encoding="utf-8")
    assert updates.read_state()["techniques_sequence"] == 200


def test_a_failed_rename_puts_the_old_folder_back(tmp_path, monkeypatch):
    root, staging = tmp_path / "data", tmp_path / "data" / ".update-x"
    (root / "techniques").mkdir(parents=True)
    (root / "techniques" / "keep.yaml").write_text("old", encoding="utf-8")
    (staging / "techniques").mkdir(parents=True)
    real = Path.rename

    def rename(self, target):
        if self == staging / "techniques":
            raise OSError(13, "Permission denied")
        return real(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    with pytest.raises(OSError):
        updates._swap_folder(root, staging, "techniques")
    assert (root / "techniques" / "keep.yaml").read_text(encoding="utf-8") == "old"


def test_reset_and_bundled_only_cover_techniques(site):
    site.add_technique()
    site.write()
    assert update("--from", str(site.root)).exit_code == 0
    plugin_loader.include_downloads = False
    try:
        assert "EXTRA_TECHNIQUE" not in techniques()
    finally:
        plugin_loader.include_downloads = True
    assert "EXTRA_TECHNIQUE" in techniques()
    assert updates.reset()
    assert not (updates.data_dir() / "techniques").exists() and "EXTRA_TECHNIQUE" not in techniques()


def test_after_an_older_engines_update_its_left_over_techniques_are_not_loaded(site, monkeypatch):
    """What 1.2 and 1.3 do to data_dir(): swap plugins/ only and rewrite state.json without the
    techniques. The files stay, but 1.4 no longer loads them until its own next update.
    Simulated here with this version's plugins-only steps; the Hub runs the real old engines."""
    site.add_technique()
    site.write()
    assert update("--from", str(site.root)).exit_code == 0
    root = updates.data_dir()
    staging = root / ".update-old"
    (staging / "plugins").mkdir(parents=True)
    updates._swap_folder(root, staging, "plugins")
    (root / updates.STATE_NAME).write_text(json.dumps({"sequence": 100, "installed": {}}), encoding="utf-8")
    assert (root / "techniques/official/wafmap/extra-technique.yaml").is_file()
    assert "EXTRA_TECHNIQUE" not in techniques()
    site.write(sequence=101)
    assert update("--from", str(site.root)).exit_code == 0
    assert "EXTRA_TECHNIQUE" in techniques()


def test_the_bundled_starter_techniques_load(monkeypatch):
    monkeypatch.setattr(plugin_loader, "_engine_version", lambda: "1.4.0")
    loaded = techniques()
    assert {"PERCENT_ENCODING", "SQL_INLINE_COMMENTS", "BODY_INSPECTION_LIMIT"} <= set(loaded)
    assert all(p["_source"] == "bundled" for p in loaded.values())
    assert not plugin_loader.evasion_warnings
