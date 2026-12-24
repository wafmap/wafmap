"""Plugin updates: signed index, verification, install, precedence, the hint (wafmap/updates.py)."""

import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wafmap import plugins as plugin_loader
from wafmap import updates

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


from wafmap.updates import MIN_INDEX_SEQUENCE as RELEASE_FLOOR  # read before the fixture below lowers it


@pytest.fixture(autouse=True)
def _no_release_floor(monkeypatch):
    """Sample indexes use small sequences; the release's floor is tested on its own below."""
    from wafmap import updates as _updates

    monkeypatch.setattr(_updates, "MIN_INDEX_SEQUENCE", 0)



def plugin_text(author="wafmap", pid="extra-one", name="HUB_EXTRA", version="1.0.0", payload="<b>x</b>", **extra):
    lines = [
        'schema_version: "1"', f"id: {pid}", f'version: "{version}"', f"author: {author}", "license: Apache-2.0",
        'references: ["https://owasp.org/x"]', 'min_wafmap_version: "1.1.0"', f"name: {name}",
        "description: A test plugin.", "payloads:", "  - id: one", f"    payload: {json.dumps(payload)}",
    ]
    lines += [f"{k}: {v}" for k, v in extra.items()]
    return "\n".join(lines) + "\n"


class Site:
    """A local copy of the Hub site, signed with a test key."""

    def __init__(self, root: Path, key=None):
        self.root = root
        self.key = key or Ed25519PrivateKey.generate()
        self.files = {}
        self.entries = []

    @property
    def public(self) -> str:
        raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    def add(self, author="wafmap", pid="extra-one", text=None, source=None, digest=None, **entry):
        text = text if text is not None else plugin_text(author=author, pid=pid)
        path = f"plugins/{author}/{pid}.yaml"
        self.files[path] = text.encode()
        item = {"id": pid, "author": author, "version": "1.0.0", "path": path,
                "sha256": digest or hashlib.sha256(text.encode()).hexdigest(),
                "channel": source or ("official" if author == "wafmap" else "community"), "kind": "attack",
                "min_wafmap_version": "1.1.0", "schema_version": "1"}
        item.update(entry)
        self.entries.append(item)

    def write(self, sequence=100, generated=None, sign_with=None, raw_index=None):
        generated = generated or NOW
        index = raw_index if raw_index is not None else json.dumps({
            "schema": 1, "sequence": sequence, "generated": generated.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "plugins": self.entries}).encode()
        (self.root / "index.json").write_bytes(index)
        signer = sign_with or self.key
        raw = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        sig = {"key_id": updates.key_id(raw), "signature": base64.b64encode(signer.sign(index)).decode()}
        (self.root / "index.json.sig").write_text(json.dumps(sig), encoding="utf-8")
        for path, body in self.files.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes(body)
        return self


@pytest.fixture
def site(tmp_path, monkeypatch):
    s = Site(tmp_path / "site")
    s.root.mkdir()
    monkeypatch.setattr(updates, "UPDATE_KEYS", [s.public])
    return s


def update(*args):
    from wafmap.cli import cli

    return CliRunner().invoke(cli, ["plugins", "update", *args])


def loaded():
    plugins = plugin_loader.load_attack_plugins()
    return {p["name"]: p for p in plugins}


def test_official_plugins_install_from_a_signed_copy(site):
    site.add()
    site.add(author="alice", pid="alice-one", text=plugin_text(author="alice", pid="alice-one", name="ALICE_ONE"))
    site.write()
    result = update("--from", str(site.root))
    assert result.exit_code == 0, result.output
    assert "New" in result.output
    plugins = loaded()
    assert plugins["HUB_EXTRA"]["_source"] == "official"
    assert "ALICE_ONE" not in plugins  # community only on request
    assert plugin_loader.loaded_index_sequence == 100
    assert plugins["SQL_Injection"]["_source"] == "bundled"


def test_community_is_opt_in_and_remembered(site):
    site.add()
    site.add(author="alice", pid="alice-one", text=plugin_text(author="alice", pid="alice-one", name="ALICE_ONE"))
    site.write()
    assert update("--from", str(site.root), "--community").exit_code == 0
    assert loaded()["ALICE_ONE"]["_source"] == "community"
    site.write(sequence=101)
    assert update("--from", str(site.root)).exit_code == 0  # remembered
    assert "ALICE_ONE" in loaded()
    assert update("--from", str(site.root), "--no-community").exit_code == 0
    assert "ALICE_ONE" not in loaded()


@pytest.mark.parametrize("break_it, message", [
    (lambda s: s.write(sign_with=Ed25519PrivateKey.generate()), "not signed by a key"),
    (lambda s: (s.add(pid="extra-two"), s.write(),
                (s.root / "plugins/wafmap/extra-two.yaml").write_text("tampered", encoding="utf-8")),
     "doesn't match the signed index"),
    (lambda s: s.write(generated=NOW - dt.timedelta(days=91)), "older than 90 days"),
    (lambda s: s.write(generated=NOW + dt.timedelta(days=3)), "in the future"),
    (lambda s: s.write(raw_index=b"not json"), "not valid JSON"),
    (lambda s: (s.entries[0].update(path="plugins/wafmap/../../x.yaml"), s.write()), "can't read"),
    (lambda s: (s.entries[0].update(channel="community"), s.write()), "can't read"),
    (lambda s: (s.entries[0].update(sha256="0" * 63), s.write()), "can't read"),
    (lambda s: (s.entries.append(dict(s.entries[0])), s.write()), "can't read"),
])
def test_bad_updates_change_nothing(site, break_it, message):
    site.add()
    site.write(sequence=50)
    assert update("--from", str(site.root)).exit_code == 0
    before = sorted(p.name for p in updates.data_dir().rglob("*.yaml"))
    break_it(site)
    result = update("--from", str(site.root))
    assert result.exit_code == 1 and message in result.output
    assert sorted(p.name for p in updates.data_dir().rglob("*.yaml")) == before
    assert updates.read_state()["sequence"] == 50


def test_an_older_index_is_refused(site):
    site.add()
    site.write(sequence=200)
    assert update("--from", str(site.root)).exit_code == 0
    site.write(sequence=199)
    result = update("--from", str(site.root))
    assert result.exit_code == 1 and "older than one already installed" in result.output


def test_no_trusted_key_means_no_updates(site, monkeypatch):
    site.add()
    site.write()
    monkeypatch.setattr(updates, "UPDATE_KEYS", [])
    result = update("--from", str(site.root))
    assert result.exit_code == 1 and "no key" in result.output
    assert not (updates.data_dir() / "plugins").exists()


def test_plugins_needing_a_newer_wafmap_or_failing_checks_are_skipped(site):
    site.add(pid="too-new", text=plugin_text(pid="too-new", name="TOO_NEW"), min_wafmap_version="99.0.0")
    site.add(pid="broken", text=plugin_text(pid="broken", name="BROKEN").replace("payloads:", "payloadz:"))
    site.add()
    site.write()
    result = update("--from", str(site.root))
    assert result.exit_code == 0
    assert "needs a newer wafmap" in result.output and "failed wafmap's plugin checks" in result.output
    names = loaded()
    assert "HUB_EXTRA" in names and "TOO_NEW" not in names and "BROKEN" not in names


def test_a_plugin_the_checks_fail_on_is_not_installed_and_the_rest_is(site, monkeypatch):
    from wafmap import plugin_schema

    site.add(pid="odd", text=plugin_text(pid="odd", name="ODD"))
    site.add(pid="example-edge", kind="detection", text=vendor_text(
        extra='block_page:\n  headers:\n    - header: server\n      regex: "\u00df[a-z]+"\n'))
    site.add()
    site.write()
    checked = plugin_schema.check_plugin

    def failing(plugin, strict=False):
        if plugin.get("name") == "ODD":
            raise TypeError("a check that can't handle this plugin")
        return checked(plugin, strict)
    monkeypatch.setattr(plugin_schema, "check_plugin", failing)
    result = update("--from", str(site.root))
    assert result.exit_code == 0 and result.exception is None, repr(result.exception)
    for path in ("plugins/wafmap/odd.yaml", "plugins/wafmap/example-edge.yaml"):
        assert f"{path} failed wafmap's plugin checks" in result.output
    names = loaded()
    assert "HUB_EXTRA" in names and "ODD" not in names
    assert "Example Edge" not in {p["name"] for p in plugin_loader.load_detection_plugins()}


def test_a_deeply_nested_state_file_reads_as_no_state(site):
    site.add()
    site.write()
    assert update("--from", str(site.root)).exit_code == 0
    (updates.data_dir() / updates.STATE_NAME).write_text("[" * 100_000, encoding="utf-8")
    assert updates.read_state() == {}
    assert "HUB_EXTRA" in loaded()
    result = update("--from", str(site.root))
    assert result.exit_code == 0 and result.exception is None, repr(result.exception)
    assert updates.read_state()["sequence"] == 100


def test_check_installs_nothing(site):
    site.add()
    site.write()
    result = update("--from", str(site.root), "--check")
    assert result.exit_code == 0 and "Nothing was installed" in result.output
    assert updates.read_state() == {}


def test_official_updates_replace_bundled_plugins_only_when_newer(site):
    newer = plugin_text(pid="sql-injection", name="SQL_Injection", version="2.0.0", payload="' OR 2=2 -- ")
    site.add(pid="sql-injection", text=newer, version="2.0.0")
    site.add(author="alice", pid="xss-copy", text=plugin_text(author="alice", pid="xss-copy", name="XSS_INLINE"))
    site.write()
    assert update("--from", str(site.root), "--community").exit_code == 0
    plugins = plugin_loader.load_attack_plugins()
    sql = [p for p in plugins if p["name"] == "SQL_Injection"]
    assert len(sql) == 1 and sql[0]["_source"] == "official" and sql[0]["version"] == "2.0.0"
    xss = [p for p in plugins if p["name"] == "XSS_INLINE"]
    assert len(xss) == 1 and xss[0]["_source"] == "bundled"  # community never replaces
    assert any("Ignoring the downloaded community plugin 'XSS_INLINE'" in w for w in plugin_loader.load_warnings)
    plugin_loader.include_downloads = False  # --source bundled
    bundled = [p for p in plugin_loader.load_attack_plugins() if p["name"] == "SQL_Injection"]
    assert bundled[0]["_source"] == "bundled" and plugin_loader.loaded_index_sequence is None


def test_a_plugin_file_cannot_claim_its_source(tmp_path, monkeypatch):
    folder = tmp_path / "mine"
    folder.mkdir()
    (folder / "x.yaml").write_text(plugin_text(name="MINE", _source="official"), encoding="utf-8")
    monkeypatch.setattr(plugin_loader, "extra_dirs", [str(folder)])
    assert loaded()["MINE"]["_source"] == "local"


def test_reset_removes_downloads(site):
    site.add()
    site.write()
    update("--from", str(site.root))
    from wafmap.cli import cli

    result = CliRunner().invoke(cli, ["plugins", "reset"])
    assert result.exit_code == 0 and "Removed" in result.output
    assert "HUB_EXTRA" not in loaded() and updates.read_state() == {}


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="needs a folder the user can't write to")
def test_a_data_folder_that_cannot_be_written_is_an_error_not_a_crash(site, tmp_path, monkeypatch):
    site.add()
    site.write()
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o555)
    monkeypatch.setenv("WAFMAP_DATA_DIR", str(locked))
    try:
        result = update("--from", str(site.root))
    finally:
        locked.chmod(0o755)
    assert result.exit_code == 1 and not isinstance(result.exception, OSError)
    assert "can't write to" in result.output and "nothing was changed" in result.output
    assert "Traceback" not in result.output and list(locked.iterdir()) == []


def test_a_failed_write_after_the_download_changes_nothing(site, monkeypatch):
    site.add()
    site.write()
    assert update("--from", str(site.root)).exit_code == 0
    before = updates.read_state()
    site.add(pid="extra-two", text=plugin_text(pid="extra-two", name="HUB_EXTRA_TWO"))
    site.write(sequence=101)

    def full_disk(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(updates, "_swap_folder", full_disk)
    result = update("--from", str(site.root))
    assert result.exit_code == 1 and "No space left on device" in result.output
    assert "nothing was changed" in result.output
    assert updates.read_state() == before and "HUB_EXTRA_TWO" not in loaded()
    assert not list(updates.data_dir().glob(".update-*"))


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="needs a folder the user can't write to")
def test_reset_that_cannot_remove_the_downloads_is_an_error_not_a_crash(site):
    site.add()
    site.write()
    update("--from", str(site.root))
    from wafmap.cli import cli

    root = updates.data_dir()
    root.chmod(0o555)
    try:
        result = CliRunner().invoke(cli, ["plugins", "reset"])
    finally:
        root.chmod(0o755)
    assert result.exit_code == 1 and "couldn't remove the downloaded plugins" in result.output
    assert not isinstance(result.exception, OSError)


def test_list_shows_sources(site):
    site.add()
    site.write()
    update("--from", str(site.root))
    from wafmap.cli import cli

    out = CliRunner().invoke(cli, ["plugins", "list"]).output
    assert "HUB_EXTRA" in out and "official" in out and "bundled" in out


def test_hint(monkeypatch, site):
    monkeypatch.delenv("WAFMAP_NO_UPDATE_HINT")
    monkeypatch.delenv("CI", raising=False)
    assert "last updated: never" in updates.hint()
    site.add()
    site.write()
    update("--from", str(site.root))
    assert updates.hint() is None
    state = updates.read_state()
    state["updated_at"] = (NOW - dt.timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%SZ")
    (updates.data_dir() / "state.json").write_text(json.dumps(state), encoding="utf-8")
    assert "31 days ago" in updates.hint()
    monkeypatch.setenv("CI", "true")
    assert updates.hint() is None


def test_data_dir_override_and_platform_defaults(monkeypatch, tmp_path):
    monkeypatch.setenv("WAFMAP_DATA_DIR", str(tmp_path / "x"))
    assert updates.data_dir() == tmp_path / "x"
    monkeypatch.delenv("WAFMAP_DATA_DIR")
    monkeypatch.setattr(updates.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert updates.data_dir() == tmp_path / "xdg" / "wafmap"


class FakeResponse:
    def __init__(self, status, body):
        self.status_code, self.body = status, body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_content(self, size):
        for i in range(0, len(self.body), size):
            yield self.body[i:i + size]


class FakeSession:
    def __init__(self, files):
        self.files, self.calls = files, []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        rel = url.split("hub.wafmap.com/", 1)[1]
        if rel not in self.files:
            return FakeResponse(302, b"")
        return FakeResponse(200, self.files[rel])


def test_downloads_come_only_from_the_hub_without_redirects(site):
    site.add()
    site.write()
    files = {str(p.relative_to(site.root)): p.read_bytes() for p in site.root.rglob("*") if p.is_file()}
    session = FakeSession(files)
    fetcher = updates.Fetcher(session=session)
    index = updates.fetch_index(fetcher)
    updates.install(fetcher, updates.plan_update(index, community=False))
    assert all(url.startswith("https://hub.wafmap.com/") for url, _ in session.calls)
    assert all(kw["allow_redirects"] is False and kw["headers"]["User-Agent"].startswith("wafmap/")
               for _, kw in session.calls)
    with pytest.raises(updates.UpdateError, match="HTTP 302"):
        updates.Fetcher(session=FakeSession({})).get("index.json", 100)
    with pytest.raises(updates.UpdateError, match="larger than expected"):
        updates.Fetcher(session=FakeSession({"index.json": b"x" * 200})).get("index.json", 100)


def test_exports_record_plugin_source(site):
    from wafmap import signature_tests as sigtest

    site.add()
    site.write()
    update("--from", str(site.root))
    plugins = sigtest.prepare_plugins(plugin_loader.load_attack_plugins())[0]
    verdict = {"status": sigtest.BLOCKED, "reason": "HTTP 403", "vendor": None, "reached_app": False, "basis": "status"}
    sources = {p["name"]: sigtest._row(p, p["payloads"][0], 403, verdict)["plugin_source"] for p in plugins}
    assert sources["HUB_EXTRA"] == "official" and sources["SQL_Injection"] == "bundled"
    assert sigtest._row({"name": "X"}, {"id": "a", "payload": "b"}, 403, verdict)["plugin_source"] == "local"


def vendor_text(pid="example-edge", name="Example Edge", version="1.0.0", author="wafmap", extra=""):
    return (f'schema_version: "1"\nid: {pid}\nversion: "{version}"\nauthor: {author}\nlicense: Apache-2.0\n'
            f'references: ["https://docs.example-edge.example/headers"]\nmin_wafmap_version: "1.2.0"\n'
            f'name: "{name}"\ndescription: Detects {name}.\ntype: cdn\npatterns:\n  - header: x-example-edge\n'
            f'ip_ranges: ["185.199.108.0/22", "140.82.112.0/20"]\n' + extra)


def test_vendor_plugins_install_and_are_used_by_discover(site):
    from wafmap import discovery

    site.add(pid="example-edge", text=vendor_text(), kind="detection")
    site.write()
    assert update("--from", str(site.root)).exit_code == 0
    vendors = {p["name"]: p for p in plugin_loader.load_detection_plugins()}
    assert vendors["Example Edge"]["_source"] == "official"
    assert vendors["Cloudflare"]["_source"] == "bundled"
    found = discovery.detect_waf_with_evidence({"X-Example-Edge": "1"}, addresses=["185.199.109.153"])
    assert found["Example Edge"]["confidence"] == "confirmed"
    assert {e["source"] for e in found["Example Edge"]["evidence"]} >= {"ip"}
    # Vendor plugins never load as attack categories, and vice versa.
    assert "Example Edge" not in {p["name"] for p in plugin_loader.load_attack_plugins()}


def test_index_kind_must_match_the_file(site):
    site.add(pid="example-edge", text=vendor_text(), kind="attack")
    site.write()
    result = update("--from", str(site.root))
    assert result.exit_code == 0 and "failed wafmap's plugin checks" in result.output
    assert "Example Edge" not in {p["name"] for p in plugin_loader.load_detection_plugins()}


def test_official_vendor_update_replaces_the_bundled_one_only_when_newer(site):
    newer = vendor_text(pid="cloudflare", name="Cloudflare", version="9.0.0")
    site.add(pid="cloudflare", text=newer, kind="detection", version="9.0.0")
    site.add(author="alice", pid="fastly", kind="detection",
             text=vendor_text(pid="fastly", name="Fastly", author="alice"))
    site.write()
    assert update("--from", str(site.root), "--community").exit_code == 0
    vendors = [p for p in plugin_loader.load_detection_plugins() if p["name"] in ("Cloudflare", "Fastly")]
    assert {(p["name"], p["_source"]) for p in vendors} == {("Cloudflare", "official"), ("Fastly", "bundled")}
    assert any("community plugin 'Fastly'" in w for w in plugin_loader.detection_warnings)


@pytest.mark.parametrize("extra, problem", [
    ("  - header: server\n    regex: \"(a+)+$\"\n", "repeats inside a repetition"),
    ("  - header: server\n    regex: \"(x)\\\\1\"\n", "backreference"),
])
def test_unsafe_vendor_plugins_are_never_loaded(tmp_path, monkeypatch, extra, problem):
    folder = tmp_path / "official" / "wafmap"
    folder.mkdir(parents=True)
    text = vendor_text().replace("patterns:\n  - header: x-example-edge\n", "patterns:\n  - header: x-example-edge\n" + extra)
    (folder / "example-edge.yaml").write_text(text, encoding="utf-8")
    monkeypatch.setattr(updates, "plugins_dir", lambda source: tmp_path / source)
    names = {p["name"] for p in plugin_loader.load_detection_plugins()}
    assert "Example Edge" not in names and "Cloudflare" in names
    assert any(problem in w for w in plugin_loader.detection_warnings)


def test_a_download_equal_to_the_bundled_copy_is_skipped_quietly(site):
    # Bundled plugins are a snapshot of the official ones, so after an update most downloads are
    # the same plugin at the same version: no warning for each of them.
    same = vendor_text(pid="cloudflare", name="Cloudflare", version="0.0.0")
    site.add(pid="cloudflare", text=same, kind="detection", version="0.0.0")
    site.write()
    assert update("--from", str(site.root)).exit_code == 0
    vendors = [p for p in plugin_loader.load_detection_plugins() if p["name"] == "Cloudflare"]
    assert len(vendors) == 1 and vendors[0]["_source"] == "bundled"
    assert not plugin_loader.detection_warnings


# ---- Findings from the 1.2.0 security review ----

def _community_vendor(site, pid, name, extra=""):
    site.add(author="mallory", pid=pid, text=vendor_text(pid=pid, name=name, author="mallory", extra=extra),
             kind="detection", min_wafmap_version="1.2.0")


@pytest.mark.parametrize("name", ["Akamai​", "Аkamai", "AKAMAI⁠", "akamai"])
def test_community_vendors_cant_pose_as_a_bundled_one(site, name):
    _community_vendor(site, "lookalike", name)
    site.write()
    assert update("--from", str(site.root), "--community").exit_code == 0
    vendors = [p for p in plugin_loader.load_detection_plugins() if p["_source"] == "community"]
    assert vendors == []
    assert plugin_loader.detection_warnings


def test_community_vendor_plugins_cant_use_regular_expressions(site):
    _community_vendor(site, "regexy", "Regexy Edge", 'block_page:\n  status: [403]\n  body_regex: ["#\\\\d+x"]\n')
    site.write()
    assert update("--from", str(site.root), "--community").exit_code == 0
    assert not [p for p in plugin_loader.load_detection_plugins() if p["name"] == "Regexy Edge"]
    assert any("regular expressions" in w for w in plugin_loader.detection_warnings)


def test_discover_says_when_a_vendor_comes_from_a_community_plugin(site):
    from wafmap import discovery

    _community_vendor(site, "example-edge", "Example Edge")
    site.write()
    assert update("--from", str(site.root), "--community").exit_code == 0
    found = discovery.detect_waf_with_evidence({"X-Example-Edge": "1"})
    assert found["Example Edge"]["source"] == "community"


def test_reset_keeps_rollback_protection(site, tmp_path):
    site.add()
    site.write(sequence=200)
    assert update("--from", str(site.root)).exit_code == 0
    older = Site(tmp_path / "older", key=site.key)
    older.root.mkdir()
    older.add()
    older.write(sequence=150)
    assert updates.reset()
    result = update("--from", str(older.root))
    assert result.exit_code == 1 and "older than one already installed" in result.output


def test_a_different_index_with_the_same_sequence_is_refused(site, tmp_path):
    site.add()
    site.write(sequence=300)
    assert update("--from", str(site.root)).exit_code == 0
    other = Site(tmp_path / "other", key=site.key)
    other.root.mkdir()
    other.add()
    other.add(pid="extra-two", text=plugin_text(pid="extra-two", name="HUB_TWO"))
    other.write(sequence=300)
    result = update("--from", str(other.root))
    assert result.exit_code == 1 and "reuses the sequence" in result.output


def test_a_deeply_nested_signature_file_is_reported_not_crashed(site):
    site.add()
    site.write()
    (site.root / "index.json.sig").write_text("[" * 4000, encoding="utf-8")
    result = update("--from", str(site.root))
    assert result.exit_code == 1 and "not in the expected format" in result.output


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_pipe_in_a_from_folder_is_refused_without_blocking(site):
    site.add()
    site.write()
    (site.root / "index.json").unlink()
    os.mkfifo(site.root / "index.json")
    result = update("--from", str(site.root))
    assert result.exit_code == 1 and "not a plain file" in result.output


@pytest.mark.parametrize("name", ["index.json", "plugins/wafmap/extra-one.yaml"])
def test_a_link_to_itself_in_a_from_folder_is_refused_like_any_link(site, name):
    site.add()
    site.write()
    (site.root / name).unlink()
    (site.root / name).symlink_to(Path(name).name)
    result = update("--from", str(site.root))
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit), repr(result.exception)
    assert "is a link" in result.output
    assert "HUB_EXTRA" not in loaded()


def test_a_linked_folder_inside_a_from_folder_is_refused(site, tmp_path):
    site.add()
    site.write()
    elsewhere = tmp_path / "elsewhere"
    (site.root / "plugins" / "wafmap").rename(elsewhere)
    (site.root / "plugins" / "wafmap").symlink_to(elsewhere)
    result = update("--from", str(site.root))
    assert "is a link" in result.output



def test_the_release_floor_refuses_an_index_older_than_the_one_live_at_release(monkeypatch):
    """A fresh install can't be fed an older signed index than the one live when this version shipped."""
    from wafmap import updates as _updates

    floor = RELEASE_FLOOR
    assert floor >= 1797481612  # 1.4.0: the index signed on 17 Dec 2026
    monkeypatch.setattr(_updates, "MIN_INDEX_SEQUENCE", floor)
    monkeypatch.setattr(_updates, "verify_signature", lambda *a, **k: None)
    monkeypatch.setattr(_updates, "parse_index", lambda data, now=None: type("I", (), {"sequence": floor - 1, "sha256": "x"})())

    class Fetcher:
        def get(self, name, limit):
            return b"{}"

    with pytest.raises(_updates.UpdateError, match="older than one already installed"):
        _updates.fetch_index(Fetcher())
    monkeypatch.setattr(_updates, "parse_index", lambda data, now=None: type("I", (), {"sequence": floor, "sha256": "x"})())
    assert _updates.fetch_index(Fetcher()).sequence == floor


def test_unchanged_plugins_are_reused_not_downloaded_again(site):
    site.add()
    site.write(sequence=50)
    files = {str(p.relative_to(site.root)): p.read_bytes() for p in site.root.rglob("*") if p.is_file()}
    first = FakeSession(files)
    fetcher = updates.Fetcher(session=first)
    updates.install(fetcher, updates.plan_update(updates.fetch_index(fetcher), community=False))
    assert any(url.endswith("extra-one.yaml") for url, _ in first.calls)
    again = FakeSession(files)
    fetcher = updates.Fetcher(session=again)
    seen = []
    plan = updates.install(fetcher, updates.plan_update(updates.fetch_index(fetcher), community=False),
                           lambda done, total, path: seen.append((done, total, path)))
    assert plan.unchanged == ["plugins/wafmap/extra-one.yaml"] and not plan.skipped
    assert not any(url.endswith(".yaml") for url, _ in again.calls)
    assert seen == [(1, 1, "plugins/wafmap/extra-one.yaml")]


def test_a_tampered_local_copy_is_downloaded_again(site):
    site.add()
    site.write(sequence=50)
    assert update("--from", str(site.root)).exit_code == 0
    local = updates.data_dir() / "plugins" / "official" / "wafmap" / "extra-one.yaml"
    local.write_text("changed on disk", encoding="utf-8")
    assert update("--from", str(site.root)).exit_code == 0
    assert local.read_bytes() == site.files["plugins/wafmap/extra-one.yaml"]


def test_the_fetcher_keeps_one_session_for_the_whole_update(monkeypatch):
    import requests
    made = []
    monkeypatch.setattr(requests, "Session", lambda: made.append(1) or FakeSession({"a": b"1", "b": b"2"}))
    fetcher = updates.Fetcher()
    fetcher.get("a", 10)
    fetcher.get("b", 10)
    assert len(made) == 1
