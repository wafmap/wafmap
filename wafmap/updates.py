"""
Plugin updates: `wafmap plugins update` downloads attack and vendor-detection plugins from the wafmap Hub into a
per-user folder, next to (never over) the plugins bundled with wafmap.

Trust comes from a signature, not from the download: the Hub publishes `index.json`, which lists
every plugin with the SHA-256 of its file, and `index.json.sig`, an Ed25519 signature made by the
maintainer with a key kept offline. wafmap ships the public keys (UPDATE_KEYS). A file is installed
only if the index is signed by one of them, is not older than the last index accepted here, has not
expired, and the file's hash matches the index. Nothing else ever contacts the Hub, and updates
never happen during a test run.

Sources: "official" plugins (the Hub's plugins/wafmap/ folder) install by default; "community"
plugins (every other Hub folder) only after `plugins update --community`.
"""

import base64
import binascii
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

HUB = "https://hub.wafmap.com"
INDEX_NAME = "index.json"
SIGNATURE_NAME = "index.json.sig"
STATE_NAME = "state.json"
# The newest index ever installed here. `plugins reset` keeps it, so an older signed index can't
# be replayed afterwards to bring back plugins the Hub removed.
SEEN_NAME = "seen.json"
# Lowest index sequence this release accepts on a fresh install; raise it to the live index's
# sequence when releasing, so even a new install can't be fed an older signed index.
MIN_INDEX_SEQUENCE = 1797481612  # the index live when 1.4.0 was released (signed 17 Dec 2026)
DATA_ENV = "WAFMAP_DATA_DIR"
HINT_ENV = "WAFMAP_NO_UPDATE_HINT"

KINDS = ("attack", "detection")  # entries of the index's `plugins` list
TECHNIQUE = "technique"          # entries of its `techniques` list (1.4.0), served from techniques/
OFFICIAL = "official"
COMMUNITY = "community"
SOURCES = (OFFICIAL, COMMUNITY)
OFFICIAL_AUTHOR = "wafmap"  # the Hub folder whose plugins are official

# Public keys that may sign plugin indexes: the current key and the next one (rotation means
# signing with the next key and releasing a wafmap that names a new next key). Raw 32-byte Ed25519
# keys, base64-encoded.
UPDATE_KEYS: List[str] = [
    "+32rU4Q6wJmOr1EtpfVclk36iDSfpqkI2SnfF5UixN0=",  # key id 598f10c526010d80, created 14 December 2026
]

MAX_INDEX_BYTES = 1024 * 1024
MAX_SIGNATURE_BYTES = 4096
MAX_PLUGINS = 2000
MAX_FILE_BYTES = 64 * 1024  # the Hub's own limit
MAX_INDEX_AGE = dt.timedelta(days=90)
CLOCK_SKEW = dt.timedelta(days=1)
HINT_AFTER = dt.timedelta(days=30)
TIMEOUT = 15

HANDLE_RE = re.compile(r"[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}")
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
GENERATED_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


class UpdateError(Exception):
    """An update that can't go ahead; nothing was changed. The message says why."""


# ---- Where downloads live ----

def data_dir() -> Path:
    """The per-user folder for downloaded plugins (WAFMAP_DATA_DIR overrides it)."""
    override = os.environ.get(DATA_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "wafmap"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "wafmap"
    base = os.environ.get("XDG_DATA_HOME", "").strip() or str(Path.home() / ".local" / "share")
    return Path(base) / "wafmap"


def plugins_dir(source: str) -> Path:
    return data_dir() / "plugins" / source


def techniques_dir(source: str) -> Path:
    """Downloaded technique plugins (1.4.0): their own folder, so older wafmap versions, which
    swap only plugins/, never see or remove them."""
    return data_dir() / "techniques" / source


def read_state() -> dict:
    """What the last update recorded: sequence, updated_at, community, counts. {} when never updated."""
    try:
        with open(data_dir() / STATE_NAME, "r", encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError, RecursionError):
        return {}
    return state if isinstance(state, dict) else {}


def read_seen() -> dict:
    """{"sequence": int, "index_sha256": str} of the newest index installed here, or {}."""
    try:
        with open(data_dir() / SEEN_NAME, "r", encoding="utf-8") as f:
            seen = json.load(f)
    except (OSError, ValueError, RecursionError):
        return {}
    return seen if isinstance(seen, dict) else {}


def last_update() -> Optional[dt.datetime]:
    value = read_state().get("updated_at")
    try:
        return _parse_time(value) if isinstance(value, str) else None
    except ValueError:
        return None


# ---- The signed index ----

@dataclass
class Entry:
    path: str        # plugins/<author>/<id>.yaml (techniques/<author>/<id>.yaml for a technique), as served
    author: str
    id: str
    version: str
    sha256: str
    source: str
    kind: str = "attack"  # "attack", "detection" or "technique", as the index says; the file must agree
    min_wafmap_version: Optional[str] = None
    schema_version: Optional[str] = None


@dataclass
class Index:
    sequence: int
    generated: dt.datetime
    entries: List[Entry]
    sha256: str      # of the signed index bytes


def _parse_time(text: str) -> dt.datetime:
    if not GENERATED_RE.fullmatch(text):
        raise ValueError("not a UTC time like 2026-12-14T03:00:00Z")
    return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def key_id(public_key: bytes) -> str:
    """A short name for a public key: the first 16 hex digits of its SHA-256."""
    return hashlib.sha256(public_key).hexdigest()[:16]


def verify_signature(index_bytes: bytes, signature_bytes: bytes, keys: Optional[List[str]] = None) -> str:
    """Check index.json.sig against the trusted keys; return the key id that signed. Raises UpdateError."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    trusted = UPDATE_KEYS if keys is None else keys
    if not trusted:
        raise UpdateError("this build of wafmap has no key for checking plugin updates, so it can't install them")
    try:
        sig = json.loads(signature_bytes.decode("utf-8"))
        signature = base64.b64decode(sig["signature"], validate=True)
        claimed = str(sig.get("key_id", ""))
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, binascii.Error, RecursionError):
        raise UpdateError("the index signature file is not in the expected format") from None
    for encoded in trusted:
        raw = base64.b64decode(encoded)
        if claimed and claimed != key_id(raw):
            continue
        try:
            Ed25519PublicKey.from_public_bytes(raw).verify(signature, index_bytes)
            return key_id(raw)
        except InvalidSignature:
            continue
    raise UpdateError("the plugin index is not signed by a key this wafmap trusts; nothing was installed")


def parse_index(index_bytes: bytes, now: Optional[dt.datetime] = None) -> Index:
    """The signed index, checked field by field. Raises UpdateError."""
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        data = json.loads(index_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise UpdateError("the plugin index is not valid JSON") from None
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data.get("schema") != 1:
        raise UpdateError("the plugin index is in a format this wafmap doesn't read; update wafmap")
    sequence = data.get("sequence")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or not 0 < sequence < 2 ** 53:
        raise UpdateError("the plugin index has no valid sequence number")
    try:
        generated = _parse_time(data.get("generated") or "")
    except (ValueError, TypeError):
        raise UpdateError("the plugin index has no valid date") from None
    if generated > now + CLOCK_SKEW:
        raise UpdateError("the plugin index is dated in the future; check this computer's clock")
    if now - generated > MAX_INDEX_AGE:
        raise UpdateError(f"the plugin index is older than {MAX_INDEX_AGE.days} days, so it may hide "
                          "fixes; nothing was installed")
    plugins = data.get("plugins")
    if not isinstance(plugins, list) or len(plugins) > MAX_PLUGINS:
        raise UpdateError("the plugin index has no valid plugin list")
    # Technique plugins (1.4.0) are listed apart: wafmap 1.2 and 1.3 refuse a `plugins` list holding a
    # kind they don't know, and ignore this key. Optional, so an index without it still installs.
    techniques = data.get("techniques", [])
    if not isinstance(techniques, list) or len(techniques) > MAX_PLUGINS:
        raise UpdateError("the plugin index has no valid technique list")
    entries, paths = [], set()
    for listed, item in [(False, i) for i in plugins] + [(True, i) for i in techniques]:
        entry = _entry(item, technique=listed)
        if entry is None or entry.path in paths:
            raise UpdateError("the plugin index lists a plugin wafmap can't read; nothing was installed")
        paths.add(entry.path)
        entries.append(entry)
    return Index(sequence, generated, entries, hashlib.sha256(index_bytes).hexdigest())


def _entry(item, technique: bool = False) -> Optional[Entry]:
    if not isinstance(item, dict):
        return None
    author, pid, path = item.get("author"), item.get("id"), item.get("path")
    version, digest, source = item.get("version"), item.get("sha256"), item.get("channel")
    if not (isinstance(author, str) and HANDLE_RE.fullmatch(author) and isinstance(pid, str) and ID_RE.fullmatch(pid)):
        return None
    folder = "techniques" if technique else "plugins"
    if path != f"{folder}/{author}/{pid}.yaml":
        return None  # the path is rebuilt from checked parts, so it can't point anywhere else
    if not (isinstance(version, str) and VERSION_RE.fullmatch(version)):
        return None
    if not (isinstance(digest, str) and SHA256_RE.fullmatch(digest)):
        return None
    if source not in SOURCES or (source == OFFICIAL) != (author == OFFICIAL_AUTHOR):
        return None
    kind = item.get("kind")
    if (kind != TECHNIQUE) if technique else (kind not in KINDS):
        return None
    minimum = item.get("min_wafmap_version")
    schema = item.get("schema_version")
    return Entry(path, author, pid, version, digest, source, kind,
                 minimum if isinstance(minimum, str) else None, schema if isinstance(schema, str) else None)


# ---- Fetching ----

class Fetcher:
    """Reads the Hub over HTTPS, or a downloaded copy of the site from a folder (--from DIR)."""

    def __init__(self, folder: Optional[str] = None, session=None) -> None:
        self.folder = Path(folder) if folder else None
        self.session = session

    def get(self, rel: str, limit: int) -> bytes:
        if self.folder is not None:
            return _read_regular_file(self.folder, rel, limit)
        import requests

        from wafmap.body_limit import bounded_bodies

        if self.session is None:  # one connection for the whole update, not a new one per file
            self.session = requests.Session()
        session = self.session
        url = f"{HUB}/{rel}"
        try:
            with bounded_bodies(session, limit):  # for a redirect; any other body is read below
                response = session.get(url, timeout=TIMEOUT, stream=True, allow_redirects=False,
                                       headers={"User-Agent": _user_agent()})
            with response:
                if response.status_code != 200:
                    raise UpdateError(f"{url} answered HTTP {response.status_code}")
                body = b""
                for chunk in response.iter_content(65536):
                    body += chunk
                    if len(body) > limit:
                        raise UpdateError(f"{url} is larger than expected")
                return body
        except requests.RequestException as exc:
            raise UpdateError(f"couldn't reach {HUB} ({type(exc).__name__}); nothing was changed") from None


def _read_regular_file(folder: Path, rel: str, limit: int) -> bytes:
    """A plain file inside folder, at most limit bytes: never through a link, never a pipe or
    device (which could block forever), never outside the folder."""
    path = folder / rel
    try:
        try:
            linked = path.resolve().parent != (folder.resolve() / rel).parent or path.is_symlink()
        except RuntimeError:  # a link that points at itself (Python 3.12 and earlier)
            linked = True
        if linked:
            raise UpdateError(f"{rel} in {folder} is a link; copy the site as plain files")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
    except OSError:
        raise UpdateError(f"{rel} is missing from {folder}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UpdateError(f"{rel} in {folder} is not a plain file")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            body = f.read(limit + 1)
    finally:
        if fd != -1:
            os.close(fd)
    if len(body) > limit:
        raise UpdateError(f"{rel} in {folder} is too large")
    return body


def _user_agent() -> str:
    from wafmap import user_agent

    return user_agent()


# ---- Updating ----

@dataclass
class Plan:
    """What an update would do, per source: added, updated, removed (plugin paths)."""
    index: Index
    community: bool
    added: List[str] = field(default_factory=list)
    updated: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    unchanged: List[str] = field(default_factory=list)
    too_new: List[str] = field(default_factory=list)   # need a newer wafmap
    skipped: List[str] = field(default_factory=list)   # failed checks after download


def fetch_index(fetcher: Fetcher, keys: Optional[List[str]] = None,
                now: Optional[dt.datetime] = None) -> Index:
    index_bytes = fetcher.get(INDEX_NAME, MAX_INDEX_BYTES)
    signature = fetcher.get(SIGNATURE_NAME, MAX_SIGNATURE_BYTES)
    verify_signature(index_bytes, signature, keys)
    index = parse_index(index_bytes, now)
    seen = read_seen()
    last = max([n for n in (read_state().get("sequence"), seen.get("sequence"), MIN_INDEX_SEQUENCE)
                if isinstance(n, int) and not isinstance(n, bool)])
    if index.sequence < last:
        raise UpdateError(f"the plugin index is older than one already installed here (sequence {index.sequence} "
                          f"< {last}); nothing was changed")
    if index.sequence == seen.get("sequence") and index.sha256 != seen.get("index_sha256"):
        raise UpdateError("the plugin index reuses the sequence of a different index installed before; "
                          "nothing was changed")
    return index


def _installed() -> Dict[str, str]:
    """{path: version} of what is installed, from the last state file."""
    installed = read_state().get("installed")
    return {k: v for k, v in installed.items() if isinstance(k, str) and isinstance(v, str)} \
        if isinstance(installed, dict) else {}


def plan_update(index: Index, community: bool) -> Plan:
    from wafmap import __version__, plugin_schema

    plan = Plan(index, community)
    before = _installed()
    wanted = {}
    for entry in index.entries:
        if entry.source == COMMUNITY and not community:
            continue
        meta = {"min_wafmap_version": entry.min_wafmap_version, "schema_version": entry.schema_version}
        if plugin_schema.compatibility(meta, __version__):
            plan.too_new.append(entry.path)
            continue
        wanted[entry.path] = entry
    for path, entry in wanted.items():
        if path not in before:
            plan.added.append(path)
        elif before[path] != entry.version:
            plan.updated.append(path)
        else:
            plan.unchanged.append(path)
    plan.removed = sorted(set(before) - set(wanted))
    return plan


def _top(entry: Entry) -> str:
    """The folder under data_dir() an entry installs into: plugins, or techniques."""
    return "techniques" if entry.kind == TECHNIQUE else "plugins"


def _local_copy(entry: Entry) -> Optional[bytes]:
    """The installed file for a plugin, if it still matches the signed index (no download then)."""
    path = data_dir() / _top(entry) / entry.source / entry.author / f"{entry.id}.yaml"
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            return None
        body = path.read_bytes()
    except OSError:
        return None
    return body if hashlib.sha256(body).hexdigest() == entry.sha256 else None


def install(fetcher: Fetcher, plan: Plan, progress: Optional[Callable[[int, int, str], None]] = None) -> Plan:
    """
    Download, verify and swap in every planned plugin. Every file is downloaded and checked before
    anything changes; on an error there the old sets stay. Then plugins/ is swapped, then
    techniques/ (1.4.0), each atomically. If the second swap fails, plugins/ is new, techniques/
    keeps its last good set, state.json says so (techniques_sequence), and the next update
    completes it. Installed files that still match the index are copied instead of downloaded.
    progress(done, total, path) is called after each file.
    """
    from wafmap import plugin_schema
    from wafmap.plugins import _read_plugin

    root = data_dir()
    try:
        root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".update-", dir=root))
    except OSError as exc:
        raise UpdateError(f"can't write to {root} ({_reason(exc)}); nothing was changed") from None
    swapped = False
    try:
        installed: Dict[str, str] = {}
        by_path = {e.path: e for e in plan.index.entries}
        planned = plan.added + plan.updated + plan.unchanged
        for done, path in enumerate(planned, 1):
            entry = by_path[path]
            body = _local_copy(entry) or fetcher.get(path, MAX_FILE_BYTES)
            if progress:
                progress(done, len(planned), path)
            if hashlib.sha256(body).hexdigest() != entry.sha256:
                raise UpdateError(f"{path} doesn't match the signed index; nothing was changed")
            target = staging / _top(entry) / entry.source / entry.author / f"{entry.id}.yaml"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body)
            plugin, problem = _read_plugin(str(target))
            try:
                findings = [] if problem else plugin_schema.check_plugin(plugin, strict=True)
            except Exception as exc:  # a plugin the checks can't get through is one that failed them
                findings, problem = [], f"can't be checked ({type(exc).__name__})"
            errors = [f["message"] for f in findings if f["level"] == plugin_schema.ERROR]
            if problem or errors or plugin_schema.plugin_kind(plugin) != entry.kind \
                    or plugin.get("id") != entry.id or str(plugin.get("version")) != entry.version:
                target.unlink()
                plan.skipped.append(path)
                continue
            installed[path] = entry.version
        state = {
            "sequence": plan.index.sequence,
            "index_sha256": plan.index.sha256,
            "generated": plan.index.generated.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "updated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "community": plan.community,
            "installed": installed,
            "techniques_sequence": plan.index.sequence,
        }
        before = read_state()
        _swap_folder(root, staging, "plugins")
        swapped = True
        failed = None
        try:
            _swap_folder(root, staging, "techniques")
        except OSError as exc:
            # plugins/ is already new: record that techniques/ is not, so the next update redoes it.
            failed = exc
            old = before.get("installed") if isinstance(before.get("installed"), dict) else {}
            state["installed"] = {**{k: v for k, v in installed.items() if not k.startswith("techniques/")},
                                  **{k: v for k, v in old.items()
                                     if isinstance(k, str) and isinstance(v, str) and k.startswith("techniques/")}}
            state["techniques_sequence"] = before.get("techniques_sequence")
        temp = root / (STATE_NAME + ".tmp")
        temp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(temp, root / STATE_NAME)
        previous = read_seen().get("sequence")
        if not isinstance(previous, int) or plan.index.sequence >= previous:
            seen = {"sequence": plan.index.sequence, "index_sha256": plan.index.sha256}
            temp = root / (SEEN_NAME + ".tmp")
            temp.write_text(json.dumps(seen) + "\n", encoding="utf-8")
            os.replace(temp, root / SEEN_NAME)
    except OSError as exc:
        # A full disk, a folder that can't be written: say so instead of a traceback.
        if swapped:
            raise UpdateError(f"the plugins were replaced, but the record of this update couldn't be written "
                              f"to {root} ({_reason(exc)}); run wafmap plugins update again") from None
        raise UpdateError(f"can't write to {root} ({_reason(exc)}); nothing was changed") from None
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    if failed is not None:
        raise UpdateError(f"the attack and vendor plugins were updated, but the technique plugins couldn't be "
                          f"replaced ({_reason(failed)}); run wafmap plugins update again")
    return plan


def _reason(exc: OSError) -> str:
    """The system's short reason for a file error ("Permission denied"), without the path."""
    return exc.strerror or type(exc).__name__


def _swap_folder(root: Path, staging: Path, name: str) -> None:
    """Replace root/name with the staged one in two renames; if the second fails, put the old one back."""
    old = root / f".old-{name}"
    shutil.rmtree(old, ignore_errors=True)
    current = root / name
    new = staging / name
    new.mkdir(exist_ok=True)
    if current.exists():
        current.rename(old)
    try:
        new.rename(current)
    except OSError:
        if old.exists() and not current.exists():
            old.rename(current)
        raise
    shutil.rmtree(old, ignore_errors=True)


def reset() -> bool:
    """Remove every downloaded plugin (technique plugins too) and the update state. True when there
    was something to remove.
    The record of the newest index installed (seen.json) stays, so an older one can't be replayed."""
    root = data_dir()
    found = False
    try:
        for path in (root / "plugins", root / "techniques", root / STATE_NAME):
            if path.is_dir():
                shutil.rmtree(path)
                found = True
            elif path.exists():
                path.unlink()
                found = True
    except OSError as exc:
        raise UpdateError(f"couldn't remove the downloaded plugins from {root} ({_reason(exc)})") from None
    return found


# ---- The hint ----

def hint() -> Optional[str]:
    """One line suggesting an update, or None. Never contacts the network."""
    if os.environ.get(HINT_ENV) or os.environ.get("CI"):
        return None
    last = last_update()
    now = dt.datetime.now(dt.timezone.utc)
    if last is not None and now - last < HINT_AFTER:
        return None
    when = "never" if last is None else f"{(now - last).days} days ago"
    return f"Newer plugins may be available: run `wafmap plugins update` (last updated: {when})."
