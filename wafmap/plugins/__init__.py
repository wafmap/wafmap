import os
import stat
from typing import List, Optional

import yaml

from wafmap import plugin_schema

# Extra attack-plugin folders, outside the package: --plugins DIR and the
# WAFMAP_PLUGINS setting (folders separated by os.pathsep, ":" on macOS and Linux).
# Plugins there are loaded after the bundled ones and never shipped with wafmap.
PLUGINS_ENV = "WAFMAP_PLUGINS"
extra_dirs = []

# A plugin file larger than this is skipped unread: real plugins are a few KB.
MAX_PLUGIN_BYTES = 256 * 1024

# Where each loaded attack plugin came from, stored on the plugin under SOURCE_KEY (always set by
# the loader, so a plugin file can't claim a source): bundled with wafmap, an official or community
# download (`wafmap plugins update`), or a local folder (--plugins, WAFMAP_PLUGINS).
SOURCE_KEY = "_source"
BUNDLED, OFFICIAL, COMMUNITY, LOCAL = "bundled", "official", "community", "local"

# False for --source bundled: downloaded plugins are ignored, so a run matches any other copy of
# this wafmap version.
include_downloads = True
EVASION_DIR = os.path.join(os.path.dirname(__file__), "evasion")  # the bundled technique plugins (1.4.0)

# The signed index sequence the downloaded plugins of the last load came from, or None.
loaded_index_sequence: Optional[int] = None

# Files the last load_attack_plugins() call skipped, one sentence each. A file that
# can't be read, isn't valid YAML or isn't a plugin is skipped with a warning here,
# so one broken file doesn't stop the others from loading.
load_warnings: List[str] = []
# The same, for the last load_detection_plugins() call.
detection_warnings: List[str] = []
# The same, for the last load_evasion_plugins() call (technique plugins, 1.4.0).
evasion_warnings: List[str] = []


def extra_plugin_dirs():
    """--plugins folders, then WAFMAP_PLUGINS folders, without repeats."""
    from_env = [d for d in os.environ.get(PLUGINS_ENV, "").split(os.pathsep) if d.strip()]
    seen, out = set(), []
    for folder in list(extra_dirs) + from_env:
        key = os.path.abspath(os.path.expanduser(folder))
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _read_plugin(path: str):
    """(plugin, None) for a usable plugin file, else (None, why it was skipped)."""
    try:
        # Opened without waiting, then checked: a pipe or device named like a plugin would
        # otherwise block the load for ever, or never end.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        try:
            found = os.fstat(fd)
            if not stat.S_ISREG(found.st_mode):
                return None, "not a plain file"
            if found.st_size > MAX_PLUGIN_BYTES:
                return None, f"larger than {MAX_PLUGIN_BYTES // 1024} KB"
            f = os.fdopen(fd, "r", encoding="utf-8")
            fd = -1
        finally:
            if fd != -1:
                os.close(fd)
        with f:
            data = yaml.safe_load(f)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return None, "not valid YAML" + (f" (line {mark.line + 1})" if mark else "")
    except (RecursionError, MemoryError):
        return None, "nested too deeply to read"
    except UnicodeDecodeError:
        return None, "not UTF-8 text"
    except ValueError as exc:  # e.g. a YAML value Python can't hold
        return None, f"has a value wafmap can't read ({type(exc).__name__})"
    except OSError as exc:
        return None, f"can't be read ({exc.strerror or type(exc).__name__})"
    if data is None:
        return None, "empty"
    if not isinstance(data, dict):
        return None, "not a plugin (the file must be a YAML mapping of fields)"
    problem = plugin_schema.structure_problem(data)
    if problem:
        return None, problem
    return data, None


def load_plugins(plugin_dir, warnings: Optional[List[str]] = None):
    """Every plugin under plugin_dir, in a fixed order. Skipped files are described in `warnings`."""
    plugins = []
    # Sorted so results (e.g. which block page matches first) are deterministic.
    for root, dirs, files in os.walk(plugin_dir):
        # Hidden folders and files (.git, macOS "._" copies) are never plugins.
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        # By name without the extension, so "akamai" comes before "akamai-bot-manager" as it did
        # before "akamai_bot_manager" (the order decides which block page matches first).
        for file in sorted(files, key=lambda name: (name[:-5] if name.endswith(".yaml") else name, name)):
            if file.endswith(".yaml") and not file.startswith("."):
                plugin_path = os.path.join(root, file)
                plugin_data, problem = _read_plugin(plugin_path)
                dropped: List[str] = []
                try:
                    if not problem:
                        # A plugin written for a newer schema or a newer wafmap is skipped, not half-run.
                        problem = plugin_schema.compatibility(plugin_data, _engine_version())
                    if not problem:
                        # Names and text that would rewrite the terminal or a report are never loaded.
                        unshown = plugin_schema.text_problem(plugin_data)
                        problem = f"{unshown[0]} {unshown[1]}".strip() if unshown else None
                    if not problem and plugin_schema.plugin_kind(plugin_data) == "detection":
                        # Vendor signals run against every site: unsafe regular expressions, bad IP
                        # ranges or oversized lists are never loaded, whatever the plugin's source.
                        problem = plugin_schema.detection_load_problem(plugin_data)
                    if not problem:
                        # Malformed optional metadata (id, version, ...) is dropped; the plugin still runs.
                        plugin_data, dropped = plugin_schema.clean_metadata(plugin_data)
                except (ValueError, TypeError, RecursionError) as exc:
                    # One odd file must never stop the others from loading.
                    problem = f"it can't be read as a plugin ({type(exc).__name__})"
                if problem:
                    if warnings is not None:
                        warnings.append(f"Skipping plugin file {plugin_path}: {problem}.")
                    continue
                if warnings is not None:
                    warnings.extend(f"Plugin file {plugin_path}: {note}" for note in dropped)
                plugins.append(plugin_data)
    return plugins


def _engine_version() -> str:
    from wafmap import __version__

    return __version__


def load_detection_plugins():
    """Bundled vendor plugins, then downloaded ones, with the same precedence as attack plugins."""
    warnings: List[str] = []
    plugins = _with_downloads("detection", os.path.join(os.path.dirname(__file__), "detection"), warnings)
    detection_warnings[:] = warnings
    return plugins


def _tagged(plugins: list, source: str) -> list:
    for plugin in plugins:
        plugin[SOURCE_KEY] = source
    return plugins


def _newer(candidate: dict, current: dict) -> bool:
    """True when candidate's version is higher than current's (no version counts as 0.0.0)."""
    version = lambda plugin: plugin_schema._version_tuple(str(plugin.get("version") or "0.0.0")) or (0, 0, 0)  # noqa: E731
    return version(candidate) > version(current)


def _name(plugin: dict) -> str:
    return plugin_schema.name_key(plugin.get("name", ""))


def _download_problem(plugin: dict, kind: str, source: str) -> Optional[str]:
    """Why a downloaded plugin is skipped: a name that isn't plain printable ASCII (it could pose
    as another with invisible or lookalike letters), or a community vendor plugin with a regular
    expression (community vendor plugins match fixed text only)."""
    name = plugin.get("name")
    if not isinstance(name, str) or not plugin_schema.PRINTABLE_NAME.fullmatch(name) or not _name(plugin):
        return "its name must be plain letters, digits and punctuation"
    if kind == "detection" and source == COMMUNITY and plugin_schema.has_regex(plugin):
        return "community vendor plugins can't use regular expressions"
    return None


def _with_downloads(kind: str, bundled_dir: str, warnings: List[str]) -> list:
    """Bundled plugins of one kind, then downloaded ones (official, community).

    An official download replaces the bundled plugin of the same name only when its version is
    higher; a community download never replaces a bundled or official one. Downloads of another
    kind are ignored here (attack and vendor plugins share the download folders; technique plugins
    have their own, `techniques/`).
    """
    global loaded_index_sequence
    plugins = [p for p in _tagged(load_plugins(bundled_dir, warnings), BUNDLED)
               if plugin_schema.plugin_kind(p) != "technique" or kind == "technique"]
    if kind == "attack":
        loaded_index_sequence = None
    if not include_downloads:
        return plugins
    from wafmap import updates

    state = updates.read_state() if kind == "technique" else {}
    for source in (OFFICIAL, COMMUNITY):
        folder = updates.techniques_dir(source) if kind == "technique" else updates.plugins_dir(source)
        if not folder.is_dir():
            continue
        # wafmap 1.2/1.3 update and reset only plugins/ and state.json: when one of them last
        # changed this folder (no techniques_sequence, or community turned off), the techniques it
        # left behind are no longer what the user installed, so they aren't loaded.
        if kind == "technique" and (not isinstance(state.get("techniques_sequence"), int)
                                    or (source == COMMUNITY and state.get("community") is not True)):
            continue
        by_name = {_name(p): i for i, p in enumerate(plugins)}
        for plugin in _tagged(load_plugins(str(folder), warnings), source):
            if plugin_schema.plugin_kind(plugin) != kind:
                continue
            problem = _download_problem(plugin, kind, source)
            if problem:
                warnings.append(f"Skipping the downloaded {source} plugin {str(plugin.get('name'))[:64]!r}: {problem}.")
                continue
            clash = by_name.get(_name(plugin))
            if clash is None:
                by_name[_name(plugin)] = len(plugins)
                plugins.append(plugin)
            elif source == OFFICIAL and plugins[clash][SOURCE_KEY] == BUNDLED:
                # Bundled plugins are a snapshot of the official ones: a download that isn't newer
                # is the same plugin (or an older copy), so it is skipped without a warning.
                if _newer(plugin, plugins[clash]):
                    plugins[clash] = plugin
            else:
                warnings.append(f"Ignoring the downloaded {source} plugin '{plugin.get('name')}': a "
                                f"{plugins[clash][SOURCE_KEY]} plugin already uses that name.")
    if kind == "attack":
        sequence = updates.read_state().get("sequence")
        if isinstance(sequence, int) and any(p[SOURCE_KEY] in (OFFICIAL, COMMUNITY) for p in plugins):
            loaded_index_sequence = sequence
    return plugins


def _not_technique(plugins: list, warnings: List[str]) -> list:
    """Attack plugins only: technique plugins (variants, no payloads) are left to
    load_evasion_plugins() without a word, so a --plugins folder may hold both kinds; a plugin
    with both payloads and variants is skipped."""
    kept = []
    for plugin in plugins:
        kind = plugin_schema.plugin_kind(plugin)
        if kind == "technique":
            continue
        if kind == "attack" and "variants" in plugin:
            warnings.append(f"Skipping plugin '{str(plugin.get('name'))[:64]}': it has both payloads and variants "
                            "(a plugin is an attack plugin or a technique plugin, not both).")
            continue
        kept.append(plugin)
    return kept


def load_attack_plugins():
    """Bundled plugins, then downloaded ones (official, community), then local folders.

    Local folders load as in 1.1: a clash with another plugin only warns. Technique plugins in a
    local folder are skipped here (load_evasion_plugins() takes them).
    """
    warnings: List[str] = []
    plugins = _with_downloads("attack", os.path.join(os.path.dirname(__file__), "attacks"), warnings)
    for folder in extra_plugin_dirs():
        plugins += _tagged(load_plugins(folder, warnings), LOCAL)
    plugins = _not_technique(plugins, warnings)
    warnings += plugin_schema.duplicate_warnings(plugins)
    load_warnings[:] = warnings
    return plugins


def load_evasion_plugins():
    """Technique plugins (1.4.0, signatures --evasion): bundled (wafmap/plugins/evasion), then
    downloaded ones (techniques/official, techniques/community), then local folders.

    Precedence is the attack plugins' (an official download replaces a bundled technique only with
    a higher version; community never replaces). A variant that fails the plugin standard is
    skipped; a plugin without a usable variant is skipped. Files in local folders that aren't
    technique plugins are left to the other loaders, which report their problems.
    """
    warnings: List[str] = []
    plugins = _with_downloads("technique", EVASION_DIR, warnings)
    for folder in extra_plugin_dirs():
        local = [p for p in load_plugins(folder, []) if plugin_schema.plugin_kind(p) == "technique"]
        plugins += _tagged(local, LOCAL)
    usable = []
    for plugin in plugins:
        name = str(plugin.get("name"))[:64]
        cleaned, notes = plugin_schema.usable_technique(plugin)
        if cleaned is None:
            warnings.append(f"Skipping technique plugin '{name}': {'; '.join(notes)}.")
            continue
        warnings.extend(f"Technique plugin '{name}': {note}." for note in notes)
        usable.append(cleaned)
    warnings += plugin_schema.duplicate_warnings(usable)
    evasion_warnings[:] = warnings
    return usable
