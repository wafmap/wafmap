import os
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

# The signed index sequence the downloaded plugins of the last load came from, or None.
loaded_index_sequence: Optional[int] = None

# Files the last load_attack_plugins() call skipped, one sentence each. A file that
# can't be read, isn't valid YAML or isn't a plugin is skipped with a warning here,
# so one broken file doesn't stop the others from loading.
load_warnings: List[str] = []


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
        if os.path.getsize(path) > MAX_PLUGIN_BYTES:
            return None, f"larger than {MAX_PLUGIN_BYTES // 1024} KB"
        with open(path, "r", encoding="utf-8") as f:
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
        for file in sorted(files):
            if file.endswith(".yaml") and not file.startswith("."):
                plugin_path = os.path.join(root, file)
                plugin_data, problem = _read_plugin(plugin_path)
                dropped: List[str] = []
                try:
                    if not problem:
                        # A plugin written for a newer schema or a newer wafmap is skipped, not half-run.
                        problem = plugin_schema.compatibility(plugin_data, _engine_version())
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
    detection_dir = os.path.join(os.path.dirname(__file__), 'detection')
    return load_plugins(detection_dir)


def _tagged(plugins: list, source: str) -> list:
    for plugin in plugins:
        plugin[SOURCE_KEY] = source
    return plugins


def _newer(candidate: dict, current: dict) -> bool:
    """True when candidate's version is higher than current's (no version counts as 0.0.0)."""
    version = lambda plugin: plugin_schema._version_tuple(str(plugin.get("version") or "0.0.0")) or (0, 0, 0)  # noqa: E731
    return version(candidate) > version(current)


def _name(plugin: dict) -> str:
    return str(plugin.get("name", "")).strip().lower()


def load_attack_plugins():
    """Bundled plugins, then downloaded ones (official, community), then local folders.

    An official download replaces the bundled plugin of the same name only when its version is
    higher; a community download never replaces a bundled or official one. Local folders load as
    in 1.1: a clash with another plugin only warns.
    """
    global loaded_index_sequence
    attacks_dir = os.path.join(os.path.dirname(__file__), 'attacks')
    warnings: List[str] = []
    plugins = _tagged(load_plugins(attacks_dir, warnings), BUNDLED)
    loaded_index_sequence = None
    if include_downloads:
        from wafmap import updates

        for source in (OFFICIAL, COMMUNITY):
            folder = updates.plugins_dir(source)
            if not folder.is_dir():
                continue
            by_name = {_name(p): i for i, p in enumerate(plugins)}
            for plugin in _tagged(load_plugins(str(folder), warnings), source):
                clash = by_name.get(_name(plugin))
                if clash is None:
                    by_name[_name(plugin)] = len(plugins)
                    plugins.append(plugin)
                elif source == OFFICIAL and plugins[clash][SOURCE_KEY] == BUNDLED and _newer(plugin, plugins[clash]):
                    plugins[clash] = plugin
                else:
                    warnings.append(f"Ignoring the downloaded {source} plugin '{plugin.get('name')}': a "
                                    f"{plugins[clash][SOURCE_KEY]} plugin already uses that name.")
            sequence = updates.read_state().get("sequence")
            if isinstance(sequence, int) and any(p[SOURCE_KEY] in (OFFICIAL, COMMUNITY) for p in plugins):
                loaded_index_sequence = sequence
    for folder in extra_plugin_dirs():
        plugins += _tagged(load_plugins(folder, warnings), LOCAL)
    warnings += plugin_schema.duplicate_warnings(plugins)
    load_warnings[:] = warnings
    return plugins
