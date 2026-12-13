import os
import yaml

# Extra attack-plugin folders, outside the package: --plugins DIR and the
# WAFMAP_PLUGINS setting (folders separated by os.pathsep, ":" on macOS and Linux).
# Plugins there are loaded after the bundled ones and never shipped with wafmap.
PLUGINS_ENV = "WAFMAP_PLUGINS"
extra_dirs = []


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

def load_plugins(plugin_dir):
    plugins = []
    # Sorted so results (e.g. which block page matches first) are deterministic.
    for root, dirs, files in os.walk(plugin_dir):
        dirs.sort()
        for file in sorted(files):
            if file.endswith(".yaml"):
                plugin_path = os.path.join(root, file)
                with open(plugin_path, 'r', encoding='utf-8') as f:
                    plugin_data = yaml.safe_load(f)
                    plugins.append(plugin_data)
    return plugins

def load_detection_plugins():
    detection_dir = os.path.join(os.path.dirname(__file__), 'detection')
    return load_plugins(detection_dir)

def load_attack_plugins():
    attacks_dir = os.path.join(os.path.dirname(__file__), 'attacks')
    plugins = load_plugins(attacks_dir)
    for folder in extra_plugin_dirs():
        plugins += load_plugins(folder)
    return plugins
