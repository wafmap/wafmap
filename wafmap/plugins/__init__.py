import os
import yaml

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
    return load_plugins(attacks_dir)
