#!/usr/bin/env python3
"""Copy the official Hub plugins into the package: the plugins bundled with each wafmap release.

    python scripts/sync_hub_plugins.py --hub ../wafmap-hub          # copy, and record the commit
    python scripts/sync_hub_plugins.py --hub ../wafmap-hub --check  # compare only (CI)

Every plugin lives in the wafmap Hub (https://github.com/wafmap/wafmap-hub); its official folder,
plugins/wafmap/, is the only place they are edited. A release bundles a snapshot of that folder
from one Hub commit, so wafmap works offline and every copy of a version runs the same plugins.
Attack plugins go to wafmap/plugins/attacks/, vendor plugins to wafmap/plugins/detection/,
technique plugins (signatures --evasion, 1.4.0) to wafmap/plugins/evasion/, and
wafmap/plugins/hub-snapshot.json records the commit and each file's SHA-256 (tests check the
bundled files against it). The Hub checkout must be clean, so the commit says exactly what was
copied. --check exits 1 if the bundled files differ from the Hub at the recorded commit.
"""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import yaml

ENGINE = Path(__file__).resolve().parent.parent
BUNDLE = ENGINE / "wafmap" / "plugins"
MANIFEST = BUNDLE / "hub-snapshot.json"
FOLDERS = {"attack": "attacks", "detection": "detection", "technique": "evasion"}


def git(hub: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=hub, capture_output=True, text=True, check=True).stdout.strip()


def kind(text: str) -> str:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise SystemExit("not a plugin")
    if "payloads" in data:
        return "attack"
    return "technique" if "variants" in data else "detection"


def snapshot(hub: Path, commit: str) -> dict:
    """{bundle path: bytes} for every official plugin at the given Hub commit."""
    names = git(hub, "ls-tree", "--name-only", commit, "plugins/wafmap/").splitlines()
    files = {}
    for name in sorted(names):
        if not name.endswith(".yaml"):
            continue
        body = subprocess.run(["git", "show", f"{commit}:{name}"], cwd=hub, capture_output=True, check=True).stdout
        files[f"{FOLDERS[kind(body.decode('utf-8'))]}/{Path(name).name}"] = body
    return files


def bundled() -> dict:
    return {f"{folder}/{p.name}": p.read_bytes()
            for folder in FOLDERS.values() for p in sorted((BUNDLE / folder).glob("*.yaml"))}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--hub", type=Path, required=True, help="a checkout of wafmap/wafmap-hub")
    parser.add_argument("--check", action="store_true", help="compare with the recorded commit; change nothing")
    args = parser.parse_args(argv)
    hub = args.hub.resolve()
    if args.check:
        commit = json.loads(MANIFEST.read_text(encoding="utf-8"))["hub_commit"]
        expected, actual = snapshot(hub, commit), bundled()
        differ = sorted(k for k in expected.keys() | actual.keys() if expected.get(k) != actual.get(k))
        for name in differ:
            print(f"differs from the Hub at {commit[:12]}: {name}", file=sys.stderr)
        print("bundled plugins match the Hub" if not differ else f"{len(differ)} file(s) differ")
        return 1 if differ else 0
    if git(hub, "status", "--porcelain", "--", "plugins"):
        raise SystemExit(f"{hub} has uncommitted changes under plugins/; commit them first")
    commit = git(hub, "rev-parse", "HEAD")
    files = snapshot(hub, commit)
    for folder in FOLDERS.values():
        (BUNDLE / folder).mkdir(exist_ok=True)
        for old in (BUNDLE / folder).glob("*.yaml"):
            old.unlink()
    for rel, body in files.items():
        (BUNDLE / rel).write_bytes(body)
    manifest = {"hub": "https://github.com/wafmap/wafmap-hub", "hub_commit": commit,
                "files": {rel: hashlib.sha256(body).hexdigest() for rel, body in sorted(files.items())}}
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Copied {len(files)} plugins from the Hub at {commit[:12]}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
