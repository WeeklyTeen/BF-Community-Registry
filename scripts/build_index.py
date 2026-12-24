#!/usr/bin/env python3
"""Builds root `index.json` from all validated `mods/*/manifest.json` files."""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path

from validate_pr import validate_manifest_dict


def build_index(repo_root: Path) -> dict:
    mods_dir = repo_root / "mods"
    mods = []
    if mods_dir.is_dir():
        for entry in sorted(mods_dir.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_dir():
                continue
            mf_path = entry / "manifest.json"
            if not mf_path.is_file():
                continue
            data = json.loads(mf_path.read_text(encoding="utf-8-sig"))
            errs = validate_manifest_dict(data, entry.name, pr_author=None, base_manifest=None)
            if errs:
                raise ValueError(f"Invalid manifest {mf_path}: {errs}")
            mods.append(data)

    mods.sort(key=lambda m: (0 if m.get("verifiedOfficial") else 1, str(m.get("id", "")).lower()))
    return {
        "schemaVersion": 1,
        "registryName": "BF Community Official Registry",
        "registryRepo": "WeeklyTeen/BF-Community-Registry",
        "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mods": mods,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build BF-Community-Registry index.json")
    parser.add_argument("--repo-root", default=".", help="Registry repository root")
    args = parser.parse_args()

    root = Path(args.repo_root).resolve()
    index = build_index(root)
    out_path = root / "index.json"
    out_path.write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Built {out_path} with {len(index['mods'])} mod(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
