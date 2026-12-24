#!/usr/bin/env python3
"""Unit tests for BF-Community-Registry CI validator and index builder."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_index  # noqa: E402
import validate_pr  # noqa: E402


def run_tests() -> None:
    # 1. Index builds cleanly on official manifests
    idx = build_index.build_index(ROOT)
    assert idx["schemaVersion"] == 1
    ids = [m["id"] for m in idx["mods"]]
    assert "bf1-vr" in ids

    # 2. Valid new community plugin_dll submission by matching PR author passes
    good_mod = {
        "schemaVersion": 1,
        "gameId": "bf1",
        "id": "bf1-freecam",
        "name": "BF1 FreeCam",
        "summary": "Cinematic camera plugin",
        "version": "1.0.0",
        "author": "Alice",
        "authorGithub": "alice-dev",
        "maintainers": ["alice-dev"],
        "repoUrl": "https://github.com/alice-dev/bf1-freecam",
        "category": "visual",
        "tags": ["camera"],
        "type": "plugin_dll",
        "compatibleGameBuilds": ["5161504"],
        "entry": "freecam.dll",
        "download": {
            "url": "https://github.com/alice-dev/bf1-freecam/releases/download/v1.0.0/bf1-freecam-v1.0.0.zip",
            "sha256": "A" * 64,
            "sizeBytes": 123456,
        },
        "verifiedOfficial": False,
    }
    errs = validate_pr.validate_manifest_dict(good_mod, "bf1-freecam", pr_author="alice-dev", base_manifest=None)
    assert not errs, f"Expected valid mod, got: {errs}"

    # 3. Same-repo lock blocks cross-repo download hijack
    cross_repo_mod = {
        **good_mod,
        "download": {
            **good_mod["download"],
            "url": "https://github.com/evil-org/other-repo/releases/download/v1.0.0/bf1-freecam-v1.0.0.zip",
        },
    }
    cross_errs = validate_pr.validate_manifest_dict(
        cross_repo_mod, "bf1-freecam", pr_author="alice-dev", base_manifest=None
    )
    assert any("Same-repo lock" in e for e in cross_errs), f"Expected same-repo error, got: {cross_errs}"

    # 4. Size cap (> 512 MiB) is rejected
    oversize_mod = {
        **good_mod,
        "download": {
            **good_mod["download"],
            "sizeBytes": validate_pr.MAX_ZIP_SIZE_BYTES + 1,
        },
    }
    size_errs = validate_pr.validate_manifest_dict(
        oversize_mod, "bf1-freecam", pr_author="alice-dev", base_manifest=None
    )
    assert any("512 MiB" in e for e in size_errs), f"Expected size cap error, got: {size_errs}"

    # 5. Ownership lock blocks stranger from hijacking an existing mod
    hijack_errs = validate_pr.validate_manifest_dict(
        {**good_mod, "version": "9.9.9"},
        "bf1-freecam",
        pr_author="mallory",
        base_manifest=good_mod,
    )
    assert any("Ownership lock" in e for e in hijack_errs), f"Expected ownership lock error, got: {hijack_errs}"

    # 6. Community PR cannot self-grant verifiedOfficial: true
    badge_errs = validate_pr.validate_manifest_dict(
        {**good_mod, "verifiedOfficial": True},
        "bf1-freecam",
        pr_author="alice-dev",
        base_manifest=None,
    )
    assert any("verifiedOfficial" in e for e in badge_errs)

    # 7. Forbidden overwrite target (bf1.exe / dsound.dll) is blocked
    evil_bundle = {
        **good_mod,
        "type": "bundle",
        "files": [{"src": "x.dll", "dest": "dsound.dll"}],
    }
    evil_errs = validate_pr.validate_manifest_dict(evil_bundle, "bf1-freecam", pr_author="alice-dev", base_manifest=None)
    assert any("forbidden" in e.lower() for e in evil_errs)

    # 8. Multi-file / out-of-scope community PR is rejected
    scope_errs, _ = validate_pr.validate_pr_scope(
        ["mods/bf1-freecam/manifest.json", "scripts/validate_pr.py"],
        pr_author="alice-dev",
    )
    assert any("Scope violation" in e for e in scope_errs)

    # 9. Local ZIP archive verification checks declared entry/files, wrapper dirs, and forbidden binaries
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)

        # 9a. Valid wrapped ZIP containing declared entry passes
        ok_zip = td_path / "ok.zip"
        with zipfile.ZipFile(ok_zip, "w") as zf:
            zf.writestr("bf1-freecam-v1.0.0/bf1mod.json", json.dumps(good_mod))
            zf.writestr("bf1-freecam-v1.0.0/freecam.dll", b"MZ_FAKE_DLL")
        z_errs, z_sum = validate_pr.verify_zip_archive(ok_zip, good_mod)
        assert not z_errs, f"Expected valid ZIP, got: {z_errs}"
        assert z_sum["hasBf1ModJson"] is True
        assert z_sum["fileCount"] == 2

        # 9b. ZIP missing declared entry fails
        missing_zip = td_path / "missing.zip"
        with zipfile.ZipFile(missing_zip, "w") as zf:
            zf.writestr("readme.txt", "oops no dll")
        m_errs, _ = validate_pr.verify_zip_archive(missing_zip, good_mod)
        assert any("freecam.dll" in e for e in m_errs), f"Expected missing entry error, got: {m_errs}"

        # 9c. Community ZIP smuggling bf1.exe is blocked
        smuggle_zip = td_path / "smuggle.zip"
        with zipfile.ZipFile(smuggle_zip, "w") as zf:
            zf.writestr("freecam.dll", b"MZ")
            zf.writestr("runtime/bf1.exe", b"MZ_EVIL")
        s_errs, _ = validate_pr.verify_zip_archive(smuggle_zip, good_mod, allow_official_legacy_runtime=False)
        assert any("forbidden" in e.lower() for e in s_errs), f"Expected forbidden bf1.exe error, got: {s_errs}"

    # 10. Two-tier CLI smoke test: new community mod -> autoMerge=False; maintainer update -> autoMerge=True
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        base_copy = td_path / "base"
        head_copy = td_path / "head"
        shutil.copytree(ROOT, base_copy)
        shutil.copytree(ROOT, head_copy)

        changed_file = td_path / "changed.txt"
        changed_file.write_text("mods/bf1-freecam/manifest.json\n", encoding="utf-8")
        res_json = td_path / "result.json"

        head_mf = head_copy / "mods" / "bf1-freecam" / "manifest.json"
        head_mf.parent.mkdir(parents=True, exist_ok=True)
        head_mf.write_text(json.dumps(good_mod), encoding="utf-8")

        # 10a. New mod PR -> passes with autoMerge=False
        proc_new = subprocess.run(
            [
                sys.executable,
                str(base_copy / "scripts" / "validate_pr.py"),
                "--repo-root",
                str(head_copy),
                "--base-dir",
                str(base_copy),
                "--pr-author",
                "alice-dev",
                "--offline",
                "--changed-files-file",
                str(changed_file),
                "--result-json",
                str(res_json),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_new.returncode == 0, proc_new.stdout + proc_new.stderr
        parsed_new = json.loads(res_json.read_text(encoding="utf-8"))
        assert parsed_new["ok"] is True
        assert parsed_new["autoMerge"] is False
        assert parsed_new["reviewReason"] == "new_mod_requires_maintainer_review"

        # 10b. Verified maintainer update PR -> passes with autoMerge=True
        base_mf = base_copy / "mods" / "bf1-freecam" / "manifest.json"
        base_mf.parent.mkdir(parents=True, exist_ok=True)
        base_mf.write_text(json.dumps(good_mod), encoding="utf-8")
        head_mf.write_text(json.dumps({**good_mod, "version": "1.1.0"}), encoding="utf-8")

        proc_upd = subprocess.run(
            [
                sys.executable,
                str(base_copy / "scripts" / "validate_pr.py"),
                "--repo-root",
                str(head_copy),
                "--base-dir",
                str(base_copy),
                "--pr-author",
                "alice-dev",
                "--offline",
                "--changed-files-file",
                str(changed_file),
                "--result-json",
                str(res_json),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_upd.returncode == 0, proc_upd.stdout + proc_upd.stderr
        parsed_upd = json.loads(res_json.read_text(encoding="utf-8"))
        assert parsed_upd["ok"] is True
        assert parsed_upd["autoMerge"] is True
        assert parsed_upd["reviewReason"] == "verified_maintainer_update"
        assert parsed_upd["mods"][0]["previousVersion"] == "1.0.0"
        assert parsed_upd["mods"][0]["version"] == "1.1.0"

    print("[PASS] All 10 BF-Community-Registry CI security, ZIP & two-tier merge tests passed!")


if __name__ == "__main__":
    run_tests()
