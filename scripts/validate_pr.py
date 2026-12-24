#!/usr/bin/env python3
"""
Automated CI Security Validator for BF-Community-Registry.

Two-tier governance model:
  - Tier 1 (New Mod PR): CI runs all schema, ownership, same-repo GitHub Release,
    size cap (512 MB), live SHA-256, ZIP path safety, and payload presence checks,
    then marks the PR `ready-for-review` for one-click maintainer approval.
  - Tier 2 (Verified Update PR): When an existing mod's recorded `authorGithub`
    or `maintainers[]` submits an update PR, passing all automated checks
    triggers immediate squash-merge and `index.json` rebuild.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

REPO_OWNER_BYPASS = {"weeklyteen"}
MAX_ZIP_SIZE_BYTES = 512 * 1024 * 1024  # 512 MiB
MOD_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
GH_USER_RE = re.compile(r"^[A-Za-z0-9-]{1,39}$")
GH_REPO_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$")
GH_RELEASE_ZIP_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/releases/download/[^/]+/.+\.zip$",
    re.IGNORECASE,
)
SHA256_RE = re.compile(r"^[A-F0-9]{64}$")
ALLOWED_GAMES = {"bf1", "bfv", "bf4", "bf2042"}
ALLOWED_CATEGORIES = {"vr", "ai", "visual", "gameplay", "utility"}
ALLOWED_TYPES = {"plugin_dll", "proxy_dll", "bundle", "frosty_fbmod"}
FORBIDDEN_TARGETS = {
    "bf1.exe",
    "bf1trial.exe",
    "eaanticheat.gameservicelauncher.exe",
    "eaanticheat.gameservicelauncher.dll",
    "dsound.dll",
}
FORBIDDEN_MANAGED_TOP_DIRS = {
    "data",
    "patch",
    "update",
    "core",
    "__installer",
    "support",
    "directx",
    "vc",
    "mods",
    "mods_fbmod",
    "moddata",
    "_bf_mod_backups",
    "_bf1_ai_online_backup",
}


def normalize_rel_path(raw: str) -> str:
    return "/".join(s for s in re.split(r"[/\\]", raw.strip()) if s)


def is_safe_rel_path(raw: str) -> bool:
    if not raw or len(raw) > 260:
        return False
    if raw.startswith(("/", "\\")) or ":" in raw:
        return False
    if any(ord(c) < 0x20 or c in '*?"<>|' for c in raw):
        return False
    segs = [s for s in re.split(r"[/\\]", raw) if s]
    if not segs:
        return False
    return all(s not in (".", "..") for s in segs)


def is_forbidden_target(raw: str) -> bool:
    norm = normalize_rel_path(raw).lower()
    fname = norm.rsplit("/", 1)[-1] if norm else ""
    return fname in FORBIDDEN_TARGETS


def parse_github_repo_slug(repo_url: str) -> tuple[str, str] | None:
    cleaned = repo_url.strip().rstrip("/")
    if cleaned.lower().endswith(".git"):
        cleaned = cleaned[:-4]
    m = GH_REPO_URL_RE.match(cleaned)
    if not m:
        return None
    return m.group(1), m.group(2)


def parse_github_release_zip_slug(download_url: str) -> tuple[str, str] | None:
    m = GH_RELEASE_ZIP_RE.match(download_url.strip())
    if not m:
        return None
    return m.group(1), m.group(2)


def validate_manifest_dict(
    manifest: dict[str, Any],
    expected_mod_id: str,
    pr_author: str | None,
    base_manifest: dict[str, Any] | None,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["Manifest root must be a JSON object."]

    if manifest.get("schemaVersion") != 1:
        errors.append(f"schemaVersion must be 1 (got {manifest.get('schemaVersion')!r}).")

    game_id = str(manifest.get("gameId", "")).strip().lower()
    if game_id not in ALLOWED_GAMES:
        errors.append(f"Unsupported gameId {game_id!r}; expected one of {sorted(ALLOWED_GAMES)}.")

    mod_id = str(manifest.get("id", "")).strip()
    if not MOD_ID_RE.match(mod_id):
        errors.append(f"Invalid mod id {mod_id!r}.")
    elif mod_id != expected_mod_id:
        errors.append(f"Manifest id {mod_id!r} must match directory name {expected_mod_id!r}.")

    for req_str in ("name", "summary", "version", "author", "repoUrl"):
        if not isinstance(manifest.get(req_str), str) or not manifest[req_str].strip():
            errors.append(f"Missing required string field `{req_str}`.")

    repo_url = str(manifest.get("repoUrl", "")).strip()
    repo_slug = parse_github_repo_slug(repo_url) if repo_url else None
    if repo_url and repo_slug is None:
        errors.append(
            f"repoUrl must be a public https://github.com/<owner>/<repo> URL (got {repo_url!r})."
        )

    author_gh = str(manifest.get("authorGithub", "")).strip()
    if not GH_USER_RE.match(author_gh):
        errors.append(f"Invalid authorGithub {author_gh!r}.")

    maintainers = manifest.get("maintainers")
    if maintainers is not None:
        if not isinstance(maintainers, list) or any(
            not isinstance(m, str) or not GH_USER_RE.match(m.strip()) for m in maintainers
        ):
            errors.append("maintainers must be an array of valid GitHub usernames.")

    category = str(manifest.get("category", "")).strip().lower()
    if category not in ALLOWED_CATEGORIES:
        errors.append(f"Invalid category {category!r}; allowed: {sorted(ALLOWED_CATEGORIES)}.")

    mod_type = str(manifest.get("type", "")).strip()
    if mod_type not in ALLOWED_TYPES:
        errors.append(f"Invalid type {mod_type!r}; allowed: {sorted(ALLOWED_TYPES)}.")

    builds = manifest.get("compatibleGameBuilds")
    if builds is not None:
        if not isinstance(builds, list) or any(
            not isinstance(b, str) or not b.strip() or len(b.strip()) > 32 for b in builds
        ):
            errors.append("compatibleGameBuilds must be an array of non-empty build strings (e.g. ['5161504']).")

    provides = manifest.get("provides")
    if provides is not None:
        if not isinstance(provides, list) or any(
            not isinstance(p, str) or not MOD_ID_RE.match(p.strip()) for p in provides
        ):
            errors.append("provides[] entries must be valid lowercase mod IDs.")

    for list_field in ("conflicts", "dependencies"):
        vals = manifest.get(list_field)
        if vals is not None:
            if not isinstance(vals, list) or any(not isinstance(v, str) or not v.strip() for v in vals):
                errors.append(f"{list_field}[] entries must be non-empty strings.")

    entry = manifest.get("entry")
    proxy_slot = manifest.get("proxySlot")
    if mod_type == "plugin_dll":
        if not isinstance(entry, str) or not is_safe_rel_path(entry):
            errors.append("plugin_dll requires a safe relative `entry` path.")
        elif not entry.lower().endswith((".dll", ".asi")):
            errors.append(f"plugin_dll entry must end with .dll or .asi (got {entry!r}).")
    elif mod_type == "proxy_dll":
        if not isinstance(proxy_slot, str) or not is_safe_rel_path(proxy_slot) or is_forbidden_target(proxy_slot):
            errors.append(f"proxy_dll requires a safe, non-forbidden `proxySlot` (got {proxy_slot!r}).")
        if entry is not None and (not isinstance(entry, str) or not is_safe_rel_path(entry)):
            errors.append(f"proxy_dll entry must be a safe relative path when provided (got {entry!r}).")
    elif mod_type == "frosty_fbmod":
        if not isinstance(entry, str) or not is_safe_rel_path(entry) or not entry.lower().endswith((".fbmod", ".fifamod")):
            errors.append(f"frosty_fbmod requires a safe .fbmod/.fifamod `entry` (got {entry!r}).")

    for fm in manifest.get("files") or []:
        if not isinstance(fm, dict):
            errors.append("files[] entries must be objects.")
            continue
        src = str(fm.get("src", ""))
        dest = str(fm.get("dest", ""))
        if not is_safe_rel_path(src):
            errors.append(f"Unsafe files[].src path: {src!r}.")
        if not is_safe_rel_path(dest):
            errors.append(f"Unsafe files[].dest path: {dest!r}.")
        elif is_forbidden_target(dest):
            errors.append(f"Security block: files[].dest cannot overwrite forbidden file {dest!r}.")

    for md in manifest.get("managedDirs") or []:
        md_s = str(md)
        norm = normalize_rel_path(md_s).lower()
        first = norm.split("/", 1)[0] if norm else ""
        if (
            not is_safe_rel_path(md_s)
            or (norm == first and first in FORBIDDEN_MANAGED_TOP_DIRS)
            or first in {"_bf_mod_backups", "_bf1_ai_online_backup"}
        ):
            errors.append(f"Security block: unsafe managedDirs[] entry {md_s!r}.")

    for rf in manifest.get("runtimeFiles") or []:
        rf_s = str(rf)
        if not is_safe_rel_path(rf_s) or is_forbidden_target(rf_s):
            errors.append(f"Security block: unsafe runtimeFiles[] entry {rf_s!r}.")

    for lp in manifest.get("launchProfiles") or []:
        if not isinstance(lp, dict):
            errors.append("launchProfiles[] entries must be objects.")
            continue
        lp_id = str(lp.get("id", "")).strip()
        lp_name = str(lp.get("name", "")).strip()
        lp_exe = str(lp.get("executable", "bf1.exe")).strip()
        lp_kind = str(lp.get("kind", "standard_sandbox")).strip()
        if not MOD_ID_RE.match(lp_id):
            errors.append(f"Invalid launchProfiles[].id: {lp_id!r}.")
        if not lp_name:
            errors.append("launchProfiles[].name must be non-empty.")
        if lp_exe and not is_safe_rel_path(lp_exe):
            errors.append(f"Unsafe launchProfiles[].executable path: {lp_exe!r}.")
        if lp_kind and lp_kind not in {"standard_sandbox", "offline_mp", "custom_exe"}:
            errors.append(f"Invalid launchProfiles[].kind: {lp_kind!r}.")

    # Ownership lock & verifiedOfficial protection
    if pr_author:
        pr_low = pr_author.strip().lower()
        is_owner = pr_low in REPO_OWNER_BYPASS
        if not is_owner:
            if base_manifest is None:
                if author_gh.lower() != pr_low:
                    errors.append(
                        f"Ownership lock: new mod `authorGithub` ({author_gh}) must match PR author ({pr_author})."
                    )
                if manifest.get("verifiedOfficial") is True:
                    errors.append("Security block: community PRs cannot set `verifiedOfficial: true`.")
            else:
                base_author = str(base_manifest.get("authorGithub", "")).strip().lower()
                base_maintainers = {
                    str(m).strip().lower() for m in (base_manifest.get("maintainers") or []) if isinstance(m, str)
                }
                allowed_authors = {base_author} | base_maintainers
                if pr_low not in allowed_authors:
                    errors.append(
                        f"Ownership lock: PR author `{pr_author}` is not authorized to update mod `{expected_mod_id}` "
                        f"(owner={base_author}, maintainers={sorted(base_maintainers)})."
                    )
                if author_gh.lower() != base_author:
                    errors.append(
                        f"Ownership lock: `authorGithub` cannot be transferred from `{base_author}` to `{author_gh}` "
                        "via community PR (contact registry maintainer)."
                    )
                if manifest.get("verifiedOfficial") is True and base_manifest.get("verifiedOfficial") is not True:
                    errors.append("Security block: community PRs cannot promote `verifiedOfficial` to true.")

    # Download field rules (strict same-repo GitHub Release .zip + 512 MB cap)
    dl = manifest.get("download")
    if dl is not None:
        if not isinstance(dl, dict):
            errors.append("`download` must be an object or null.")
        else:
            url = str(dl.get("url", "")).strip()
            sha = str(dl.get("sha256", "")).strip().upper()
            size_b = dl.get("sizeBytes")
            dl_slug = parse_github_release_zip_slug(url)
            if dl_slug is None:
                errors.append(
                    f"download.url must be a public GitHub Release .zip URL "
                    f"(https://github.com/<owner>/<repo>/releases/download/<tag>/<file>.zip; got {url!r})."
                )
            elif repo_slug is not None and (
                dl_slug[0].lower() != repo_slug[0].lower() or dl_slug[1].lower() != repo_slug[1].lower()
            ):
                errors.append(
                    f"Same-repo lock: download.url ({dl_slug[0]}/{dl_slug[1]}) must belong to the same GitHub "
                    f"repository as repoUrl ({repo_slug[0]}/{repo_slug[1]})."
                )
            if not SHA256_RE.match(sha):
                errors.append(f"download.sha256 must be 64 uppercase hex chars (got {sha!r}).")
            if not isinstance(size_b, int) or size_b <= 0:
                errors.append(f"download.sizeBytes must be a positive integer (got {size_b!r}).")
            elif size_b > MAX_ZIP_SIZE_BYTES:
                errors.append(
                    f"download.sizeBytes ({size_b} B) exceeds maximum allowed archive size ({MAX_ZIP_SIZE_BYTES} B / 512 MiB)."
                )
    elif pr_author and pr_author.strip().lower() not in REPO_OWNER_BYPASS:
        errors.append("Community mod submissions must provide `download` with url, sha256, and sizeBytes.")

    return errors


def _strip_single_wrapper_dir(rel_paths: list[str]) -> list[str]:
    if not rel_paths:
        return []
    first_parts = [p.split("/", 1) for p in rel_paths]
    if all(len(parts) == 2 for parts in first_parts):
        top_dirs = {parts[0].lower() for parts in first_parts}
        if len(top_dirs) == 1:
            return [parts[1] for parts in first_parts]
    return list(rel_paths)


def _zip_contains_declared_asset(target_rel: str, raw_entries_lower: set[str], stripped_entries_lower: set[str]) -> bool:
    norm = normalize_rel_path(target_rel).lower()
    if not norm:
        return False
    candidates = {norm, f"mod/{norm}"}
    return any(c in raw_entries_lower or c in stripped_entries_lower for c in candidates)


def verify_zip_archive(
    zip_path: Path,
    manifest: dict[str, Any],
    allow_official_legacy_runtime: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    """Inspects a local ZIP archive for path safety, forbidden binaries, and declared payload presence."""
    errors: list[str] = []
    summary: dict[str, Any] = {
        "fileCount": 0,
        "hasBf1ModJson": False,
        "sampleFiles": [],
    }

    if not zipfile.is_zipfile(zip_path):
        return ["Downloaded payload is not a valid ZIP archive."], summary

    raw_files: list[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            fname = info.filename
            if not is_safe_rel_path(fname):
                errors.append(f"ZIP contains unsafe path traversal entry: {fname!r}.")
                continue
            norm = normalize_rel_path(fname)
            norm_low = norm.lower()
            is_allowed_official_runtime = (
                allow_official_legacy_runtime
                and norm_low in {"runtime/bf1.exe"}
            )
            if is_forbidden_target(norm) and not is_allowed_official_runtime:
                errors.append(f"ZIP contains forbidden core/anti-cheat binary: {fname!r}.")
            raw_files.append(norm)

    stripped_files = _strip_single_wrapper_dir(raw_files)
    raw_lower = {p.lower() for p in raw_files}
    stripped_lower = {p.lower() for p in stripped_files}

    summary["fileCount"] = len(raw_files)
    summary["hasBf1ModJson"] = "bf1mod.json" in raw_lower or "bf1mod.json" in stripped_lower
    summary["sampleFiles"] = stripped_files[:25]

    if not raw_files:
        errors.append("ZIP archive contains no files.")
        return errors, summary

    # Verify declared entry / files[].src actually exist inside the ZIP
    mod_type = str(manifest.get("type", "")).strip()
    entry = manifest.get("entry")
    if isinstance(entry, str) and entry.strip():
        if not _zip_contains_declared_asset(entry, raw_lower, stripped_lower):
            errors.append(
                f"Declared `entry` ({entry!r}) was not found inside the ZIP archive."
            )
    elif mod_type == "proxy_dll":
        proxy_slot = manifest.get("proxySlot")
        if isinstance(proxy_slot, str) and proxy_slot.strip():
            if not _zip_contains_declared_asset(proxy_slot, raw_lower, stripped_lower):
                errors.append(
                    f"Declared `proxySlot` ({proxy_slot!r}) was not found inside the ZIP archive."
                )

    for fm in manifest.get("files") or []:
        if not isinstance(fm, dict):
            continue
        src = str(fm.get("src", "")).strip()
        if src and not _zip_contains_declared_asset(src, raw_lower, stripped_lower):
            errors.append(f"Declared `files[].src` ({src!r}) was not found inside the ZIP archive.")

    return errors, summary


def verify_remote_zip(
    manifest: dict[str, Any],
    allow_official_legacy_runtime: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    dl = manifest.get("download")
    if not isinstance(dl, dict):
        return [], {}
    url = str(dl["url"]).strip()
    expected_sha = str(dl["sha256"]).strip().upper()
    expected_size = int(dl["sizeBytes"])
    errors: list[str] = []
    summary: dict[str, Any] = {}

    if expected_size > MAX_ZIP_SIZE_BYTES:
        return [
            f"Refusing to download archive larger than 512 MiB ({expected_size} B)."
        ], summary

    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "BF-Community-Registry-CI/1.1"})
        hasher = hashlib.sha256()
        total_bytes = 0
        with urllib.request.urlopen(req, timeout=180) as resp, open(tmp_path, "wb") as out:
            cl_hdr = resp.headers.get("Content-Length")
            if cl_hdr and cl_hdr.isdigit() and int(cl_hdr) > MAX_ZIP_SIZE_BYTES:
                return [
                    f"Remote Content-Length ({cl_hdr} B) exceeds maximum allowed archive size ({MAX_ZIP_SIZE_BYTES} B)."
                ], summary
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_ZIP_SIZE_BYTES:
                    return [
                        f"Remote download exceeded maximum allowed archive size ({MAX_ZIP_SIZE_BYTES} B)."
                    ], summary
                hasher.update(chunk)
                out.write(chunk)

        if total_bytes != expected_size:
            errors.append(f"Downloaded size mismatch: expected {expected_size} B, got {total_bytes} B.")
        actual_sha = hasher.hexdigest().upper()
        if actual_sha != expected_sha:
            errors.append(f"SHA-256 mismatch: expected {expected_sha}, got {actual_sha}.")

        zip_errs, summary = verify_zip_archive(
            tmp_path,
            manifest,
            allow_official_legacy_runtime=allow_official_legacy_runtime,
        )
        errors.extend(zip_errs)
    except Exception as exc:
        errors.append(f"Failed to download/verify release archive ({url}): {exc}")
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass

    return errors, summary


def validate_pr_scope(changed_files: list[str], pr_author: str | None) -> tuple[list[str], list[tuple[str, str]]]:
    errors: list[str] = []
    mod_targets: list[tuple[str, str]] = []
    is_owner = bool(pr_author and pr_author.strip().lower() in REPO_OWNER_BYPASS)

    clean_files = [f.strip().replace("\\", "/") for f in changed_files if f.strip()]
    if not clean_files:
        return ["No changed files provided."], []

    for f in clean_files:
        m = re.match(r"^mods/([a-z0-9][a-z0-9_-]{1,47})/manifest\.json$", f)
        if m:
            mod_targets.append((m.group(1), f))
        elif not is_owner:
            errors.append(
                f"Scope violation: community PR may only edit `mods/<mod-id>/manifest.json` (disallowed file: {f})."
            )

    if not is_owner and len(mod_targets) != 1:
        errors.append(f"Scope violation: community PR must touch exactly 1 mod manifest (found {len(mod_targets)}).")

    return errors, mod_targets


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate BF-Community-Registry PR manifests.")
    parser.add_argument("--repo-root", default=".", help="Registry repository root")
    parser.add_argument("--changed-files", nargs="*", default=[], help="Changed relative paths in PR")
    parser.add_argument("--changed-files-file", default="", help="File containing newline-delimited changed paths")
    parser.add_argument("--pr-author", default=os.environ.get("PR_AUTHOR", ""), help="GitHub username of PR author")
    parser.add_argument("--base-dir", default="", help="Optional checkout directory of base branch for ownership diff")
    parser.add_argument("--offline", action="store_true", help="Skip live HTTP release download verification")
    parser.add_argument("--result-json", default="", help="Optional path to write structured validation result JSON")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    pr_author = args.pr_author.strip() or None
    is_owner = bool(pr_author and pr_author.lower() in REPO_OWNER_BYPASS)

    changed_files = list(args.changed_files)
    if args.changed_files_file:
        cf_path = Path(args.changed_files_file)
        if cf_path.is_file():
            changed_files.extend(cf_path.read_text(encoding="utf-8-sig").splitlines())

    scope_errors, mod_targets = validate_pr_scope(changed_files, pr_author)
    all_errors = list(scope_errors)
    mod_reports: list[dict[str, Any]] = []
    any_new_mod = False

    for mod_id, rel_path in mod_targets:
        manifest_file = repo_root / rel_path
        if not manifest_file.is_file():
            all_errors.append(f"Manifest file missing or deleted (deletion requires maintainer): {rel_path}")
            continue
        try:
            manifest = json.loads(manifest_file.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            all_errors.append(f"Invalid JSON in {rel_path}: {exc}")
            continue

        base_manifest = None
        if args.base_dir:
            base_file = Path(args.base_dir) / rel_path
            if base_file.is_file():
                try:
                    base_manifest = json.loads(base_file.read_text(encoding="utf-8-sig"))
                except Exception:
                    base_manifest = None

        is_new_mod = base_manifest is None
        if is_new_mod:
            any_new_mod = True

        errs = validate_manifest_dict(manifest, mod_id, pr_author, base_manifest)
        all_errors.extend(errs)

        zip_summary: dict[str, Any] = {}
        if not args.offline and not errs:
            allow_official_legacy = (
                is_owner
                and bool(manifest.get("verifiedOfficial"))
                and bool(manifest.get("requiresLegacyBuild3779779"))
            )
            remote_errs, zip_summary = verify_remote_zip(
                manifest,
                allow_official_legacy_runtime=allow_official_legacy,
            )
            all_errors.extend(remote_errs)

        dl = manifest.get("download") if isinstance(manifest.get("download"), dict) else {}
        mod_reports.append(
            {
                "id": mod_id,
                "name": str(manifest.get("name", "")),
                "version": str(manifest.get("version", "")),
                "previousVersion": str(base_manifest.get("version", "")) if isinstance(base_manifest, dict) else None,
                "isNewMod": is_new_mod,
                "type": str(manifest.get("type", "")),
                "proxySlot": manifest.get("proxySlot"),
                "compatibleGameBuilds": manifest.get("compatibleGameBuilds") or [],
                "authorGithub": str(manifest.get("authorGithub", "")),
                "repoUrl": str(manifest.get("repoUrl", "")),
                "downloadUrl": str(dl.get("url", "")),
                "sha256": str(dl.get("sha256", "")),
                "sizeBytes": int(dl.get("sizeBytes", 0) or 0),
                "zipSummary": zip_summary,
            }
        )

    ok = len(all_errors) == 0
    if not ok:
        auto_merge = False
        review_reason = "validation_failed"
    elif is_owner:
        auto_merge = True
        review_reason = "repo_owner_pr"
    elif any_new_mod:
        auto_merge = False
        review_reason = "new_mod_requires_maintainer_review"
    else:
        auto_merge = True
        review_reason = "verified_maintainer_update"

    result = {
        "ok": ok,
        "autoMerge": auto_merge,
        "reviewReason": review_reason,
        "prAuthor": pr_author or "",
        "isRepoOwner": is_owner,
        "mods": mod_reports,
        "errors": all_errors,
    }
    if args.result_json:
        Path(args.result_json).write_text(
            json.dumps(result, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    if not ok:
        print("VALIDATION FAILED:")
        for e in all_errors:
            print(f"  - {e}")
        return 1

    mode_str = "AUTO-MERGE ELIGIBLE" if auto_merge else "READY FOR MAINTAINER REVIEW (NEW MOD)"
    print(f"VALIDATION PASSED ({len(mod_targets)} mod manifest(s) verified; {mode_str}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
