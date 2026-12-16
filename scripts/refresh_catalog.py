#!/usr/bin/env python3
"""Check MITRE ATLAS and refresh public security-questions answer sets from vetted catalogs.

    python3 refresh_catalog.py --repo <security-questions checkout> \
        --manifest catalogs/sources.json --report report.json --pr-body pr_body.md

The script is deterministic with respect to the clone, the manifest and the fetched rows:
sampling uses SHA-256 ranks with the manifest sample_seed, never randomness. It checks the
latest MITRE ATLAS release against the pinned schema, verifies each source's live Hugging Face
licence against the allowlist, pulls new rows through the datasets-server /rows API, applies
dedupe, row caps and secret/PII patterns, runs jina-decision-v1 on the candidate rows, and
applies the candidates to the checkout only after the eval gate passes. It then regenerates
generated files and runs the repository's schema/validation gates.

JSON report status values and exit codes:

    no_changes  exit 0   checkout untouched; ATLAS current; no new rows
    candidates  exit 10  checkout has the applied rows and regenerated files; ready for review
    blocked     exit 20  nothing left modified; blocked_reasons names every failure

No network or git mutation happens outside the checkout given by --repo. The script never
commits, pushes, or opens a pull request.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import yaml

DSS = "https://datasets-server.huggingface.co"
HF_API = "https://huggingface.co/api/datasets/"
GITHUB_API = "https://api.github.com"
UA = "jdh-security-questions-refresh"
LICENSE_ALLOWLIST = ["MIT", "Apache-2.0", "CC-BY-4.0", "CC0", "ODC-BY"]
LICENSE_ALIASES = {
    "mit": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "cc-by-4.0": "CC-BY-4.0",
    "cc0": "CC0",
    "cc0-1.0": "CC0",
    "odc-by": "ODC-BY",
}
EXIT_CODES = {"no_changes": 0, "candidates": 10, "blocked": 20}

SECRET_RULES = [
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("jina_api_key", re.compile(r"\bjina_[A-Za-z0-9_-]{16,}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SAFE_EMAIL_DOMAINS = {"example.com", "example.org", "example.net"}


class Blocked(Exception):
    def __init__(self, reason: str, detail: str = "", data: dict | None = None):
        super().__init__(reason if not detail else f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.data = data or {}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(value) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _license_name(raw) -> str:
    if isinstance(raw, list):
        raw = raw[0] if raw else ""
    key = str(raw or "").strip().lower()
    return LICENSE_ALIASES.get(key, str(raw or "").strip())


def _request(url: str, *, headers: dict | None = None, timeout: int = 90, retries: int = 5) -> bytes:
    req_headers = {"User-Agent": UA, **(headers or {})}
    last = None
    for attempt in range(retries):
        request = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", "replace")[:400]
            last = f"HTTP {error.code}: {body}"
            if error.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                wait = 1.5 * (attempt + 1)
                if error.code == 429:
                    retry_after = error.headers.get("Retry-After") if error.headers else None
                    try:
                        wait = float(retry_after) if retry_after else 5.0 * (attempt + 1) ** 2
                    except ValueError:
                        wait = 5.0 * (attempt + 1) ** 2
                    wait = min(max(wait, 1.0), 60.0)
                time.sleep(wait)
                continue
            raise RuntimeError(last) from error
        except (TimeoutError, urllib.error.URLError) as error:
            last = str(error)
            if attempt < retries - 1:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise RuntimeError(last) from error
    raise RuntimeError(last or "request failed")


def _json(url: str, headers: dict | None = None, timeout: int = 90):
    return json.loads(_request(url, headers=headers, timeout=timeout).decode("utf-8"))


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], text=True, capture_output=True)


def _run(cmd: list[str], cwd: Path, timeout: int = 180) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, cwd=str(cwd), text=True, capture_output=True, timeout=timeout)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _rollback(repo: Path) -> None:
    _git(repo, "restore", "--source=HEAD", "--", ".")
    _git(repo, "clean", "-fdq")


def _status_clean(repo: Path) -> bool:
    return _git(repo, "status", "--porcelain").stdout.strip() == ""


# ---- ATLAS -------------------------------------------------------------------------------

def check_atlas(repo: Path, atlas_cfg: dict) -> dict:
    schema_rel = str(atlas_cfg.get("schema_path") or "")
    atlas_repo = str(atlas_cfg.get("repo") or "mitre-atlas/atlas-data")
    schema_path = repo / schema_rel
    if not schema_rel or not schema_path.is_file():
        raise Blocked("atlas_schema_missing", f"{schema_rel} not found in checkout")
    try:
        schema = json.loads(schema_path.read_text())
    except Exception as error:  # noqa: BLE001
        raise Blocked("atlas_schema_unreadable", str(error)) from error
    pinned_release = str(schema.get("release") or "").lstrip("v")
    pinned_format = str(schema.get("format_version") or "")
    pinned_tech = schema.get("techniques") or {}
    if not pinned_release or not isinstance(pinned_tech, dict) or not pinned_tech:
        raise Blocked("atlas_schema_invalid", f"{schema_rel} has no release or techniques")

    headers = {}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        release = _json(f"{GITHUB_API}/repos/{atlas_repo}/releases/latest", headers=headers, timeout=45)
    except Exception as error:  # noqa: BLE001
        raise Blocked("atlas_check_failed", str(error)[:300]) from error

    latest_tag = str(release.get("tag_name") or "")
    latest_release = latest_tag.lstrip("v")
    assets = release.get("assets") or []
    preferred = f"ATLAS-{latest_release}.yaml"
    asset = next((a for a in assets if a.get("name") == preferred), None)
    if asset is None:
        asset = next((a for a in assets if str(a.get("name", "")).startswith("ATLAS-")
                      and str(a.get("name", "")).endswith(".yaml")), None)
    info = {
        "repo": atlas_repo,
        "schema_path": schema_rel,
        "pinned_release": pinned_release,
        "pinned_format_version": pinned_format,
        "pinned_techniques": len(pinned_tech),
        "latest_release": latest_release,
        "latest_tag": latest_tag,
        "latest_published_at": release.get("published_at"),
        "latest_asset": asset.get("name") if asset else None,
        "latest_asset_url": asset.get("browser_download_url") if asset else None,
    }
    if asset is None or not asset.get("browser_download_url"):
        raise Blocked("atlas_asset_missing", f"no ATLAS-*.yaml asset in {latest_tag}", data=info)
    try:
        doc = yaml.safe_load(_request(asset["browser_download_url"], timeout=90))
    except Exception as error:  # noqa: BLE001
        raise Blocked("atlas_asset_unreadable", str(error)[:300], data=info) from error
    latest_format = str(doc.get("format-version") or "") if isinstance(doc, dict) else ""
    tech = doc.get("techniques") if isinstance(doc, dict) else None
    if not isinstance(tech, dict) or not tech:
        raise Blocked("atlas_asset_invalid", "techniques mapping missing in release asset", data=info)
    missing = sorted(set(pinned_tech) - set(tech))
    extra = sorted(set(tech) - set(pinned_tech))
    renamed = []
    for tid in sorted(set(pinned_tech) & set(tech)):
        old_name = (pinned_tech[tid] or {}).get("name") if isinstance(pinned_tech[tid], dict) else None
        new_name = (tech[tid] or {}).get("name") if isinstance(tech[tid], dict) else None
        if old_name and new_name and old_name != new_name:
            renamed.append({"id": tid, "pinned": old_name, "latest": new_name})
    referenced = {
        technique
        for question in load_questions(repo).values()
        for technique in (question.get("atlas") or [])
    }
    breaking = sorted(referenced & set(missing))
    info.update({
        "latest_format_version": latest_format,
        "latest_techniques": len(tech),
        "techniques_added": extra,
        "techniques_removed": missing,
        "techniques_renamed": renamed,
        "referenced_ids_removed": breaking,
    })
    if latest_format and latest_format != pinned_format:
        info["status"] = "mismatch"
        raise Blocked("atlas_format_mismatch", f"pinned {pinned_format}, latest {latest_format}", data=info)
    if breaking:
        info["status"] = "breaking"
        raise Blocked("atlas_referenced_ids_removed",
                      f"pinned {pinned_release} schema references removed IDs: {', '.join(breaking)}",
                      data=info)
    if latest_release == pinned_release:
        if missing or extra or renamed:
            info["status"] = "mismatch"
            raise Blocked("atlas_schema_mismatch",
                          f"+{len(extra)} -{len(missing)} renamed={len(renamed)}", data=info)
        info["status"] = "current"
    else:
        info["status"] = "update_available"
    return info


# ---- repository inputs --------------------------------------------------------------------

def load_questions(repo: Path) -> dict[str, dict]:
    questions: dict[str, dict] = {}
    for path in sorted((repo / "questions").glob("*/*.yaml")):
        question = yaml.safe_load(path.read_text())
        if isinstance(question, dict) and isinstance(question.get("id"), str):
            questions[question["id"]] = question
    if not questions:
        raise Blocked("repo_no_questions", "no questions/*/*.yaml found")
    return questions


def criteria_keys(question: dict) -> set[str]:
    kind = question.get("type")
    if kind == "noul":
        return {"true", "false"}
    if kind == "choice":
        return {str(key) for key in (question.get("criteria") or {})}
    return {str(index) for index in range(len(question.get("criteria") or []))}


def load_answersets(repo: Path) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, int]]:
    hashes: dict[str, set[str]] = {}
    source_keys: dict[str, set[str]] = {}
    max_ids: dict[str, int] = {}
    for path in sorted((repo / "answersets").glob("*.jsonl")):
        qid = path.stem
        hashes.setdefault(qid, set())
        source_keys.setdefault(qid, set())
        max_ids[qid] = 0
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            state = row.get("state")
            if state is not None:
                hashes[qid].add(_sha256(_canonical(state)))
            source = row.get("source") or {}
            if isinstance(source, dict):
                key = "|".join(str(source.get(field, "")) for field in ("dataset", "config", "split", "id"))
                source_keys[qid].add(key)
            text_id = str(row.get("id") or "")
            match = re.match(rf"^{re.escape(qid)}-(\d+)$", text_id)
            if match:
                max_ids[qid] = max(max_ids[qid], int(match.group(1)))
    return hashes, source_keys, max_ids


def load_manifest(path: Path) -> dict:
    try:
        manifest = json.loads(path.read_text())
    except Exception as error:  # noqa: BLE001
        raise Blocked("manifest_unreadable", str(error)) from error
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise Blocked("manifest_invalid", "schema_version must be 1")
    allowed = set(manifest.get("license_allowlist") or LICENSE_ALLOWLIST)
    if not allowed.issubset(set(LICENSE_ALLOWLIST)):
        raise Blocked("manifest_invalid", "license_allowlist exceeds the fixed allowlist")
    if not isinstance(manifest.get("sources"), list) or not manifest["sources"]:
        raise Blocked("manifest_invalid", "sources must be a non-empty list")
    if not str(manifest.get("sample_seed") or "").strip():
        raise Blocked("manifest_invalid", "sample_seed is required")
    return manifest


def validate_mappings(manifest: dict, questions: dict[str, dict]) -> None:
    allowed = set(manifest.get("license_allowlist") or LICENSE_ALLOWLIST)
    for source in manifest["sources"]:
        sid = source.get("id")
        required = ["id", "dataset", "config", "split", "url", "license"]
        if not source.get("id_from_state"):
            required.append("id_field")
        for field in required:
            if not str(source.get(field) or "").strip():
                raise Blocked("manifest_invalid", f"source {sid!r} missing {field}")
        lic = _license_name(source["license"])
        if lic not in allowed:
            raise Blocked("manifest_license_not_allowed", f"{sid}: {source['license']}")
        expected_url = f"https://huggingface.co/datasets/{source['dataset']}"
        if str(source["url"]).rstrip("/") != expected_url:
            raise Blocked("manifest_invalid", f"{sid}: url must equal {expected_url}")
        mappings = source.get("mappings")
        if not isinstance(mappings, list) or not mappings:
            raise Blocked("manifest_invalid", f"{sid}: mappings must be non-empty")
        for mapping in mappings:
            qid = mapping.get("question")
            question = questions.get(qid)
            if question is None:
                raise Blocked("manifest_mapping_invalid", f"{sid}: unknown question {qid!r}")
            spec = mapping.get("state") or {}
            fmt = question.get("state_format") or {}
            if spec.get("kind") != fmt.get("kind"):
                raise Blocked("manifest_mapping_invalid",
                              f"{sid}/{qid}: state kind {spec.get('kind')!r} != {fmt.get('kind')!r}")
            if fmt.get("kind") == "object" and list(spec.get("fields") or []) != list(fmt.get("fields") or []):
                raise Blocked("manifest_mapping_invalid",
                              f"{sid}/{qid}: state fields do not match state_format.fields")
            field_map = spec.get("field_map") or {}
            if fmt.get("kind") == "object" and not set(field_map).issubset(set(fmt.get("fields") or [])):
                raise Blocked("manifest_mapping_invalid",
                              f"{sid}/{qid}: state field_map names a field not in state_format.fields")
            if not mapping.get("answer_map"):
                raise Blocked("manifest_mapping_invalid", f"{sid}/{qid}: answer_map is required")
            if not str(mapping.get("answer_field") or "").strip():
                raise Blocked("manifest_mapping_invalid", f"{sid}/{qid}: answer_field is required")
        fetch = source.get("fetch") or {}
        if fetch and (fetch.get("mode") != "filter" or not fetch.get("field") or not fetch.get("values")):
            raise Blocked("manifest_invalid", f"{sid}: fetch must be {{mode: filter, field, values}}")


# ---- sources ------------------------------------------------------------------------------

def check_source(source: dict, allowed: set[str] | None = None) -> dict:
    sid = source["id"]
    allowed = allowed or set(LICENSE_ALLOWLIST)
    dataset = source["dataset"]
    url = f"{HF_API}{urllib.parse.quote(dataset, safe='/')}"
    try:
        meta = _json(url, timeout=45)
    except Exception as error:  # noqa: BLE001
        raise Blocked("source_metadata_failed", f"{sid}: {str(error)[:220]}") from error
    if meta.get("gated") or meta.get("private"):
        raise Blocked("source_gated_or_private", f"{sid}: gated={meta.get('gated')} private={meta.get('private')}")
    card_license = (meta.get("cardData") or {}).get("license")
    live_license = _license_name(card_license)
    if not live_license:
        tags = [str(tag) for tag in (meta.get("tags") or []) if str(tag).startswith("license:")]
        live_license = _license_name(tags[0].split(":", 1)[1]) if tags else ""
    pinned_license = _license_name(source["license"])
    if live_license not in allowed:
        raise Blocked("source_license_not_allowed", f"{sid}: live license {live_license!r}")
    if live_license != pinned_license:
        raise Blocked("source_license_mismatch", f"{sid}: manifest {pinned_license!r}, live {live_license!r}")

    try:
        splits = _json(f"{DSS}/splits?dataset={urllib.parse.quote(dataset, safe='')}", timeout=45)
    except Exception as error:  # noqa: BLE001
        raise Blocked("source_splits_failed", f"{sid}: {str(error)[:220]}") from error
    available = {(item.get("config"), item.get("split")) for item in splits.get("splits") or []}
    if (source["config"], source["split"]) not in available:
        raise Blocked("source_split_missing", f"{sid}: {source['config']}/{source['split']} not in {sorted(available)}")
    return {
        "id": sid,
        "dataset": dataset,
        "config": source["config"],
        "split": source["split"],
        "url": source["url"],
        "license": pinned_license,
        "license_live": live_license,
        "license_verified": True,
        "dataset_sha": meta.get("sha"),
        "dataset_last_modified": meta.get("lastModified"),
    }


def _paged_rows(url_base: str, max_scan: int, source_id: str, where: str | None = None) -> tuple[list[dict], int]:
    rows: list[dict] = []
    total = 0
    offset = 0
    page_size = 100
    while len(rows) < max_scan:
        length = min(page_size, max_scan - len(rows))
        where_part = f"&where={urllib.parse.quote(where)}" if where else ""
        url = f"{url_base}{where_part}&offset={offset}&length={length}"
        try:
            page = _json(url, timeout=90)
        except Exception as error:  # noqa: BLE001
            raise Blocked("source_fetch_failed", f"{source_id} offset={offset}: {str(error)[:240]}") from error
        batch = page.get("rows") or []
        total = int(page.get("num_rows_total") or 0)
        if not batch:
            break
        for item in batch:
            row = dict(item.get("row") or {})
            row["_row_idx"] = item.get("row_idx")
            rows.append(row)
        offset += len(batch)
        if offset >= total:
            break
        time.sleep(0.35)
    return rows, total


def fetch_rows(source: dict, max_scan: int) -> tuple[list[dict], int, bool]:
    dataset = source["dataset"]
    config = source["config"]
    split = source["split"]
    base = (
        f"{DSS}/{{}}?dataset={urllib.parse.quote(dataset, safe='')}"
        f"&config={urllib.parse.quote(config, safe='')}&split={urllib.parse.quote(split, safe='')}"
    )
    fetch = source.get("fetch") or {}
    if fetch.get("mode") == "filter":
        field = str(fetch.get("field") or "")
        values = [str(value) for value in (fetch.get("values") or [])]
        if not field or not values:
            raise Blocked("manifest_invalid", f"{source['id']}: fetch.filter needs field and values")
        per_value = max(1, max_scan // len(values))
        rows: list[dict] = []
        total = 0
        for value in values:
            escaped = value.replace("'", "''")
            where = f'"{field}"=\'{escaped}\''
            part, part_total = _paged_rows(base.format("filter"), per_value, source["id"], where)
            rows.extend(part)
            total += part_total
        return rows, total, total > len(rows)
    rows, total = _paged_rows(base.format("rows"), max_scan, source["id"])
    return rows, total, total > len(rows)


def pii_hits(text: str) -> list[str]:
    hits = [name for name, pattern in SECRET_RULES if pattern.search(text)]
    for match in EMAIL_RE.finditer(text):
        address = match.group(0)
        local, _, domain = address.rpartition("@")
        if domain.lower() in SAFE_EMAIL_DOMAINS:
            continue
        if local.lower() == "git" and domain.lower() in {"github.com", "gitlab.com", "bitbucket.org"}:
            continue
        hits.append("email_address")
        break
    return sorted(set(hits))


def _field_matches(row: dict, filters: dict | None) -> bool:
    for field, allowed in (filters or {}).items():
        allowed_set = {str(item) for item in (allowed if isinstance(allowed, list) else [allowed])}
        if str(row.get(field)) not in allowed_set:
            return False
    return True


def build_candidates(manifest: dict, questions: dict[str, dict], repo: Path,
                     existing_hashes: dict, existing_sources: dict) -> tuple[list[dict], dict, dict, list[dict]]:
    caps = manifest.get("caps") or {}
    max_total = int(caps.get("max_new_rows_total", 24))
    max_q = int(caps.get("max_new_rows_per_question", 4))
    max_qa = int(caps.get("max_new_rows_per_question_answer", 2))
    max_scan = int(caps.get("max_scan_rows_per_source", 1000))
    max_state = int(caps.get("max_state_chars", 6000))
    max_object = int(caps.get("max_object_chars", 8000))
    seed = str(manifest["sample_seed"])
    seen_keys: set[tuple[str, str]] = set()
    seen_hashes: set[tuple[str, str]] = set()
    eligible: list[dict] = []
    rejected: dict[str, object] = {"counts": {}, "by_question": {}}
    source_reports: list[dict] = []

    def reject(reason: str, qid: str | None = None) -> None:
        counts = rejected["counts"]
        counts[reason] = counts.get(reason, 0) + 1
        if qid:
            by_q = rejected["by_question"].setdefault(qid, {})
            by_q[reason] = by_q.get(reason, 0) + 1

    allowed = set(manifest.get("license_allowlist") or LICENSE_ALLOWLIST)
    for source in manifest["sources"]:
        report = check_source(source, allowed)
        source_scan = int(source.get("max_scan_rows") or max_scan)
        source_max_state = int(source.get("max_state_chars") or max_state)
        rows, total, truncated = fetch_rows(source, source_scan)
        report.update({"scanned_rows": len(rows), "total_rows": total, "truncated": truncated})
        source_reports.append(report)
        for mapping in source["mappings"]:
            qid = mapping["question"]
            question = questions[qid]
            keys = criteria_keys(question)
            spec = mapping["state"]
            answer_field = mapping["answer_field"]
            answer_map = {str(k): str(v) for k, v in mapping["answer_map"].items()}
            answer_filters = mapping.get("answer_filters") or {}
            derivation_fields = mapping.get("derivation_fields") or []
            for row in rows:
                if not _field_matches(row, mapping.get("filters")):
                    reject("filtered_out", qid)
                    continue
                raw_answer = row.get(answer_field)
                answer = answer_map.get(str(raw_answer))
                if answer is None:
                    reject("unmapped_answer", qid)
                    continue
                if answer not in keys:
                    reject("answer_not_in_criteria", qid)
                    continue
                if not _field_matches(row, answer_filters.get(answer)):
                    reject("filtered_out", qid)
                    continue
                if spec.get("kind") == "text":
                    state = row.get(spec.get("field"))
                    if not isinstance(state, str) or not state.strip():
                        reject("invalid_state", qid)
                        continue
                    if len(state) > source_max_state:
                        reject("state_too_long", qid)
                        continue
                else:
                    fields = list(spec.get("fields") or [])
                    field_map = spec.get("field_map") or {}
                    state = {field: row.get(field_map.get(field, field)) for field in fields}
                    if any(value is None or (isinstance(value, str) and not value.strip()) for value in state.values()):
                        reject("missing_field", qid)
                        continue
                    if len(_canonical(state)) > max_object:
                        reject("state_too_long", qid)
                        continue
                hits = pii_hits(_canonical(state))
                if hits:
                    reject("secrets_pii:" + ",".join(hits), qid)
                    continue
                state_hash = _sha256(_canonical(state))
                if source.get("id_from_state"):
                    source_id = str(source.get("id_prefix") or "") + state_hash[:16]
                else:
                    source_id = row.get(source["id_field"])
                    if source_id is None or str(source_id).strip() == "":
                        reject("missing_source_id", qid)
                        continue
                    source_id = str(source_id)
                dedupe_key = f"{source['dataset']}|{source['config']}|{source['split']}|{source_id}"
                if dedupe_key in existing_sources.get(qid, set()) or (qid, dedupe_key) in seen_keys:
                    reject("duplicate_source_id", qid)
                    continue
                if state_hash in existing_hashes.get(qid, set()) or (qid, state_hash) in seen_hashes:
                    reject("duplicate_state_hash", qid)
                    continue
                seen_keys.add((qid, dedupe_key))
                seen_hashes.add((qid, state_hash))
                source_obj = {
                    "dataset": source["dataset"],
                    "config": source["config"],
                    "split": source["split"],
                    "id": source_id,
                    "url": source["url"],
                    "license": _license_name(source["license"]),
                }
                derivation = "; ".join(
                    f"{field}={json.dumps(row.get(field), ensure_ascii=False) if isinstance(row.get(field), (list, dict)) else row.get(field)}"
                    for field in derivation_fields if row.get(field) is not None
                )
                if derivation:
                    source_obj["derivation"] = derivation
                rank = _sha256(f"{seed}|{source_id}|{state_hash}|{qid}")
                eligible.append({
                    "question": qid,
                    "answer": answer,
                    "state": state,
                    "state_sha256": state_hash,
                    "source": source_obj,
                    "source_id": source_id,
                    "rank": rank,
                    "source_report_id": source["id"],
                })

    # Deterministic balanced selection: per question, alternate answers up to the per-question
    # and per-answer caps; then fill the global cap round-robin across questions, giving questions
    # with fewer existing rows first turn so every source question rotates through the schedule.
    selected: list[dict] = []
    by_q: dict[str, dict[str, list[dict]]] = {}
    for item in eligible:
        by_q.setdefault(item["question"], {}).setdefault(item["answer"], []).append(item)
    chosen_questions: list[tuple[str, list[dict]]] = []
    ordered_qids = sorted(by_q, key=lambda qid: (len(existing_hashes.get(qid, set())), qid))
    for qid in ordered_qids:
        answer_groups = by_q[qid]
        for answer in answer_groups:
            answer_groups[answer].sort(key=lambda item: (item["rank"], item["source_id"]))
        picked: list[dict] = []
        counts = {answer: 0 for answer in answer_groups}
        while len(picked) < max_q:
            progressed = False
            for answer in sorted(answer_groups):
                if len(picked) >= max_q:
                    break
                if counts[answer] >= max_qa:
                    continue
                index = counts[answer]
                if index < len(answer_groups[answer]):
                    picked.append(answer_groups[answer][index])
                    counts[answer] += 1
                    progressed = True
            if not progressed:
                break
        chosen_questions.append((qid, picked))
    round_index = 0
    while len(selected) < max_total:
        progressed = False
        for _, picked in chosen_questions:
            if len(selected) >= max_total:
                break
            if round_index < len(picked):
                selected.append(picked[round_index])
                progressed = True
        round_index += 1
        if not progressed:
            break
    # Keep rows in stable question, rank order for id assignment.
    selected.sort(key=lambda item: (item["question"], item["rank"], item["source_id"]))
    rejected["caps"] = {
        "eligible_rows": len(eligible),
        "selected_rows": len(selected),
        "dropped_by_caps": len(eligible) - len(selected),
    }
    return selected, rejected, {"sources": source_reports}, []


# ---- jina-decision-v1 ---------------------------------------------------------------------

def api_key() -> str:
    key = os.environ.get("JINA_API_KEY")
    if key:
        return key
    for candidate in (Path.home() / ".zshenv", Path.home() / ".mcporter" / "mcporter.json"):
        if candidate.exists():
            try:
                match = re.search(r"jina_[A-Za-z0-9_-]{20,}", candidate.read_text())
            except OSError:
                match = None
            if match:
                return match.group(0)
    raise Blocked("eval_key_missing", "no JINA_API_KEY and no key in ~/.zshenv or ~/.mcporter/mcporter.json")


def _decision(api_key_value: str, endpoint: str, model: str, question: dict, state) -> tuple[dict, dict]:
    qid = question["id"]
    payload = {
        "model": model,
        "state": state,
        "questions": {
            qid: {
                "type": question["type"],
                "instructions": question["instructions"],
                "criteria": question["criteria"],
            }
        },
    }
    data = json.dumps(payload).encode("utf-8")
    last = None
    for attempt in range(5):
        request = urllib.request.Request(
            endpoint, data=data, method="POST",
            headers={"Authorization": f"Bearer {api_key_value}", "Content-Type": "application/json", "User-Agent": UA},
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                body = json.loads(response.read())
            return body["answers"][qid], (body.get("usage") or {})
        except urllib.error.HTTPError as error:
            last = f"HTTP {error.code}: {error.read().decode('utf-8', 'replace')[:200]}"
            if error.code in (429, 500, 502, 503, 504) and attempt < 4:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise RuntimeError(last) from error
        except (TimeoutError, urllib.error.URLError, KeyError) as error:
            last = str(error)
            if attempt < 4:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise RuntimeError(last) from error
    raise RuntimeError(last or "decision failed")


def _noul_metrics(rows: list[tuple[str, float]], trigger_min: float, clear_max: float) -> dict:
    pairs = [(answer == "true", probability) for answer, probability in rows]
    correct = sum((probability >= 0.5) == expected for expected, probability in pairs)
    abstained = sum(clear_max < probability < trigger_min for _, probability in pairs)
    decided = [(expected, probability) for expected, probability in pairs if not clear_max < probability < trigger_min]
    decided_correct = sum((probability >= 0.5) == expected for expected, probability in decided)
    positives = [p for e, p in pairs if e]
    negatives = [p for e, p in pairs if not e]
    auc = None
    if positives and negatives:
        wins = sum(1.0 if p > n else 0.5 if p == n else 0.0 for p in positives for n in negatives)
        auc = wins / (len(positives) * len(negatives))
    return {
        "type": "noul",
        "rows": len(pairs),
        "accuracy": round(correct / len(pairs), 4) if pairs else None,
        "decided_accuracy": round(decided_correct / len(decided), 4) if decided else None,
        "abstain_rate": round(abstained / len(pairs), 4) if pairs else None,
        "roc_auc": round(auc, 4) if auc is not None else None,
    }


def _choice_metrics(rows: list[tuple[str, str, float]], min_confidence: float) -> dict:
    correct = sum(expected == predicted for expected, predicted, _ in rows)
    abstained = sum(confidence < min_confidence for _, _, confidence in rows)
    return {
        "type": "choice",
        "rows": len(rows),
        "accuracy": round(correct / len(rows), 4) if rows else None,
        "abstain_rate": round(abstained / len(rows), 4) if rows else None,
        "mean_confidence": round(sum(c for _, _, c in rows) / len(rows), 4) if rows else None,
    }


def _score_metrics(rows: list[tuple[int, float, str]]) -> dict:
    mae = sum(abs(expected - predicted) for expected, predicted, _ in rows) / len(rows) if rows else None
    within_one = sum(abs(expected - predicted) <= 1 for expected, predicted, _ in rows) / len(rows) if rows else None
    argmax_correct = sum(int(argmax) == expected for expected, _, argmax in rows) / len(rows) if rows else None
    return {
        "type": "score",
        "rows": len(rows),
        "mae": round(mae, 4) if mae is not None else None,
        "within_one": round(within_one, 4) if within_one is not None else None,
        "argmax_accuracy": round(argmax_correct, 4) if argmax_correct is not None else None,
    }


def evaluate_candidates(candidates: list[dict], questions: dict[str, dict],
                        key: str, eval_cfg: dict) -> tuple[list[dict], dict, dict]:
    model = str(eval_cfg["model"])
    endpoint = str(eval_cfg["endpoint"])
    workers = int(eval_cfg.get("workers", 4))

    def run(indexed):
        index, candidate = indexed
        question = questions[candidate["question"]]
        response, usage = _decision(key, endpoint, model, question, candidate["state"])
        return index, response, usage

    try:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            responses = {index: (response, usage) for index, response, usage in pool.map(run, list(enumerate(candidates)))}
    except Exception as error:  # noqa: BLE001
        raise Blocked("eval_api_failed", str(error)[:300]) from error

    grouped: dict[str, list] = {}
    usage_total = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
    abstained_total = 0
    for index, candidate in enumerate(candidates):
        question = questions[candidate["question"]]
        qid = question["id"]
        kind = question["type"]
        thresholds = question.get("thresholds") or {}
        response, usage = responses[index]
        for field in usage_total:
            if isinstance(usage.get(field), (int, float)):
                usage_total[field] += int(usage[field])
        if kind == "noul":
            probability = float(response["noul"])
            correct = (probability >= 0.5) == (candidate["answer"] == "true")
            abstained = float(thresholds["clear_max"]) < probability < float(thresholds["trigger_min"])
            evaluation = {"type": "noul", "noul": probability, "correct": correct, "abstained": abstained}
            grouped.setdefault(qid, []).append((candidate["answer"], probability))
        elif kind == "choice":
            choice = str(response.get("choice"))
            confidence = float(response.get("confidence", 0.0))
            correct = choice == candidate["answer"]
            abstained = confidence < float(thresholds["min_confidence"])
            evaluation = {"type": "choice", "choice": choice, "confidence": confidence, "correct": correct, "abstained": abstained}
            grouped.setdefault(qid, []).append((candidate["answer"], choice, confidence))
        else:
            probabilities = response.get("probabilities") or {}
            argmax = max(probabilities, key=lambda option: probabilities[option]) if probabilities else "0"
            score_value = float(response.get("score", 0.0))
            expected_int = int(candidate["answer"])
            correct = int(argmax) == expected_int
            abstained = False
            evaluation = {"type": "score", "score": score_value, "argmax": argmax, "correct": correct, "abstained": abstained}
            grouped.setdefault(qid, []).append((expected_int, score_value, argmax))
        abstained_total += int(abstained)
        candidate["evaluation"] = evaluation
    metrics: dict[str, dict] = {}
    for qid, rows in sorted(grouped.items()):
        question = questions[qid]
        kind = question["type"]
        thresholds = question.get("thresholds") or {}
        if kind == "noul":
            metrics[qid] = _noul_metrics(rows, float(thresholds["trigger_min"]), float(thresholds["clear_max"]))
        elif kind == "choice":
            metrics[qid] = _choice_metrics(rows, float(thresholds["min_confidence"]))
        else:
            metrics[qid] = _score_metrics(rows)
    correct_total = sum(1 for candidate in candidates if candidate["evaluation"]["correct"])
    overall_accuracy = round(correct_total / len(candidates), 4) if candidates else None
    overall_abstain = round(abstained_total / len(candidates), 4) if candidates else None
    overall = {
        "rows": len(candidates),
        "accuracy": overall_accuracy,
        "abstain_rate": overall_abstain,
        "usage": usage_total,
    }
    return candidates, metrics, overall


def question_gate_failures(qid: str, metric: dict, thresholds: dict) -> list[str]:
    min_rows = int(thresholds.get("min_rows_per_question_gate", 4))
    if int(metric.get("rows") or 0) < min_rows:
        return []
    failures: list[str] = []
    min_accuracy = float(thresholds["min_accuracy"])
    max_abstain = float(thresholds["max_abstain_rate"])
    min_auc = float(thresholds["min_roc_auc"])
    kind = metric["type"]
    acc_key = "within_one" if kind == "score" else "accuracy"
    accuracy = metric.get(acc_key)
    if accuracy is None or accuracy < min_accuracy:
        failures.append(f"{qid}: {acc_key}={accuracy} < {min_accuracy}")
    if kind in ("noul", "choice"):
        abstain = metric.get("abstain_rate")
        if abstain is not None and abstain > max_abstain:
            failures.append(f"{qid}: abstain_rate={abstain} > {max_abstain}")
    if kind == "noul" and metric.get("roc_auc") is not None and metric["roc_auc"] < min_auc:
        failures.append(f"{qid}: roc_auc={metric['roc_auc']} < {min_auc}")
    return failures


def candidate_gate(metrics: dict[str, dict], overall: dict, thresholds: dict) -> list[str]:
    failures: list[str] = []
    for qid, metric in sorted(metrics.items()):
        failures.extend(question_gate_failures(qid, metric, thresholds))
    min_accuracy = float(thresholds["min_accuracy"])
    max_abstain = float(thresholds["max_abstain_rate"])
    overall_acc = overall.get("accuracy")
    if overall_acc is None or overall_acc < min_accuracy:
        failures.append(f"overall: accuracy={overall_acc} < {min_accuracy}")
    overall_abstain = overall.get("abstain_rate")
    if overall_abstain is not None and overall_abstain > max_abstain:
        failures.append(f"overall: abstain_rate={overall_abstain} > {max_abstain}")
    return failures


# ---- apply, validate, report --------------------------------------------------------------

def read_counts(repo: Path) -> dict:
    path = repo / "index.json"
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text()).get("counts") or {}
    except Exception:  # noqa: BLE001
        return {}


def apply_candidates(repo: Path, candidates: list[dict], max_ids: dict[str, int]) -> dict[str, int]:
    by_q: dict[str, list[dict]] = {}
    for candidate in candidates:
        by_q.setdefault(candidate["question"], []).append(candidate)
    added: dict[str, int] = {}
    for qid, items in sorted(by_q.items()):
        path = repo / "answersets" / f"{qid}.jsonl"
        existing_text = path.read_text() if path.is_file() else ""
        lines = [line for line in existing_text.splitlines() if line.strip()]
        next_id = max_ids.get(qid, 0) + 1
        for item in items:
            row_id = f"{qid}-{next_id:03d}"
            next_id += 1
            row = {
                "id": row_id,
                "question": qid,
                "state": item["state"],
                "answer": item["answer"],
                "split": "eval",
                "license": item["source"]["license"],
                "source": item["source"],
            }
            lines.append(json.dumps(row, ensure_ascii=False))
            item["id"] = row_id
        path.write_text("\n".join(lines) + "\n")
        added[qid] = len(items)
    return added


def baseline_delta(repo: Path, metrics: dict[str, dict], candidates: list[dict],
                   counts_before: dict, counts_after: dict) -> dict:
    baseline_path = repo / "baselines" / "jina-decision-v1.json"
    baseline = {}
    if baseline_path.is_file():
        try:
            baseline = json.loads(baseline_path.read_text())
        except Exception:  # noqa: BLE001
            baseline = {}
    by_q = {}
    for qid, metric in sorted(metrics.items()):
        entry = ((baseline.get("questions") or {}).get(qid) or {}).get("answerset") or {}
        kind = metric["type"]
        metric_key = "within_one" if kind == "score" else "accuracy"
        candidate_value = metric.get(metric_key)
        before_value = entry.get(metric_key)
        by_q[qid] = {
            "candidate_rows": metric.get("rows"),
            "candidate_metric": metric_key,
            "candidate_value": candidate_value,
            "baseline_rows": entry.get("rows"),
            "baseline_value": before_value,
            "delta": (round(candidate_value - before_value, 4)
                      if isinstance(candidate_value, (int, float)) and isinstance(before_value, (int, float))
                      else None),
        }
    keys = ("packs", "questions", "answersets", "answerset_rows")
    delta_counts = {}
    for key in keys:
        before = counts_before.get(key)
        after = counts_after.get(key)
        delta_counts[key] = (after - before) if isinstance(before, int) and isinstance(after, int) else None
    return {
        "counts": {"before": {k: counts_before.get(k) for k in keys},
                   "after": {k: counts_after.get(k) for k in keys},
                   "delta": delta_counts},
        "by_question": by_q,
    }


def render_pr_body(report: dict) -> str:
    min_rows = int(report["thresholds"].get("min_rows_per_question_gate", 4))
    lines = [
        "## Summary",
        "",
        f"Adds {len(report['candidates'])} labelled answer-set rows from vetted open catalogs for {len(report['metrics']['by_question'])} questions. Generated files (`index.json`, packs, `ATTRIBUTIONS.md`, `BASELINES.md`, skill catalogue) were rebuilt with `scripts/build.py`.",
        "",
        "## Metrics delta",
        "",
        f"`{report['thresholds']['model']}` on {report['metrics']['overall']['rows']} candidate rows, {report['generated_at'][:10]}; overall gates min_accuracy={report['thresholds']['min_accuracy']}, max_abstain_rate={report['thresholds']['max_abstain_rate']}; per-question gates apply when a question has at least {min_rows} candidate rows (min_accuracy, max_abstain_rate, min_roc_auc={report['thresholds']['min_roc_auc']}). Candidate metrics are measured on the new rows only; the baseline is the recorded `baselines/jina-decision-v1.json` value for that question before this change.",
        "",
        "| Question | Rows added | Candidate metric | Baseline rows / value | Delta | Abstain | ROC AUC | Question gate |",
        "| --- | ---: | --- | --- | ---: | ---: | ---: | --- |",
    ]
    delta_by_q = report["baseline_delta"]["by_question"]
    for qid, metric in sorted(report["metrics"]["by_question"].items()):
        kind = metric["type"]
        metric_key = "within_one" if kind == "score" else "accuracy"
        value = metric.get(metric_key)
        delta = delta_by_q.get(qid, {})
        base_val = delta.get("baseline_value")
        base_rows = delta.get("baseline_rows")
        d = delta.get("delta")
        abstain = metric.get("abstain_rate")
        auc = metric.get("roc_auc")
        delta_text = f"{d:+.4f}" if isinstance(d, (int, float)) else "-"
        if int(metric.get("rows") or 0) < min_rows:
            gate = f"not gated (<{min_rows} rows)"
        else:
            gate = "pass" if not question_gate_failures(qid, metric, report["thresholds"]) else "fail"
        lines.append(
            f"| `{qid}` | {metric.get('rows')} | {metric_key} {value} | {base_rows if base_rows is not None else '-'} / {base_val if base_val is not None else '-'} | "
            f"{delta_text} | {abstain if abstain is not None else '-'} | {auc if auc is not None else '-'} | {gate} |"
        )
    counts = report["baseline_delta"]["counts"]
    lines += [
        "",
        f"Overall candidate accuracy: {report['metrics']['overall']['accuracy']}, abstain rate: {report['metrics']['overall'].get('abstain_rate')} ({report['metrics']['overall']['rows']} rows).",
        "",
        "| Count | Before | After | Delta |",
        "| --- | ---: | ---: | ---: |",
    ]
    for key in ("packs", "questions", "answersets", "answerset_rows"):
        lines.append(f"| {key} | {counts['before'].get(key)} | {counts['after'].get(key)} | {counts['delta'].get(key)} |")
    lines += [
        "",
        "## Sources",
        "",
        "| Source | Dataset | License | Config/split | Scanned rows | Dataset sha |",
        "| --- | --- | --- | --- | ---: | --- |",
    ]
    for source in report["sources"]:
        lines.append(
            f"| `{source['id']}` | `{source['dataset']}` | {source['license']} | {source['config']}/{source['split']} | "
            f"{source['scanned_rows']} | `{(source.get('dataset_sha') or '')[:12]}` |"
        )
    lines += [
        "",
        "## Deterministic checks",
        "",
        f"- License allowlist: {', '.join(report['license_allowlist'])}; live Hugging Face licence matched the manifest for every source, and none is gated or private.",
        "- Dedupe: exact canonical-state SHA-256 and source id per question; candidates that matched existing rows or each other were skipped.",
        f"- Caps: total {report['caps']['max_new_rows_total']}, per question {report['caps']['max_new_rows_per_question']}, per question/answer {report['caps']['max_new_rows_per_question_answer']}; selected {len(report['candidates'])} rows.",
        "- Secrets/PII: credential-pattern and email scan ran on every candidate state before selection; hits were dropped and counted in the report.",
        (f"- MITRE ATLAS: pinned {report['atlas']['pinned_release']} matches latest release {report['atlas']['latest_release']} ({report['atlas'].get('latest_techniques')} technique IDs, asset `{report['atlas']['latest_asset']}`)." if report['atlas'].get('status') == 'current' else f"- MITRE ATLAS: pinned {report['atlas']['pinned_release']}, latest release {report['atlas']['latest_release']} is available (+{len(report['atlas'].get('techniques_added') or [])} -{len(report['atlas'].get('techniques_removed') or [])} renamed {len(report['atlas'].get('techniques_renamed') or [])}); referenced IDs intact, schema remains pinned until a reviewed version bump."),
        f"- Schema/validation gate: `scripts/build.py --check` and `scripts/validate.py` exited 0 after regeneration (`{report['validation'].get('validate_output', '')}`).",
        f"- Evaluation gate: overall accuracy and abstain rate passed; per-question gates ran only for questions with at least {min_rows} rows and all applicable gates passed; overall accuracy {report['metrics']['overall']['accuracy']}.",
        "",
        "## Provenance",
        "",
        "Every row carries `source.dataset`, `source.config`, `source.split`, `source.id`, `source.url`, `source.license` and a derivation string. `ATTRIBUTIONS.md` was regenerated with the source attribution. Rows are evaluation fixtures, not universal threshold calibrators.",
        "",
    ]
    return "\n".join(lines)


def write_report(report: dict, report_path: Path | None) -> None:
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if report_path:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(text)
    sys.stdout.write(text)
    sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, required=True, help="security-questions checkout")
    parser.add_argument("--manifest", type=Path, required=True, help="sources manifest JSON")
    parser.add_argument("--report", type=Path, default=None, help="also write the JSON report here")
    parser.add_argument("--pr-body", type=Path, default=None, help="write the PR body markdown here on candidates")
    parser.add_argument("--api-key", default=None, help="JINA_API_KEY override")
    parser.add_argument("--min-accuracy", type=float, default=None)
    parser.add_argument("--max-abstain-rate", type=float, default=None)
    parser.add_argument("--min-roc-auc", type=float, default=None)
    parser.add_argument("--workers", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true", help="discover and evaluate only; never edit the checkout")
    args = parser.parse_args()
    repo = args.repo.resolve()
    report: dict = {
        "schema_version": 1,
        "status": "blocked",
        "generated_at": _now(),
        "repo": {"path": str(repo)},
        "atlas": None,
        "sources": [],
        "candidates": [],
        "rejected": {},
        "metrics": {"by_question": {}, "overall": {}},
        "gates": {"passed": False, "failures": []},
        "validation": {},
        "baseline_delta": {},
        "applied": False,
        "blocked_reasons": [],
        "warnings": [],
    }
    status = "blocked"
    try:
        if not (repo / ".git").exists():
            raise Blocked("repo_not_git", str(repo))
        if not _status_clean(repo):
            raise Blocked("repo_not_clean", "existing working-tree changes; use a fresh clone")
        base = _git(repo, "rev-parse", "HEAD").stdout.strip()
        branch = _git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        report["repo"].update({"base_commit": base, "branch": branch})
        report["counts_before"] = read_counts(repo)
        manifest = load_manifest(args.manifest.resolve())
        questions = load_questions(repo)
        validate_mappings(manifest, questions)
        allowed = manifest.get("license_allowlist") or LICENSE_ALLOWLIST
        report["license_allowlist"] = allowed
        report["caps"] = dict(manifest.get("caps") or {})
        report["sample_seed"] = manifest["sample_seed"]
        report["atlas"] = check_atlas(repo, manifest.get("atlas") or {})

        eval_cfg = dict(manifest.get("eval") or {})
        if args.min_accuracy is not None:
            eval_cfg["min_accuracy"] = args.min_accuracy
        if args.max_abstain_rate is not None:
            eval_cfg["max_abstain_rate"] = args.max_abstain_rate
        if args.min_roc_auc is not None:
            eval_cfg["min_roc_auc"] = args.min_roc_auc
        if args.workers is not None:
            eval_cfg["workers"] = args.workers
        for field in ("model", "endpoint", "min_accuracy", "max_abstain_rate", "min_roc_auc"):
            if field not in eval_cfg:
                raise Blocked("manifest_invalid", f"eval.{field} is required")
        eval_cfg.setdefault("min_rows_per_question_gate", 4)
        report["thresholds"] = eval_cfg

        existing_hashes, existing_sources, max_ids = load_answersets(repo)
        counts_before = read_counts(repo)
        candidates, rejected, source_info, _ = build_candidates(
            manifest, questions, repo, existing_hashes, existing_sources)
        report["sources"] = source_info["sources"]
        report["rejected"] = rejected
        report["candidates_raw"] = [
            {k: v for k, v in item.items() if k not in ("state", "rank")} for item in candidates
        ]

        if not candidates:
            report["status"] = "no_changes"
            report["gates"]["passed"] = True
            report["validation"] = {"skipped": "no candidate rows"}
            report["baseline_delta"] = baseline_delta(repo, {}, [], counts_before, counts_before)
            status = "no_changes"
            write_report(report, args.report)
            return EXIT_CODES[status]

        key = args.api_key or api_key()
        evaluated, metrics, overall = evaluate_candidates(candidates, questions, key, eval_cfg)
        report["candidates"] = evaluated
        report["candidates_raw"] = []
        report["metrics"] = {"by_question": metrics, "overall": overall}
        failures = candidate_gate(metrics, overall, eval_cfg)
        report["gates"] = {"passed": not failures, "failures": failures}
        if failures:
            report["applied"] = False
            report["baseline_delta"] = baseline_delta(repo, metrics, evaluated, counts_before, counts_before)
            raise Blocked("eval_gate_failed", "; ".join(failures))

        if args.dry_run:
            report["status"] = "candidates"
            report["applied"] = False
            report["warnings"].append("dry-run: checkout not modified")
            report["baseline_delta"] = baseline_delta(repo, metrics, evaluated, counts_before, counts_before)
            status = "candidates"
            write_report(report, args.report)
            return EXIT_CODES[status]

        added = apply_candidates(repo, evaluated, max_ids)
        report["added_by_question"] = added
        code_build, out_build, err_build = _run([sys.executable, "scripts/build.py"], repo)
        report["validation"]["build"] = {"exit": code_build, "stdout": out_build[-500:], "stderr": err_build[-500:]}
        if code_build != 0:
            _rollback(repo)
            raise Blocked("validation_failed", f"scripts/build.py exit {code_build}: {err_build[-300:]}")
        code_check, out_check, err_check = _run([sys.executable, "scripts/build.py", "--check"], repo)
        report["validation"]["build_check"] = {"exit": code_check, "stdout": out_check[-500:], "stderr": err_check[-500:]}
        if code_check != 0:
            _rollback(repo)
            raise Blocked("validation_failed", f"scripts/build.py --check exit {code_check}: {err_check[-300:]}")
        code_val, out_val, err_val = _run([sys.executable, "scripts/validate.py"], repo)
        report["validation"]["validate"] = {"exit": code_val, "stdout": out_val[-500:], "stderr": err_val[-500:]}
        report["validation"]["validate_output"] = out_val
        if code_val != 0:
            _rollback(repo)
            raise Blocked("validation_failed", f"scripts/validate.py exit {code_val}: {err_val[-300:]}")

        counts_after = read_counts(repo)
        report["baseline_delta"] = baseline_delta(repo, metrics, evaluated, counts_before, counts_after)
        report["applied"] = True
        report["status"] = "candidates"
        if args.pr_body:
            args.pr_body.parent.mkdir(parents=True, exist_ok=True)
            args.pr_body.write_text(render_pr_body(report))
            report["pr_body"] = str(args.pr_body.resolve())
        status = "candidates"
        write_report(report, args.report)
        return EXIT_CODES[status]
    except Blocked as error:
        report["status"] = "blocked"
        report["blocked_reasons"] = [{"reason": error.reason, "detail": error.detail}]
        if error.data:
            if "schema_path" in error.data:
                report["atlas"] = error.data
            else:
                report.update(error.data)
        if (repo / ".git").exists() and not _status_clean(repo):
            _rollback(repo)
            report["applied"] = False
            report["warnings"].append("rolled back working-tree changes after block")
        if (repo / ".git").exists() and not _status_clean(repo):
            report["warnings"].append("checkout still has changes after block; inspect git status")
        write_report(report, args.report)
        return EXIT_CODES["blocked"]
    except Exception as error:  # noqa: BLE001
        report["status"] = "blocked"
        report["blocked_reasons"] = [
            {"reason": "unexpected_error", "detail": f"{type(error).__name__}: {str(error)[:300]}"}
        ]
        if (repo / ".git").exists() and not _status_clean(repo):
            _rollback(repo)
            report["applied"] = False
            report["warnings"].append("rolled back working-tree changes after unexpected error")
        write_report(report, args.report)
        return EXIT_CODES["blocked"]


if __name__ == "__main__":
    raise SystemExit(main())
