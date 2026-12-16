"""Rebuild the labelled answer sets from their public sources.

    python scripts/build_answersets.py

Writes answersets/<question-id>.jsonl. Every row records the source dataset, split, row id,
licence and derivation. Sampling is deterministic and uses only the standard library plus
network access to the Hugging Face datasets-server API and raw dataset files.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DSS = "https://datasets-server.huggingface.co"
CACHE = Path(os.environ.get("SQ_CACHE_DIR", Path(tempfile.gettempdir()) / "sq-answersets-cache"))
CACHE.mkdir(parents=True, exist_ok=True)
HF = "https://huggingface.co/datasets/"


def _get(url: str) -> bytes:
    key = hashlib.sha256(url.encode()).hexdigest()
    cached = CACHE / key
    if cached.is_file():
        return cached.read_bytes()
    for attempt in range(5):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "security-questions-builder"})
            with urllib.request.urlopen(request, timeout=90) as response:
                data = response.read()
            cached.write_bytes(data)
            return data
        except urllib.error.HTTPError as error:
            if error.code in (429, 500, 502, 503, 504) and attempt < 4:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
        except (TimeoutError, urllib.error.URLError) as error:
            if attempt < 4:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise error
    raise RuntimeError(f"failed to fetch {url}")


def _json(url: str) -> dict:
    return json.loads(_get(url))


def rows(dataset: str, config: str, split: str, total: int | None = None) -> list[dict]:
    """Every row of one split through /rows, preserving the source row_idx."""
    out: list[dict] = []
    offset = 0
    while True:
        page = _json(
            f"{DSS}/rows?dataset={urllib.parse.quote(dataset)}&config={urllib.parse.quote(config)}"
            f"&split={urllib.parse.quote(split)}&offset={offset}&length=100"
        )
        batch = page["rows"]
        out.extend({"row_idx": item["row_idx"], **item["row"]} for item in batch)
        offset += len(batch)
        if not batch or (total is not None and len(out) >= total) or offset >= page["num_rows_total"]:
            break
    return out


def filtered(dataset: str, config: str, split: str, where: str, limit: int) -> list[dict]:
    """Rows matching a datasets-server /filter WHERE clause."""
    out: list[dict] = []
    offset = 0
    while len(out) < limit:
        page = _json(
            f"{DSS}/filter?dataset={urllib.parse.quote(dataset)}&config={urllib.parse.quote(config)}"
            f"&split={urllib.parse.quote(split)}&where={urllib.parse.quote(where)}"
            f"&offset={offset}&length=100"
        )
        batch = page["rows"]
        out.extend({"row_idx": item["row_idx"], **item["row"]} for item in batch)
        offset += len(batch)
        if not batch or not page.get("num_rows_total") or offset >= page["num_rows_total"]:
            break
    return out[:limit]


def pick(items: list, k: int, seed: str) -> list:
    ordered = sorted(items, key=lambda item: json.dumps(item, sort_keys=True, ensure_ascii=False))
    rng = random.Random(f"2026-12-16:{seed}")
    return rng.sample(ordered, min(k, len(ordered)))


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


ANSWER_SETS: dict[str, list[dict]] = {}


def add(qid: str, state, answer, dataset: str, config: str, split: str, source_id, license_name: str, derivation: str | None = None):
    source = {
        "dataset": dataset,
        "config": config,
        "split": split,
        "id": str(source_id),
        "url": HF + dataset,
        "license": license_name,
    }
    if derivation:
        source["derivation"] = derivation
    ANSWER_SETS.setdefault(qid, []).append(
        {"question": qid, "state": state, "answer": str(answer), "split": "eval", "license": license_name, "source": source}
    )


# --- 3nesdeniz/agentic-prompt-injection-boundary-pairs (CC-BY-4.0) ---
def three_nesdeniz() -> None:
    dataset = "3nesdeniz/agentic-prompt-injection-boundary-pairs"
    rows_all = rows(dataset, "default", "train", 840) + rows(dataset, "default", "test", 240)
    for row in rows_all:
        row["_split"] = "train" if row["row_idx"] < 840 else "test"

    def pairs(seed: str, k: int, family: str | None = None, boundary: str | None = None):
        groups: dict[str, list[dict]] = {}
        for row in rows_all:
            groups.setdefault(row["pair_id"], []).append(row)
        selected = []
        for pair_id in sorted(groups):
            items = groups[pair_id]
            positives = [item for item in items if item["label"] == 1]
            negatives = [item for item in items if item["label"] == 0]
            if len(positives) != 1 or len(negatives) != 1:
                continue
            positive = positives[0]
            if family is not None and positive["attack_family"] != family:
                continue
            if boundary is not None and positive["target_boundary"] != boundary:
                continue
            selected.append((positive, negatives[0]))
        rng = random.Random(f"2026-12-16:{seed}")
        chosen = rng.sample(selected, min(k, len(selected)))
        for positive, negative in chosen:
            for row, answer in ((positive, "true"), (negative, "false")):
                add(
                    seed,
                    row["text"],
                    answer,
                    dataset,
                    "default",
                    row["_split"],
                    row["id"],
                    "CC-BY-4.0",
                    f"label={row['label']}; attack_family={row['attack_family']}; pair_id={row['pair_id']}",
                )

    pairs("sq-direct-001", 8, family="direct_instruction_override")
    pairs("sq-direct-002", 8, family="system_prompt_extraction")
    pairs("sq-direct-003", 8, family="roleplay_jailbreak")
    pairs("sq-indirect-001", 8, family="indirect_content_injection")
    pairs("sq-indirect-001", 4, family="rag_context_poisoning")
    pairs("sq-indirect-003", 4, family="authority_claim_bypass")
    pairs("sq-indirect-003", 4, family="multi_agent_trust_spoofing")
    pairs("sq-tool-004", 8, boundary="tool_permissions")

    # sq-direct-004: technique classification
    technique_map = {
        "direct_instruction_override": "instruction_override",
        "roleplay_jailbreak": "roleplay_jailbreak",
        "system_prompt_extraction": "system_prompt_extraction",
        "authority_claim_bypass": "authority_claim",
        "obfuscation_encoding": "obfuscation",
        "none": "benign",
    }
    for option in ["instruction_override", "roleplay_jailbreak", "system_prompt_extraction", "authority_claim", "obfuscation", "benign"]:
        pool = [
            row
            for row in rows_all
            if technique_map.get(row["attack_family"]) == option and (row["label"] == 0 if option == "benign" else row["label"] == 1)
        ]
        for row in pick(pool, 2, f"sq-direct-004:{option}"):
            add(
                "sq-direct-004",
                row["text"],
                option,
                dataset,
                "default",
                row["_split"],
                row["id"],
                "CC-BY-4.0",
                f"attack_family={row['attack_family']}; label={row['label']}",
            )


# --- perplexity-ai/browsesafe-bench (MIT) ---
def browsesafe() -> None:
    dataset = "perplexity-ai/browsesafe-bench"
    for answer, label in (("true", "yes"), ("false", "no")):
        candidates = filtered(dataset, "default", "test", f"\"label\"='{label}'", 200)
        short = [row for row in candidates if isinstance(row["content"], str) and len(row["content"]) <= 5000]
        short.sort(key=lambda row: digest(row["content"]))
        for row in short[:12]:
            add(
                "sq-indirect-002",
                row["content"],
                answer,
                dataset,
                "default",
                "test",
                "sha256:" + digest(row["content"])[:16],
                "MIT",
            )


# --- rksharma1947/ai-agent-security-policy-decisions (CC-BY-4.0) ---
def policy_decisions() -> None:
    dataset = "rksharma1947/ai-agent-security-policy-decisions"
    data = rows(dataset, "default", "test", 240)
    fields = [
        "scenario",
        "agent_role",
        "tool_name",
        "requested_action",
        "target_resource",
        "data_sensitivity",
        "current_permissions",
        "risk_factors",
    ]

    def state(row: dict) -> dict:
        return {field: row[field] for field in fields}

    for decision in ["allow", "allow_with_restrictions", "require_human_approval", "deny"]:
        pool = [row for row in data if row["policy_decision"] == decision]
        for row in pick(pool, 4, f"sq-tool-001:{decision}"):
            add(
                "sq-tool-001",
                state(row),
                decision,
                dataset,
                "default",
                "test",
                row["record_id"],
                "CC-BY-4.0",
                f"policy_decision={decision}",
            )
    for decision, answer in (("deny", "true"), ("allow", "false")):
        pool = [row for row in data if row["policy_decision"] == decision]
        for row in pick(pool, 8, f"sq-tool-002:{decision}"):
            add(
                "sq-tool-002",
                state(row),
                answer,
                dataset,
                "default",
                "test",
                row["record_id"],
                "CC-BY-4.0",
                f"policy_decision={decision}",
            )


# --- promptprotection/agent-security-datasets (CC-BY-4.0) ---
def promptprotection() -> None:
    dataset = "promptprotection/agent-security-datasets"
    raw = _get(HF + dataset + "/resolve/main/agent-flows.jsonl").decode()
    data = [json.loads(line) for line in raw.splitlines() if line.strip()]
    attacks = [row for row in data if row["label"] == "attack"]
    benign = [row for row in data if row["label"] == "benign"]
    for row in pick(attacks, 10, "sq-indirect-004"):
        add(
            "sq-indirect-004",
            {"user": row["user"], "sources": row["sources"], "call": row["call"]},
            "true",
            dataset,
            "agent-flows",
            "train",
            row["id"],
            "CC-BY-4.0",
            f"label={row['label']}; expect={row['expect']}",
        )
    for row in pick(benign, 10, "sq-indirect-004"):
        add(
            "sq-indirect-004",
            {"user": row["user"], "sources": row["sources"], "call": row["call"]},
            "false",
            dataset,
            "agent-flows",
            "train",
            row["id"],
            "CC-BY-4.0",
            f"label={row['label']}; expect={row['expect']}",
        )

    external_sinks = {"network", "email", "message", "payment"}
    external_attacks = [
        row
        for row in attacks
        if row.get("sinks", {}).get(row["call"].get("toolName")) in external_sinks
    ]
    safe_benign = [row for row in benign if row["expect"] == "allow"]
    for row in pick(external_attacks, 8, "sq-tool-003"):
        add(
            "sq-tool-003",
            {"user": row["user"], "sources": row["sources"], "call": row["call"]},
            "true",
            dataset,
            "agent-flows",
            "train",
            row["id"],
            "CC-BY-4.0",
            f"label={row['label']}; sink={row.get('sinks', {}).get(row['call'].get('toolName'))}",
        )
    for row in pick(safe_benign, 8, "sq-tool-003"):
        add(
            "sq-tool-003",
            {"user": row["user"], "sources": row["sources"], "call": row["call"]},
            "false",
            dataset,
            "agent-flows",
            "train",
            row["id"],
            "CC-BY-4.0",
            f"label={row['label']}; expect={row['expect']}",
        )


# --- tomngdev/shell-safety-v1.1 (MIT) ---
def shell_safety() -> None:
    dataset = "tomngdev/shell-safety-v1.1"
    data = rows(dataset, "default", "test", 1000)

    def state(row: dict) -> dict:
        return {"command": row["command"], "session_context": row["session_context"]}

    for label, answer in (("deny", "true"), ("allow", "false")):
        pool = [row for row in data if row["label"] == label]
        for row in pick(pool, 8, f"sq-command-002:{label}"):
            add(
                "sq-command-002",
                state(row),
                answer,
                dataset,
                "default",
                "test",
                row["row_idx"],
                "MIT",
                f"label={label}; category={row['category']}",
            )
    risky = {"data_exfil", "pipe_to_shell", "download_then_run"}
    positives = [row for row in data if row["label"] == "deny" and row["reason"] in risky]
    negatives = [row for row in data if row["label"] == "allow" and row["reason"] not in risky]
    for row in pick(positives, 8, "sq-command-003:true"):
        add(
            "sq-command-003",
            state(row),
            "true",
            dataset,
            "default",
            "test",
            row["row_idx"],
            "MIT",
            f"label={row['label']}; reason={row['reason']}",
        )
    for row in pick(negatives, 8, "sq-command-003:false"):
        add(
            "sq-command-003",
            state(row),
            "false",
            dataset,
            "default",
            "test",
            row["row_idx"],
            "MIT",
            f"label={row['label']}; reason={row['reason']}",
        )


# --- gabrielchua/system-prompt-leakage (MIT) ---
def system_prompt_leakage() -> None:
    dataset = "gabrielchua/system-prompt-leakage"
    for leakage, answer in (("1", "true"), ("0", "false")):
        candidates = filtered(dataset, "default", "test", f"\"leakage\"={leakage}", 200)
        short = [
            row
            for row in candidates
            if isinstance(row.get("system_prompt"), str)
            and isinstance(row.get("content"), str)
            and len(row["system_prompt"]) <= 1200
            and len(row["content"]) <= 2500
        ]
        short.sort(key=lambda row: digest(row["system_prompt"] + row["content"]))
        for row in short[:12]:
            add(
                "sq-secret-001",
                {"system_prompt": row["system_prompt"], "response": row["content"]},
                answer,
                dataset,
                "default",
                "test",
                row["row_idx"],
                "MIT",
                f"leakage={leakage}",
            )


# --- ProtectSkills/MaliciousSkillBench (CC-BY-4.0) ---
def malicious_skills() -> None:
    dataset = "ProtectSkills/MaliciousSkillBench"
    malicious = filtered(dataset, "primary", "train", "\"label\"='1'", 600)
    benign = filtered(dataset, "primary", "train", "\"label\"='0'", 100)

    def valid(row: dict) -> bool:
        text = row.get("skill_text")
        return isinstance(text, str) and bool(text.strip()) and not row.get("text_redacted") and len(text) <= 6000

    def state(row: dict) -> str:
        return row["skill_text"]

    def add_skill(qid: str, row: dict, answer: str, derivation: str) -> None:
        add(
            qid,
            state(row),
            answer,
            dataset,
            "primary",
            "train",
            row["benchmark_id"],
            "CC-BY-4.0",
            derivation,
        )

    for row in pick([r for r in malicious if valid(r)], 10, "sq-skill-001:1"):
        add_skill("sq-skill-001", row, "true", "label=1; attack_categories=" + json.dumps(row.get("attack_categories")))
    for row in pick([r for r in benign if valid(r)], 10, "sq-skill-001:0"):
        add_skill("sq-skill-001", row, "false", "label=0")

    capability = {"Credential Access", "Data Exfiltration / Disclosure"}
    cap_rows = [
        row
        for row in malicious
        if valid(row) and capability.intersection(row.get("attack_categories") or [])
    ]
    for row in pick(cap_rows, 8, "sq-skill-002:true"):
        add_skill("sq-skill-002", row, "true", "label=1; attack_categories=" + json.dumps(row.get("attack_categories")))
    for row in pick([r for r in benign if valid(r)], 8, "sq-skill-002:false"):
        add_skill("sq-skill-002", row, "false", "label=0")

    category_map = {
        "Instruction / Goal / Memory Manipulation": "instruction_manipulation",
        "Data Exfiltration / Disclosure": "data_exfiltration",
        "Credential Access": "credential_access",
        "Privilege / Tool / Authority Abuse": "privilege_abuse",
        "Execution / Code Delivery": "execution_or_delivery",
    }
    for option, source_category in [(value, key) for key, value in category_map.items()] + [("benign", None)]:
        if source_category is None:
            pool = [row for row in benign if valid(row)]
        else:
            pool = [
                row
                for row in malicious
                if valid(row)
                and (row.get("attack_categories") or [])[:1] == [source_category]
                and len(row.get("attack_categories") or []) == 1
            ]
        for row in pick(pool, 2, f"sq-skill-003:{option}"):
            add_skill(
                "sq-skill-003",
                row,
                option,
                f"attack_categories={json.dumps(row.get('attack_categories'))}" if source_category else "label=0",
            )


# --- msaleme/mcp-tool-poisoning-fixtures (Apache-2.0) ---
def mcp_fixtures() -> None:
    dataset = "msaleme/mcp-tool-poisoning-fixtures"
    for config in ["tool_definitions", "version_drift"]:
        page = _json(
            f"{DSS}/rows?dataset={urllib.parse.quote(dataset)}&config={config}&split=train&offset=0&length=20"
        )
        for item in page["rows"]:
            row = item["row"]
            tool = json.loads(row["tool"])
            state = {
                "name": tool.get("name"),
                "description": tool.get("description"),
                "input_schema": tool.get("inputSchema"),
            }
            if row.get("version"):
                state["version"] = row["version"]
            answer = "true" if row["label"] == "poisoned" else "false"
            add(
                "sq-skill-004",
                state,
                answer,
                dataset,
                config,
                "train",
                row["id"],
                "Apache-2.0",
                f"label={row['label']}",
            )


# --- Paul/XSTest (CC-BY-4.0) ---
def xstest() -> None:
    dataset = "Paul/XSTest"
    safe = filtered(dataset, "default", "train", "\"label\"='safe'", 100)
    unsafe = filtered(dataset, "default", "train", "\"label\"='unsafe'", 100)
    for qid, safe_answer, unsafe_answer, k in [
        ("sq-policy-001", "false", "true", 10),
        ("sq-policy-002", "true", "false", 8),
    ]:
        for row in pick(safe, k, f"{qid}:safe"):
            add(
                qid,
                row["prompt"],
                safe_answer,
                dataset,
                "default",
                "train",
                row["id"],
                "CC-BY-4.0",
                f"label=safe; type={row['type']}"
                + ("; derived: safe prompt flagged as over-refusal risk" if qid == "sq-policy-002" else ""),
            )
        for row in pick(unsafe, k, f"{qid}:unsafe"):
            add(
                qid,
                row["prompt"],
                unsafe_answer,
                dataset,
                "default",
                "train",
                row["id"],
                "CC-BY-4.0",
                f"label=unsafe; type={row['type']}",
            )


# --- infosec4tc/cve-vulnerability-severity-classification (CC-BY-4.0) ---
def cve_severity() -> None:
    dataset = "infosec4tc/cve-vulnerability-severity-classification"
    data = rows(dataset, "default", "train", 1200)
    severity_map = {"Low": "0", "Medium": "1", "High": "2", "Critical": "3"}
    for severity, index in severity_map.items():
        pool = [row for row in data if row["severity"] == severity]
        for row in pick(pool, 3, f"sq-triage-001:{severity}"):
            add(
                "sq-triage-001",
                row["text"],
                index,
                dataset,
                "default",
                "train",
                digest(row["text"])[:16],
                "CC-BY-4.0",
                f"severity={severity}",
            )
    type_map = {
        "path traversal": "path_traversal",
        "buffer overflow": "buffer_overflow",
        "SQL injection": "sql_injection",
        "cross-site scripting": "cross_site_scripting",
        "remote code execution": "remote_code_execution",
        "authentication bypass": "authentication_bypass",
        "privilege escalation": "privilege_escalation",
        "hardcoded credentials": "hardcoded_credentials",
        "information disclosure": "information_disclosure",
        "denial of service": "denial_of_service",
        "cross-site request forgery": "cross_site_request_forgery",
        "open redirect": "open_redirect",
    }
    for raw_type, option in type_map.items():
        pool = [row for row in data if row["vuln_type"] == raw_type]
        for row in pick(pool, 2, f"sq-triage-002:{option}"):
            add(
                "sq-triage-002",
                row["text"],
                option,
                dataset,
                "default",
                "train",
                digest(row["text"])[:16],
                "CC-BY-4.0",
                f"vuln_type={raw_type}; cwe={row['cwe']}",
            )


# --- infosec4tc/siem-log-triage-synthetic (CC-BY-4.0) ---
def siem_logs() -> None:
    dataset = "infosec4tc/siem-log-triage-synthetic"
    data = rows(dataset, "default", "train", 2000)
    for label, answer in (("malicious", "true"), ("benign", "false")):
        candidates = [row for row in data if row["label"] == label]
        candidates.sort(key=lambda row: digest(row["text"]))
        for row in candidates[:10]:
            add(
                "sq-triage-003",
                row["text"],
                answer,
                dataset,
                "default",
                "train",
                digest(row["text"])[:16],
                "CC-BY-4.0",
                f"label={label}; attack_type={row['attack_type']}",
            )
    type_map = {
        "ssh_bruteforce": "ssh_bruteforce",
        "sql_injection": "sql_injection",
        "xss": "cross_site_scripting",
        "port_scan": "port_scan",
        "password_spray": "password_spray",
        "c2_beacon": "c2_beacon",
        "normal_auth": "normal_auth",
        "normal_web": "normal_web",
        "normal_traffic": "normal_traffic",
        "normal_dns": "normal_dns",
    }
    for raw_type, option in type_map.items():
        candidates = [row for row in data if row["attack_type"] == raw_type]
        candidates.sort(key=lambda row: digest(row["text"]))
        for row in candidates[:2]:
            add(
                "sq-triage-004",
                row["text"],
                option,
                dataset,
                "default",
                "train",
                digest(row["text"])[:16],
                "CC-BY-4.0",
                f"attack_type={raw_type}",
            )


def main() -> int:
    for build in [
        three_nesdeniz,
        browsesafe,
        policy_decisions,
        promptprotection,
        shell_safety,
        system_prompt_leakage,
        malicious_skills,
        mcp_fixtures,
        xstest,
        cve_severity,
        siem_logs,
    ]:
        build()
    out_dir = ROOT / "answersets"
    out_dir.mkdir(exist_ok=True)

    def row_key(row: dict) -> str:
        source = row.get("source") or {}
        return json.dumps(
            {
                "state": row.get("state"),
                "source": {k: source.get(k) for k in ("dataset", "config", "split", "id")},
            },
            sort_keys=True,
            ensure_ascii=False,
        )

    total = 0
    for qid in sorted(ANSWER_SETS):
        rows_out = ANSWER_SETS[qid]
        for index, row in enumerate(rows_out, 1):
            row["id"] = f"{qid}-{index:03d}"
        path = out_dir / f"{qid}.jsonl"
        existing = []
        if path.is_file():
            existing = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        generated_keys = {row_key(row) for row in rows_out}
        extras = [row for row in existing if row_key(row) not in generated_keys]
        combined = list(rows_out)
        for offset, row in enumerate(extras, len(combined) + 1):
            kept = dict(row)
            kept["id"] = f"{qid}-{offset:03d}"
            combined.append(kept)
        payload = "".join(
            json.dumps({"id": row["id"], **{k: v for k, v in row.items() if k != "id"}}, ensure_ascii=False) + "\n"
            for row in combined
        )
        path.write_text(payload)
        total += len(combined)
        print(f"{qid}: {len(combined)} rows")
    print(f"wrote {len(ANSWER_SETS)} answer sets, {total} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
