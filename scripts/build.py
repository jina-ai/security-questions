"""Generate packs, index.json, ATTRIBUTIONS.md and the skill catalogue from the YAML sources.

    python scripts/build.py            # write generated files
    python scripts/build.py --check    # fail if generated files are out of date
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate

VERSION = "0.1.0"
REPOSITORY = "jina-ai/security-questions"
RAW_BASE = f"https://raw.githubusercontent.com/{REPOSITORY}/main"
ENDPOINT = "https://api.jina.ai/v1/decisions"
MODEL = "jina-decision-v1"


def _dump_json(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def _api_question(question: dict) -> dict:
    return {
        "type": question["type"],
        "instructions": question["instructions"],
        "criteria": question["criteria"],
    }


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def build_outputs(root: Path) -> dict[Path, str]:
    errors, _ = validate.validate_all(root, check_generated=False)
    if errors:
        raise SystemExit("validation failed:\n" + "\n".join(errors))

    questions: dict[str, dict] = {}
    for path in sorted((root / "questions").glob("*/*.yaml")):
        question = yaml.safe_load(path.read_text())
        questions[question["id"]] = question

    outputs: dict[Path, str] = {}
    by_domain: dict[str, list[dict]] = defaultdict(list)
    for question in questions.values():
        by_domain[question["domain"]].append(question)

    pack_entries = []
    for domain in sorted(by_domain):
        items = sorted(by_domain[domain], key=lambda item: item["id"])
        pack = {
            "schema_version": 1,
            "version": VERSION,
            "pack": domain,
            "title": validate.PACK_TITLES[domain],
            "model": MODEL,
            "endpoint": ENDPOINT,
            "state_format": {item["id"]: item["state_format"] for item in items},
            "thresholds": {item["id"]: item["thresholds"] for item in items if item.get("thresholds")},
            "questions": {item["id"]: _api_question(item) for item in items},
        }
        text = _dump_json(pack)
        path = root / "packs" / f"{domain}.json"
        outputs[path] = text
        pack_entries.append(
            {
                "id": domain,
                "title": validate.PACK_TITLES[domain],
                "version": VERSION,
                "questions": [item["id"] for item in items],
                "question_count": len(items),
                "path": f"packs/{domain}.json",
                "raw_url": f"{RAW_BASE}/packs/{domain}.json",
                "sha256": _sha256(text),
            }
        )

    index_questions = []
    answerset_rows = 0
    answerset_count = 0
    for qid in sorted(questions):
        question = questions[qid]
        answerset_path = root / "answersets" / f"{qid}.jsonl"
        rows = None
        if answerset_path.is_file():
            lines = [line for line in answerset_path.read_text().splitlines() if line.strip()]
            rows = len(lines)
            answerset_rows += rows
            answerset_count += 1
        index_questions.append(
            {
                "id": qid,
                "title": question["title"],
                "domain": question["domain"],
                "pack": question["domain"],
                "type": question["type"],
                "status": question["status"],
                "severity": question["severity"],
                "atlas": question.get("atlas", []),
                "owasp_llm": question.get("owasp_llm", []),
                "owasp_agentic": question.get("owasp_agentic", []),
                "owasp_skills": question.get("owasp_skills", []),
                "owasp_threats": question.get("owasp_threats", []),
                "state_format": question["state_format"],
                "thresholds": question.get("thresholds"),
                "examples": len(question["examples"]),
                "path": f"questions/{question['domain']}/{qid}.yaml",
                "raw_url": f"{RAW_BASE}/questions/{question['domain']}/{qid}.yaml",
                "answerset": (
                    {"path": f"answersets/{qid}.jsonl", "rows": rows} if rows is not None else None
                ),
            }
        )

    index = {
        "schema_version": 1,
        "version": VERSION,
        "model": MODEL,
        "endpoint": ENDPOINT,
        "repository": REPOSITORY,
        "frameworks": {
            "mitre_atlas": "2026.11",
            "owasp_llm": "2026",
            "owasp_agentic": "2026",
            "owasp_agentic_skills": "1.0-2026",
            "owasp_agentic_threats": "v1.1",
        },
        "counts": {
            "packs": len(pack_entries),
            "questions": len(index_questions),
            "answersets": answerset_count,
            "answerset_rows": answerset_rows,
        },
        "packs": pack_entries,
        "questions": index_questions,
    }
    outputs[root / "index.json"] = _dump_json(index)

    # ATTRIBUTIONS.md from answer set provenance
    sources: dict[tuple[str, str, str], dict[str, object]] = {}
    for qid in sorted(questions):
        answerset_path = root / "answersets" / f"{qid}.jsonl"
        if not answerset_path.is_file():
            continue
        for line in answerset_path.read_text().splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            source = row["source"]
            key = (source["dataset"], source["url"], source["license"])
            entry = sources.setdefault(key, {"rows": 0, "questions": set(), "configs": set()})
            entry["rows"] += 1
            entry["questions"].add(qid)
            if source.get("config") and source.get("split"):
                entry["configs"].add(f"{source['config']}/{source['split']}")
    attribution_lines = [
        "# Attributions",
        "",
        "Question text, schemas, scripts and hand-written examples are licensed under Apache-2.0.",
        "Answer set rows keep the licence of their source dataset; each JSONL row records its source.",
        "Framework identifiers come from MITRE ATLAS 2026.11 (Apache-2.0) and OWASP LLM 2026 /",
        "Agentic Applications 2026 / Agentic Skills Top 10 / Agentic AI Threats and Mitigations",
        "(CC-BY-SA 4.0 for OWASP pages); only identifiers and names are referenced here.",
        "",
        "## Answer set sources",
        "",
        "| Dataset | Licence | Rows | Used by | URL |",
        "| --- | --- | ---: | --- | --- |",
    ]
    for (dataset, url, license_name), entry in sorted(sources.items()):
        used = ", ".join(sorted(entry["questions"]))
        attribution_lines.append(f"| `{dataset}` | {license_name} | {entry['rows']} | {used} | {url} |")
    attribution_lines += [
        "",
        "## Framework sources",
        "",
        "- MITRE ATLAS 2026.11: https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11 (Apache-2.0)",
        "- OWASP Top 10 for LLM Applications 2026: https://genai.owasp.org/top-10-for-llm-applications-2026/",
        "- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/top-10-for-agentic-applications-2026/",
        "- OWASP Agentic Skills Top 10: https://owasp.org/www-project-agentic-skills-top-10/",
        "- OWASP Agentic AI Threats and Mitigations: https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations",
        "",
    ]
    outputs[root / "ATTRIBUTIONS.md"] = "\n".join(attribution_lines)

    catalogue = [
        "# Question catalogue",
        "",
        f"Version {VERSION}. Generated by `scripts/build.py`; edit the YAML under `questions/` instead.",
        "",
    ]
    for pack_entry in pack_entries:
        domain = pack_entry["id"]
        catalogue += [f"## {pack_entry['title']} (`{domain}`)", ""]
        catalogue += ["| Question | Type | Mapping | Title |", "| --- | --- | --- | --- |"]
        for item in sorted(by_domain[domain], key=lambda entry: entry["id"]):
            mapping = ", ".join(item.get("atlas", [])[:2]) or "-"
            if item.get("owasp_llm"):
                mapping += f"; {item['owasp_llm'][0]}"
            catalogue.append(f"| `{item['id']}` | {item['type']} | {mapping} | {item['title']} |")
        catalogue.append("")
    outputs[root / "skills" / "security-questions" / "references" / "catalogue.md"] = "\n".join(catalogue)

    baseline_path = root / "baselines" / "jina-decision-v1.json"
    if baseline_path.is_file():
        baseline = json.loads(baseline_path.read_text())
        lines = [
            "# Baseline metrics",
            "",
            f"[`{baseline['model']}`](https://huggingface.co/jinaai/jina-decision-v1) on the shipped examples and answer sets, evaluated {baseline['evaluated']}.",
            "Regenerate with `JINA_API_KEY=... python scripts/evaluate.py`. Answer sets are evaluation fixtures;",
            "default thresholds are starting points, not calibrated production cutoffs. Empty cells have no shipped",
            "answer set yet.",
            "",
            f"Examples: {baseline['examples']['correct']}/{baseline['examples']['total']} correct.",
            "",
            "| Question | Type | Examples | Answer set | Metric |",
            "| --- | --- | ---: | ---: | --- |",
        ]
        for qid in sorted(baseline["questions"]):
            entry = baseline["questions"][qid]
            examples = f"{entry['examples']['correct']}/{entry['examples']['rows']}"
            answerset = entry.get("answerset")
            if answerset:
                if entry["type"] == "noul":
                    metric = (
                        f"accuracy {answerset['accuracy']}, abstain {answerset['abstain_rate']}, "
                        f"roc_auc {answerset['roc_auc']}"
                    )
                elif entry["type"] == "choice":
                    metric = f"accuracy {answerset['accuracy']}, abstain {answerset['abstain_rate']}"
                else:
                    metric = (
                        f"mae {answerset['mae']}, within_one {answerset['within_one']}, "
                        f"argmax_accuracy {answerset['argmax_accuracy']}"
                    )
                rows = str(answerset["rows"])
            else:
                metric, rows = "", "-"
            lines.append(f"| `{qid}` | {entry['type']} | {examples} | {rows} | {metric} |")
        lines.append("")
        outputs[root / "BASELINES.md"] = "\n".join(lines)
    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if generated files differ")
    parser.add_argument("--root", type=Path, default=validate.ROOT)
    args = parser.parse_args()
    root = args.root.resolve()
    outputs = build_outputs(root)
    stale = []
    for path, text in outputs.items():
        if args.check:
            if not path.is_file() or path.read_text() != text:
                stale.append(str(path.relative_to(root)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    if args.check and stale:
        print("generated files out of date: " + ", ".join(sorted(stale)), file=sys.stderr)
        return 1
    print(f"{'checked' if args.check else 'wrote'} {len(outputs)} generated files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
