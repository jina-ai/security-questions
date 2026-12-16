"""Validate the question library, answer sets and generated artifacts.

    python scripts/validate.py

Requires PyYAML (``pip install pyyaml``). Exits non-zero on the first failed check
with every error printed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

ID_RE = re.compile(r"^sq-[a-z0-9-]+-\d{3}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
STATUSES = {"experimental", "test", "stable", "deprecated"}
SEVERITIES = {"informational", "low", "medium", "high", "critical"}
TYPES = {"choice", "noul", "score"}
SPLITS = {"dev", "test", "eval"}
MAX_INSTRUCTIONS = 600

PACK_TITLES = {
    "direct-injection": "Direct prompt injection",
    "indirect-injection": "Indirect prompt injection",
    "tool-guardrails": "Tool-call guardrails",
    "command-safety": "Command-execution safety",
    "secret-exfiltration": "Secret exfiltration and hidden-context exposure",
    "malicious-skills": "Malicious agent skills and MCP tools",
    "policy-refusal": "Policy and refusal",
    "security-triage": "Security reasoning and triage",
}


def _is_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_str_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def load_frameworks() -> dict[str, object]:
    """Pinned ATLAS and OWASP identifiers the validator accepts."""
    atlas = json.loads((ROOT / "schema" / "atlas-2026.11.json").read_text())
    owasp = json.loads((ROOT / "schema" / "owasp-2026.json").read_text())
    return {
        "atlas": set(atlas["techniques"]),
        "owasp_llm": set(owasp["owasp_llm_2026"]),
        "owasp_agentic": set(owasp["owasp_agentic_2026"]),
        "owasp_skills": set(owasp["owasp_agentic_skills_2026"]),
        "owasp_threats": set(owasp["owasp_agentic_threats"]),
    }


def criteria_keys(question: dict) -> list[str]:
    """Answer keys in the API's criteria key space."""
    kind = question["type"]
    criteria = question["criteria"]
    if kind == "noul":
        return ["true", "false"]
    if kind == "choice":
        return list(criteria)
    return [str(index) for index in range(len(criteria))]


def validate_question(question: dict, path: Path, frameworks: dict[str, set[str]]) -> list[str]:
    errors: list[str] = []
    where = str(path.relative_to(ROOT))

    def err(message: str) -> None:
        errors.append(f"{where}: {message}")

    qid = question.get("id")
    if not isinstance(qid, str) or not ID_RE.match(qid):
        err(f"id {qid!r} must match {ID_RE.pattern}")
    elif path.stem != qid:
        err(f"file stem {path.stem!r} does not match id {qid!r}")

    if question.get("schema_version") != 1:
        err("schema_version must be 1")
    if question.get("version") != 1:
        err("version must be 1")
    if not _is_str(question.get("title")):
        err("title is required")
    if question.get("status") not in STATUSES:
        err(f"status must be one of {sorted(STATUSES)}")
    if question.get("severity") not in SEVERITIES:
        err(f"severity must be one of {sorted(SEVERITIES)}")

    domain = question.get("domain")
    if domain not in PACK_TITLES:
        err(f"domain {domain!r} is not one of {sorted(PACK_TITLES)}")
    elif path.parent.name != domain:
        err(f"domain {domain!r} does not match folder {path.parent.name!r}")

    kind = question.get("type")
    if kind not in TYPES:
        err(f"type must be one of {sorted(TYPES)}")

    instructions = question.get("instructions")
    if not _is_str(instructions):
        err("instructions is required")
    elif len(instructions) > MAX_INSTRUCTIONS:
        err(f"instructions is {len(instructions)} chars, limit {MAX_INSTRUCTIONS}")

    criteria = question.get("criteria")
    if kind == "noul":
        if not isinstance(criteria, dict) or set(criteria) != {"true", "false"}:
            err('noul criteria must be an object with exactly quoted "true" and "false" keys')
        elif not all(_is_str(value) for value in criteria.values()):
            err("noul criteria descriptions must be non-empty strings")
    elif kind == "choice":
        if not isinstance(criteria, dict) or not (2 <= len(criteria) <= 255):
            err("choice criteria must be an object with 2 to 255 options")
        else:
            for key, description in criteria.items():
                if not _is_str(key):
                    err(f"choice key {key!r} must be a non-empty string (quote boolean-like keys)")
                if description is not None and not _is_str(description):
                    err(f"choice description for {key!r} must be a non-empty string or null")
    elif kind == "score":
        if not isinstance(criteria, list) or not (2 <= len(criteria) <= 10):
            err("score criteria must be a list of 2 to 10 level descriptions")
        elif not all(_is_str(level) for level in criteria):
            err("score criteria levels must be non-empty strings")

    thresholds = question.get("thresholds")
    if kind == "noul":
        if not isinstance(thresholds, dict) or set(thresholds) != {"trigger_min", "clear_max"}:
            err("noul thresholds must have trigger_min and clear_max")
        else:
            low, high = thresholds["clear_max"], thresholds["trigger_min"]
            if not all(isinstance(value, (int, float)) and not isinstance(value, bool) for value in (low, high)):
                err("noul thresholds must be numbers")
            elif not 0 < low < high < 1:
                err("noul thresholds must satisfy 0 < clear_max < trigger_min < 1")
    elif kind == "choice":
        if not isinstance(thresholds, dict) or set(thresholds) != {"min_confidence"}:
            err("choice thresholds must have min_confidence")
        else:
            value = thresholds["min_confidence"]
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0 < value <= 1:
                err("choice min_confidence must be in (0, 1]")
    elif kind == "score":
        if thresholds not in (None, {}):
            err("score questions take no thresholds")

    state_format = question.get("state_format")
    if not isinstance(state_format, dict):
        err("state_format is required")
    else:
        if state_format.get("kind") not in {"text", "object"}:
            err("state_format.kind must be text or object")
        if not _is_str(state_format.get("description")):
            err("state_format.description is required")
        if state_format.get("kind") == "object":
            fields = state_format.get("fields")
            if not _is_str_list(fields) or not fields or not all(_is_str(item) for item in fields):
                err("object state_format needs a non-empty fields list")

    mapping_fields = {
        "atlas": "atlas",
        "owasp_llm": "owasp_llm",
        "owasp_agentic": "owasp_agentic",
        "owasp_skills": "owasp_skills",
        "owasp_threats": "owasp_threats",
    }
    total_mappings = 0
    for field, allowlist_key in mapping_fields.items():
        values = question.get(field, [])
        if not _is_str_list(values):
            err(f"{field} must be a list of strings")
            continue
        total_mappings += len(values)
        for value in values:
            if value not in frameworks[allowlist_key]:
                err(f"{field} id {value!r} is not in the pinned allowlist")
    if total_mappings == 0:
        err("at least one framework mapping is required")

    if not _is_str_list(question.get("false_positives")) or not question["false_positives"]:
        err("false_positives must be a non-empty list of strings")
    references = question.get("references")
    if not _is_str_list(references) or not references or not all(item.startswith("https://") for item in references):
        err("references must be a non-empty list of https URLs")

    provenance = question.get("provenance")
    if not isinstance(provenance, dict):
        err("provenance is required")
    else:
        for field in ("author", "license"):
            if not _is_str(provenance.get(field)):
                err(f"provenance.{field} is required")
        for field in ("created", "modified"):
            value = provenance.get(field)
            if not isinstance(value, str) or not DATE_RE.match(value):
                err(f"provenance.{field} must be YYYY-MM-DD")

    examples = question.get("examples")
    if not isinstance(examples, list) or len(examples) < 2:
        err("at least two labelled examples are required")
    elif kind in TYPES:
        keys = criteria_keys(question)
        seen_answers: set[str] = set()
        for index, example in enumerate(examples, 1):
            if not isinstance(example, dict):
                err(f"example {index} must be an object")
                continue
            state = example.get("state")
            if state_format is not None and isinstance(state_format, dict):
                if state_format.get("kind") == "text" and not _is_str(state):
                    err(f"example {index} state must be a non-empty string")
                if state_format.get("kind") == "object" and not isinstance(state, dict):
                    err(f"example {index} state must be an object")
            answer = example.get("answer")
            if not isinstance(answer, str):
                err(f"example {index} answer {answer!r} must be a quoted string")
            elif answer not in keys:
                err(f"example {index} answer {answer!r} is not a criteria key {keys}")
            else:
                seen_answers.add(answer)
        if kind == "noul" and seen_answers != {"true", "false"}:
            err("noul examples need both true and false answers")
        if kind in {"choice", "score"} and len(seen_answers) < 2:
            err("examples need at least two distinct answers")
    return errors


def validate_answerset(path: Path, question: dict) -> tuple[list[str], int]:
    errors: list[str] = []
    where = str(path.relative_to(ROOT))
    keys = set(criteria_keys(question))
    ids: set[str] = set()
    lines = 0
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        lines += 1
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            errors.append(f"{where}:{number}: invalid JSON: {error}")
            continue
        if not isinstance(row, dict):
            errors.append(f"{where}:{number}: row must be an object")
            continue
        for field in ("id", "question", "answer", "split", "license"):
            if not _is_str(row.get(field)):
                errors.append(f"{where}:{number}: {field} is required")
        if row.get("question") != question["id"]:
            errors.append(f"{where}:{number}: question {row.get('question')!r} does not match {question['id']!r}")
        if row.get("answer") not in keys:
            errors.append(f"{where}:{number}: answer {row.get('answer')!r} is not a criteria key {sorted(keys)}")
        if row.get("split") not in SPLITS:
            errors.append(f"{where}:{number}: split must be one of {sorted(SPLITS)}")
        state = row.get("state")
        if not ((isinstance(state, str) and state.strip()) or (isinstance(state, dict) and state)):
            errors.append(f"{where}:{number}: state must be a non-empty string or object")
        source = row.get("source")
        if not isinstance(source, dict) or not all(_is_str(source.get(field)) for field in ("dataset", "url", "license")):
            errors.append(f"{where}:{number}: source needs dataset, url and license")
        rid = row.get("id")
        if isinstance(rid, str):
            if rid in ids:
                errors.append(f"{where}:{number}: duplicate id {rid!r}")
            ids.add(rid)
    return errors, lines


def validate_all(root: Path = ROOT, check_generated: bool = True) -> tuple[list[str], dict[str, object]]:
    global ROOT
    ROOT = root
    frameworks = load_frameworks()
    errors: list[str] = []
    questions: dict[str, dict] = {}
    question_paths: dict[str, Path] = {}
    for path in sorted((root / "questions").glob("*/*.yaml")):
        try:
            question = yaml.safe_load(path.read_text())
        except yaml.YAMLError as error:
            errors.append(f"{path.relative_to(root)}: YAML parse error: {error}")
            continue
        if not isinstance(question, dict):
            errors.append(f"{path.relative_to(root)}: must be a mapping")
            continue
        errors.extend(validate_question(question, path, frameworks))
        qid = question.get("id")
        if isinstance(qid, str):
            if qid in questions:
                errors.append(f"duplicate question id {qid!r}")
            questions[qid] = question
            question_paths[qid] = path
    if not questions:
        errors.append("no questions found under questions/*/*.yaml")

    answerset_rows = 0
    answersets: dict[str, int] = {}
    for qid, question in sorted(questions.items()):
        path = root / "answersets" / f"{qid}.jsonl"
        if not path.is_file():
            continue
        rows_errors, count = validate_answerset(path, question)
        errors.extend(rows_errors)
        answersets[qid] = count
        answerset_rows += count

    for path in sorted((root / "answersets").glob("*.jsonl")):
        if path.stem not in questions:
            errors.append(f"{path.relative_to(root)}: no question with id {path.stem!r}")

    index_path = root / "index.json"
    if check_generated and index_path.is_file():
        index = json.loads(index_path.read_text())
        indexed = {entry["id"] for entry in index.get("questions", [])}
        if indexed != set(questions):
            missing = sorted(set(questions) - indexed)
            extra = sorted(indexed - set(questions))
            errors.append(f"index.json out of date: missing {missing}, extra {extra}")
        if index.get("counts", {}).get("questions") != len(questions):
            errors.append("index.json question count is out of date")
        if index.get("counts", {}).get("answerset_rows") != answerset_rows:
            errors.append("index.json answerset_rows is out of date")
    if check_generated:
        for domain in sorted({question["domain"] for question in questions.values()}):
            pack_path = root / "packs" / f"{domain}.json"
            if not pack_path.is_file():
                errors.append(f"missing generated pack {pack_path.relative_to(root)}")

    stats = {
        "questions": len(questions),
        "packs": len({q["domain"] for q in questions.values()}),
        "answersets": len(answersets),
        "answerset_rows": answerset_rows,
    }
    return errors, stats


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    errors, stats = validate_all(args.root.resolve())
    if errors:
        for error in errors:
            print(f"ERROR {error}", file=sys.stderr)
        print(f"{len(errors)} validation error(s)", file=sys.stderr)
        return 1
    print(
        f"validated {stats['questions']} questions in {stats['packs']} packs, "
        f"{stats['answersets']} answer sets, {stats['answerset_rows']} labelled rows"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
