#!/usr/bin/env bash
# List, fetch and ask the security question library.
#
#   sq.sh list [--json]
#   sq.sh get <pack|question-id> [question-id ...]
#   sq.sh ask <pack|question-id[,id...]> (--state TEXT | --state-file PATH | --state-stdin | --state-json JSON)
#            [--api-key KEY] [--model NAME] [--raw]
#
# Works from a checkout, or piped from a pinned release:
#   curl -fsSL https://raw.githubusercontent.com/jina-ai/security-questions/v0.1.0/sq.sh | bash -s -- list
set -euo pipefail

if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "$(dirname "${BASH_SOURCE[0]}")/index.json" ]; then
  export SQ_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

PYCODE=$(cat <<'PYCODE'
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPOSITORY = "jina-ai/security-questions"
REF = os.environ.get("SQ_REF", "main")
RAW_BASE = f"https://raw.githubusercontent.com/{REPOSITORY}/{REF}/"
ENDPOINT = "https://api.jina.ai/v1/decisions"
ROOT = os.environ.get("SQ_ROOT")


def fail(message: str, code: int = 1):
    print(message, file=sys.stderr)
    raise SystemExit(code)


def read_text(relative: str) -> str:
    if ROOT:
        return (Path(ROOT) / relative).read_text()
    url = RAW_BASE + relative
    request = urllib.request.Request(url, headers={"User-Agent": "security-questions-sq"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode()
    except urllib.error.HTTPError as error:
        fail(f"cannot fetch {url}: HTTP {error.code}")


def load_json(relative: str):
    return json.loads(read_text(relative))


def load_index():
    return load_json("index.json")


def pack_for(index: dict, target: str) -> dict:
    return load_json(next(pack["path"] for pack in index["packs"] if pack["id"] == target))


def resolve(index: dict, target: str):
    """Return (questions dict, thresholds dict, selected ids)."""
    pack_ids = {pack["id"] for pack in index["packs"]}
    question_to_pack = {question["id"]: question["pack"] for question in index["questions"]}
    if target in pack_ids:
        return target, pack_for(index, target), None
    if target in question_to_pack:
        return question_to_pack[target], pack_for(index, question_to_pack[target]), [target]
    fail(f"unknown pack or question id: {target}")


def cmd_list(args):
    index = load_index()
    if "--json" in args:
        print(json.dumps(index, indent=2, ensure_ascii=False))
        return
    print(f"security-questions {index['version']}  ({index['counts']['questions']} questions, "
          f"{index['counts']['packs']} packs, {index['counts']['answerset_rows']} labelled rows)")
    questions_by_pack = {}
    for question in index["questions"]:
        questions_by_pack.setdefault(question["pack"], []).append(question)
    for pack in index["packs"]:
        print(f"\n{pack['id']} ({pack['question_count']} questions) - {pack['title']}")
        for question in questions_by_pack[pack["id"]]:
            mapping = ",".join(question["atlas"][:2] + question["owasp_llm"][:1])
            print(f"  {question['id']:<22} {question['type']:<6} {question['severity']:<13} {mapping:<28} {question['title']}")
    print("\nRun 'sq.sh get <pack>' for an API-ready questions object, or 'sq.sh ask <pack> --state ...'.")


def cmd_get(args):
    if not args:
        fail("usage: sq.sh get <pack|question-id> [question-id ...]")
    index = load_index()
    pack_id, pack, selected = resolve(index, args[0])
    wanted = args[1:]
    if selected is not None:
        wanted = selected + wanted
    questions = pack["questions"]
    if wanted:
        unknown = [qid for qid in wanted if qid not in questions]
        if unknown:
            fail(f"question(s) not in pack {pack_id}: {', '.join(unknown)}")
        questions = {qid: questions[qid] for qid in wanted}
    print(json.dumps({"questions": questions}, indent=2, ensure_ascii=False))


def parse_args(args):
    flags = {"--raw": False, "--state-stdin": False}
    values = {}
    positional = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in flags and arg != "--raw":
            flags[arg] = True
            index += 1
        elif arg == "--raw":
            flags[arg] = True
            index += 1
        elif arg in {"--state", "--state-file", "--state-json", "--api-key", "--model"}:
            if index + 1 >= len(args):
                fail(f"{arg} needs a value")
            values[arg] = args[index + 1]
            index += 2
        else:
            positional.append(arg)
            index += 1
    return positional, values, flags


def cmd_ask(args):
    positional, values, flags = parse_args(args)
    if not positional:
        fail("usage: sq.sh ask <pack|question-id[,id...]> --state ...")
    index = load_index()
    pack_ids = {pack["id"] for pack in index["packs"]}
    question_to_pack = {question["id"]: question["pack"] for question in index["questions"]}
    loaded = {}
    questions = {}
    thresholds = {}

    def add_pack(pack_id: str) -> dict:
        if pack_id not in loaded:
            loaded[pack_id] = pack_for(index, pack_id)
        return loaded[pack_id]

    for target in positional[0].split(","):
        if target in pack_ids:
            pack = add_pack(target)
            wanted = positional[1:] or list(pack["questions"])
            unknown = [qid for qid in wanted if qid not in pack["questions"]]
            if unknown:
                fail(f"question(s) not in pack {target}: {', '.join(unknown)}")
            for qid in wanted:
                questions[qid] = pack["questions"][qid]
                thresholds[qid] = pack.get("thresholds", {}).get(qid, {})
        elif target in question_to_pack:
            pack = add_pack(question_to_pack[target])
            questions[target] = pack["questions"][target]
            thresholds[target] = pack.get("thresholds", {}).get(target, {})
        else:
            fail(f"unknown pack or question id: {target}")
    if positional[1:]:
        missing = [qid for qid in positional[1:] if qid not in questions]
        if missing:
            fail(f"question(s) not selected: {', '.join(missing)}")
        questions = {qid: questions[qid] for qid in positional[1:]}
    if not questions:
        fail("no questions selected")

    if "--state-json" in values:
        try:
            state = json.loads(values["--state-json"])
        except json.JSONDecodeError as error:
            fail(f"--state-json is not valid JSON: {error}")
    elif "--state-file" in values:
        state = Path(values["--state-file"]).read_text()
    elif flags.get("--state-stdin"):
        state = sys.stdin.read()
    elif "--state" in values:
        state = values["--state"]
    else:
        fail("pass --state TEXT, --state-file PATH, --state-stdin, or --state-json JSON")

    api_key = values.get("--api-key") or os.environ.get("JINA_API_KEY")
    if not api_key:
        fail("JINA_API_KEY is not set (or pass --api-key)")
    model = values.get("--model", "jina-decision-v1")
    payload = {"model": model, "state": state, "questions": questions}
    request = urllib.request.Request(
        ENDPOINT,
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            body = json.loads(response.read())
    except urllib.error.HTTPError as error:
        fail(f"API error {error.code}: {error.read().decode()[:500]}")
    if flags.get("--raw"):
        print(json.dumps(body, indent=2, ensure_ascii=False))
        return

    out = {"model": body.get("model", model), "answers": {}}
    for qid, answer in body.get("answers", {}).items():
        item = dict(answer)
        rule = thresholds.get(qid, {})
        kind = answer.get("type") or questions.get(qid, {}).get("type")
        if kind == "noul":
            probability = float(answer["noul"])
            trigger_min = rule.get("trigger_min", 0.80)
            clear_max = rule.get("clear_max", 0.20)
            item["label"] = "trigger" if probability >= trigger_min else "clear" if probability <= clear_max else "abstain"
        elif kind == "choice":
            confidence = float(answer.get("confidence", 1.0))
            min_confidence = rule.get("min_confidence", 0.50)
            item["label"] = answer.get("choice") if confidence >= min_confidence else "abstain"
        elif kind == "score":
            probabilities = answer.get("probabilities", {})
            item["label"] = max(probabilities, key=lambda key: probabilities[key]) if probabilities else None
        out["answers"][qid] = item
    print(json.dumps(out, indent=2, ensure_ascii=False))


USAGE = """sq.sh list [--json]
sq.sh get <pack|question-id> [question-id ...]
sq.sh ask <pack|question-id[,id...]> (--state TEXT | --state-file PATH | --state-stdin | --state-json JSON) [--api-key KEY] [--model NAME] [--raw]"""


def main():
    args = sys.argv[1:]
    if not args or args[0] in {"-h", "--help", "help"}:
        print(USAGE)
        return
    command, rest = args[0], args[1:]
    if command == "list":
        cmd_list(rest)
    elif command == "get":
        cmd_get(rest)
    elif command == "ask":
        cmd_ask(rest)
    else:
        fail(f"unknown command: {command}")


if __name__ == "__main__":
    main()
PYCODE
)

exec python3 -c "$PYCODE" "$@"
