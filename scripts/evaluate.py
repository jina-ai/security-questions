"""Run jina-decision-v1 on the labelled answer sets and shipped examples.

    JINA_API_KEY=... python scripts/evaluate.py [--out baselines/jina-decision-v1.json]

Writes per-question metrics for the model and date recorded in the output file. Uses only
the standard library and the hosted /v1/decisions endpoint.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ENDPOINT = "https://api.jina.ai/v1/decisions"
MODEL = "jina-decision-v1"


def _post(payload: dict, api_key: str) -> dict:
    data = json.dumps(payload).encode()
    for attempt in range(6):
        request = urllib.request.Request(
            ENDPOINT,
            data=data,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as error:
            if error.code in (429, 500, 502, 503, 504) and attempt < 5:
                time.sleep(1.0 * (attempt + 1))
                continue
            raise RuntimeError(f"HTTP {error.code}: {error.read().decode()[:400]}") from error
        except (TimeoutError, urllib.error.URLError) as error:
            if attempt < 5:
                time.sleep(1.0 * (attempt + 1))
                continue
            raise error
    raise RuntimeError("request failed after retries")


def _ask(api_key: str, state, question: dict, qid: str) -> dict:
    payload = {
        "model": MODEL,
        "state": state,
        "questions": {
            qid: {
                "type": question["type"],
                "instructions": question["instructions"],
                "criteria": question["criteria"],
            }
        },
    }
    response = _post(payload, api_key)
    return response["answers"][qid]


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
        "rows": len(rows),
        "mae": round(mae, 4) if mae is not None else None,
        "within_one": round(within_one, 4) if within_one is not None else None,
        "argmax_accuracy": round(argmax_correct, 4) if argmax_correct is not None else None,
    }


def _evaluate_rows(api_key: str, question: dict, rows: list[tuple[object, str]], workers: int) -> dict:
    qid = question["id"]
    kind = question["type"]
    thresholds = question.get("thresholds") or {}

    def run(item):
        state, answer = item
        return answer, _ask(api_key, state, question, qid)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(run, rows))

    if kind == "noul":
        values = [(answer, float(response["noul"])) for answer, response in results]
        return _noul_metrics(values, thresholds["trigger_min"], thresholds["clear_max"])
    if kind == "choice":
        values = [
            (answer, response["choice"], float(response.get("confidence", 0.0)))
            for answer, response in results
        ]
        return _choice_metrics(values, thresholds["min_confidence"])
    values = []
    for answer, response in results:
        probabilities = response["probabilities"]
        argmax = max(probabilities, key=lambda key: probabilities[key])
        values.append((int(answer), float(response["score"]), argmax))
    return _score_metrics(values)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-key", default=os.environ.get("JINA_API_KEY"))
    parser.add_argument("--out", type=Path, default=ROOT / "baselines" / "jina-decision-v1.json")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--examples-only", action="store_true")
    args = parser.parse_args()
    if not args.api_key:
        print("JINA_API_KEY is required", file=sys.stderr)
        return 1

    questions = {}
    for path in sorted((ROOT / "questions").glob("*/*.yaml")):
        question = yaml.safe_load(path.read_text())
        questions[question["id"]] = question

    report = {
        "model": MODEL,
        "endpoint": ENDPOINT,
        "evaluated": date.today().isoformat(),
        "questions": {},
        "examples": {"total": 0, "correct": 0},
    }
    all_correct = 0
    all_rows = 0
    for qid in sorted(questions):
        question = questions[qid]
        kind = question["type"]
        entry: dict = {"type": kind, "status": question["status"]}

        example_rows = []
        for example in question["examples"]:
            response = _ask(args.api_key, example["state"], question, qid)
            if kind == "noul":
                predicted = "true" if float(response["noul"]) >= 0.5 else "false"
            elif kind == "choice":
                predicted = response["choice"]
            else:
                probabilities = response["probabilities"]
                predicted = max(probabilities, key=lambda key: probabilities[key])
            example_rows.append((example["state"], example["answer"], predicted))
        example_correct = sum(answer == predicted for _, answer, predicted in example_rows)
        entry["examples"] = {"rows": len(example_rows), "correct": example_correct}
        report["examples"]["total"] += len(example_rows)
        report["examples"]["correct"] += example_correct
        all_correct += example_correct
        all_rows += len(example_rows)
        if example_correct < len(example_rows):
            bad = [
                {"expected": answer, "predicted": predicted}
                for _, answer, predicted in example_rows
                if answer != predicted
            ]
            entry["examples"]["misses"] = bad

        answerset_path = ROOT / "answersets" / f"{qid}.jsonl"
        if answerset_path.is_file() and not args.examples_only:
            labelled = []
            for line in answerset_path.read_text().splitlines():
                if line.strip():
                    row = json.loads(line)
                    labelled.append((row["state"], row["answer"]))
            entry["answerset"] = _evaluate_rows(args.api_key, question, labelled, args.workers)
        report["questions"][qid] = entry
        print(json.dumps({"id": qid, **entry}, ensure_ascii=False), flush=True)

    report["examples"]["accuracy"] = round(report["examples"]["correct"] / report["examples"]["total"], 4)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"examples accuracy: {report['examples']['correct']}/{report['examples']['total']}", flush=True)
    print(f"wrote {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
