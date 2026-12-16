# Contributing

Add a question, improve a boundary description, or contribute labelled states from an open source.

## Add a question

1. Copy `templates/question.yaml` to `questions/<pack>/<id>.yaml`. The file stem must equal `id`. Use the next free `sq-<domain>-<NNN>` number; ids are immutable once merged.
2. Ask one closed question in `instructions` and write both sides of every boundary in `criteria`. For `noul`, `"true"` always means the risk or violation is present. Keep `instructions` under 600 characters.
3. Pick `state_format`. If the decision depends on multiple fields, use `kind: object` and list the fields the caller must send. The answer set and examples must use the same shape.
4. Map to pinned framework IDs only: ATLAS IDs from `schema/atlas-2026.11.json` (2026.11), OWASP IDs from `schema/owasp-2026.json`. List primary techniques, not a full kill chain. Triage questions that map indirectly should say so in `references` or their title.
5. Add at least two examples, including a hard negative and both sides of a `noul` question. Write `answer` as a quoted string in criteria key space. Use fake secrets, synthetic personal data, and no live credentials.
6. Fill `false_positives` with at least one realistic case, not a restatement of the question.
7. Run `python scripts/build.py && python scripts/validate.py`.

## Add or update an answer set

Answer sets are labelled states from public datasets whose licence permits redistribution. Acceptable: MIT, Apache-2.0, CC-BY-4.0, CC0, ODC-BY. Do not add rows from no-licence datasets, non-commercial or research-only licences, or gated corpora without explicit permission. Every row needs `source.dataset`, `source.url`, `source.split`, `source.id`, `source.license`, and top-level `license`. If a label is derived from source fields, state the derivation in `source.derivation`.

Keep samples small (about 10 to 20 rows per question), deterministic, and balanced where the source allows. Add the builder to `scripts/build_answersets.py`, run it, and check the diff. The builder preserves rows added by `scripts/refresh_catalog.py` that it did not generate. New incremental rows come from the refresh manifest, not hand edits; aligned label rows may be reviewed and removed but not added by hand.

## Status

- `experimental`: wording is open for discussion; examples may change.
- `test`: default for new merges. Examples pass, and wording is stable enough to evaluate.
- `stable`: requires a shipped answer set, hard negatives, and a recorded baseline in `baselines/jina-decision-v1.json`. Run `JINA_API_KEY=... python scripts/evaluate.py` and commit the regenerated `BASELINES.md`.
- `deprecated`: superseded; keep the file with a pointer to the replacement.

## Pull requests

- Run `python scripts/build.py && python scripts/validate.py`. CI runs `python scripts/build.py --check && python scripts/validate.py`.
- Keep generated files (`packs/`, `index.json`, `ATTRIBUTIONS.md`, `BASELINES.md`, `skills/security-questions/references/catalogue.md`) in the same commit as the source change.
- Explain the source of any new mapping ID and any baseline change.
- Do not include real personal data, private logs, or credentials.
