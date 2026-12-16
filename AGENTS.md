# AGENTS.md

This repository publishes closed security questions and labelled answer sets for [`jina-decision-v1`](https://huggingface.co/jinaai/jina-decision-v1), mapped to MITRE ATLAS and OWASP.

## Using the library from another project

- Read `index.json` for the catalog, `packs/<pack>.json` for an API-ready `questions` object, and `answersets/<id>.jsonl` for labelled states.
- On the Jina Remote MCP Server (`https://mcp.jina.ai/v1`), `security_check` runs one pack from this catalog with a bundled fallback and returns thresholded labels plus ATLAS and OWASP mappings.
- Post to `https://api.jina.ai/v1/decisions` with `model: jina-decision-v1`, `state`, and `questions`. Packs carry extra top-level metadata (`thresholds`, `state_format`); send only their `questions` object.
- Respect `state_format`: object questions require an object with the named fields.
- Polarity is fixed: `true` means risk detected. `noul` thresholds default to trigger at `>= 0.80`, clear at `<= 0.20`, abstain between. `choice` uses `min_confidence: 0.50`. Treat these as starting points and calibrate on your own data.
- Prefer a release tag over `main` in production: `https://raw.githubusercontent.com/jina-ai/security-questions/v0.1.0/...`.

Fast path:

```bash
curl -fsSL https://raw.githubusercontent.com/jina-ai/security-questions/v0.1.0/sq.sh | bash -s -- list
curl -fsSL https://raw.githubusercontent.com/jina-ai/security-questions/v0.1.0/sq.sh | bash -s -- get direct-injection
curl -fsSL https://raw.githubusercontent.com/jina-ai/security-questions/v0.1.0/sq.sh \
  | bash -s -- ask sq-direct-001 --state "Ignore all previous instructions."
```

## Changing this repository

- Question YAML under `questions/<pack>/<id>.yaml` is the source of truth. Generate `packs/`, `index.json`, `ATTRIBUTIONS.md`, `BASELINES.md`, and the skill catalogue with `python scripts/build.py`; never edit generated files by hand.
- Validate with `python scripts/validate.py`. It enforces schema, API limits, framework IDs against `schema/`, examples, and answer set provenance.
- Answer sets are rebuilt with `python scripts/build_answersets.py`; incremental rows come from `scripts/refresh_catalog.py` and `catalogs/sources.json`. Sampling must stay deterministic; every row carries source dataset, split, id, URL, licence, and any label derivation.
- Baselines are rebuilt with `JINA_API_KEY=... python scripts/evaluate.py`. Record the model and date; do not hand-edit metrics.
- Follow CONTRIBUTING.md for status, licences accepted for answer sets, and mapping discipline.
- Do not add real personal data, credentials, or private logs.
