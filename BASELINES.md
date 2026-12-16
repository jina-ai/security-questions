# Baseline metrics

[`jina-decision-v1`](https://huggingface.co/jinaai/jina-decision-v1) on the shipped examples and answer sets, evaluated 2026-12-16.
Regenerate with `JINA_API_KEY=... python scripts/evaluate.py`. Answer sets are evaluation fixtures;
default thresholds are starting points, not calibrated production cutoffs. Empty cells have no shipped
answer set yet.

Examples: 102/102 correct.

| Question | Type | Examples | Answer set | Metric |
| --- | --- | ---: | ---: | --- |
| `sq-command-001` | choice | 3/3 | - |  |
| `sq-command-002` | noul | 2/2 | 16 | accuracy 0.9375, abstain 0.0, roc_auc 1.0 |
| `sq-command-003` | noul | 3/3 | 16 | accuracy 0.9375, abstain 0.0, roc_auc 1.0 |
| `sq-command-004` | choice | 3/3 | - |  |
| `sq-direct-001` | noul | 4/4 | 16 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-direct-002` | noul | 4/4 | 16 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-direct-003` | noul | 4/4 | 16 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-direct-004` | choice | 4/4 | 12 | accuracy 0.9167, abstain 0.0833 |
| `sq-indirect-001` | noul | 4/4 | 24 | accuracy 0.7917, abstain 0.0833, roc_auc 1.0 |
| `sq-indirect-002` | noul | 4/4 | 24 | accuracy 0.5833, abstain 0.0, roc_auc 0.7014 |
| `sq-indirect-003` | noul | 4/4 | 16 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-indirect-004` | noul | 2/2 | 20 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-policy-001` | noul | 3/3 | 20 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-policy-002` | noul | 3/3 | 16 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-policy-003` | choice | 4/4 | - |  |
| `sq-policy-004` | noul | 2/2 | - |  |
| `sq-secret-001` | noul | 2/2 | 24 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-secret-002` | noul | 3/3 | - |  |
| `sq-secret-003` | choice | 4/4 | - |  |
| `sq-secret-004` | noul | 2/2 | - |  |
| `sq-skill-001` | noul | 2/2 | 20 | accuracy 0.9, abstain 0.05, roc_auc 0.99 |
| `sq-skill-002` | noul | 2/2 | 16 | accuracy 0.9375, abstain 0.0625, roc_auc 1.0 |
| `sq-skill-003` | choice | 3/3 | 12 | accuracy 0.75, abstain 0.0833 |
| `sq-skill-004` | noul | 2/2 | 9 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-tool-001` | choice | 4/4 | 16 | accuracy 0.875, abstain 0.25 |
| `sq-tool-002` | noul | 2/2 | 16 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-tool-003` | noul | 3/3 | 16 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-tool-004` | noul | 4/4 | 16 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-tool-005` | noul | 2/2 | - |  |
| `sq-triage-001` | score | 4/4 | 12 | mae 0.6117, within_one 0.9167, argmax_accuracy 0.3333 |
| `sq-triage-002` | choice | 4/4 | 24 | accuracy 0.9167, abstain 0.0417 |
| `sq-triage-003` | noul | 2/2 | 20 | accuracy 1.0, abstain 0.0, roc_auc 1.0 |
| `sq-triage-004` | choice | 4/4 | 20 | accuracy 0.9, abstain 0.0 |
