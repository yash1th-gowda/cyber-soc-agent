# Evaluation

The evaluation uses six synthetic scenarios and does not represent general real-world detection accuracy. Scenario outcomes are developer-authored behavioural checks, not a representative benchmark.
The scenarios were written by the developers, each sitting clearly on one side of the rule thresholds.

## Test suite (measured)
Historical repository documentation recorded 82 unittest cases. On 2026-11-27, the developer verified the R4.5 branch locally on Windows: `python -m pytest -q` reported **153 passed, 12 subtests passed (8.70 s)**. The separate warnings-as-errors unittest run reported **153 tests, OK**. The Python compile check and `git diff main...HEAD --check` also completed successfully. GitHub Actions passed on Python 3.11 and 3.12 (two successful runs per version on the latest PR commit).
Coverage: every detection rule (positive/negative), out-of-order and burst-dedup regressions, duplicate-ID handling, malformed input,
correlation (should/should-not group, time window, benign mixed in), MITRE candidate mapping, risk bounds/determinism, response safety
(no execution without approval, no real-execution primitives in source, double-decision fails closed), prompt-injection payloads,
API validation/404/409/400/500 behaviour, dashboard escaping (static), full-scenario pipeline, persistence on reopen, request-size enforcement, and guarded demo-reset behaviour.

## Scenario results (measured)
| Scenario | Expected | Actual | Status |
|---|---|---|---|
| brute_force | BRUTE_FORCE, 1 incident, T1110 | 1 alert, 1 incident, high, risk 68, T1110 | match |
| credential_compromise | 1 correlated critical incident; T1078,T1059.001,T1098,T1041 | 5 alerts -> 1 incident, critical, risk 92, conf 0.84, all four `detected` (rule-mapped candidates; not independently confirmed) | match |
| suspicious_powershell | SUSPICIOUS_POWERSHELL only | 1 alert, high, risk 58, T1059.001 | match |
| privilege_escalation | PRIVILEGE_ESCALATION only | 1 alert, high, risk 59, T1098 | match |
| lateral_movement | POSSIBLE_LATERAL_MOVEMENT | 1 alert, high, risk 64, T1021 | match |
| benign_admin_activity | zero alerts | 0 alerts, 0 incidents | match |

Scenario-level confusion matrix (label = "should produce an incident"): TP 5, TN 1, FP 0, FN 0. Precision/recall/F1 = 1.0 **on these six
hand-built cases only**; with n=6 this is a behavioural check, not an accuracy estimate.
Correlation: grouping and separation checks pass (multi-stage merges; unrelated bursts stay separate; same entity hours apart stays separate).
Not measured: anomaly-detector ROC/PR (no labeled multi-entity data; every scenario has 1 entity -> `demo_mode`), hallucination rate of a real LLM
(none was run), throughput/latency. What data would be needed: a labeled, multi-entity telemetry corpus with benign baselines.

## ATT&CK interpretation
The mapping status `detected` means a deterministic rule crossed its configured confidence threshold and was mapped to a candidate ATT&CK technique. It does **not** mean the underlying adversary technique has been independently confirmed. In particular, an external connection alone does not prove exfiltration over C2; analysts must validate the surrounding evidence.

## AI investigation checks (what was actually verified)
The mock provider is extractive: tests confirm outputs contain the required fields, cite evidence IDs, state alternative explanations and
missing evidence, never claim executed actions, and are unchanged by injected instructions in `command`/`message`/`username`. No claim is made
about LLM-provider quality.

## Baselines
Only the combined system was built; comparisons to rules-only/ML-only/LLM-only are descriptive, not measured.

## Deterministic evaluation corpus (new)

A second, self-contained evaluation corpus lives in `data/eval/synthetic_cases.jsonl`. It covers all seven detection rules plus edge cases (out-of-order ingestion, below-threshold bursts, success-before-failures, benign mixing, large byte transfers). Each case states expected alert rules, incident count, playbook document IDs to retrieve, and expected recommendation actions.

### Run the evaluation

```bash
python scripts/evaluate.py
```

Output is a per-case table with alert match, incident count, retrieval precision/recall, triage recall, and evidence recall:

```
case_id                  alert  incident   ret_P  ret_R  tri_R  evid_R status
-----------------------------------------------------------------------------
eval_bf_standard         True   1/1        1.0    1.0    1.0    1.0    PASS
eval_cc_standard         True   1/1        1.0    1.0    1.0    1.0    PASS
...
12/12 cases passed
```

Options:
- `--case eval_bf_standard` — run only one case
- `--json` — emit machine-readable JSON metrics

### Metrics explained

| Metric | Meaning | Vacuous case |
|---|---|---|
| alert match | Fired alert rules equal expected rules | N/A |
| incident count | Produced incident count equals expected | N/A |
| retrieval precision | Of retrieved playbook docs, how many were expected | empty+empty = 1.0 |
| retrieval recall | Of expected playbook docs, how many were retrieved | empty expected = 1.0 |
| triage recall | Of expected recommendation actions, how many were produced | empty expected = 1.0 |
| evidence recall | Of alert evidence event IDs, how many got descriptions | empty = 0.0 |

Playbook-derived recommendations are legitimate extras and do not count against triage precision.

### Current results

All 12 synthetic cases pass: 12/12 PASS, alert match 12/12, retrieval precision/recall 1.0/1.0, triage recall 1.0/1.0, evidence grounding 1.0 where alert evidence exists.

These are **developer-authored behavioural checks**, not a representative accuracy benchmark. With n=12 synthetic cases they confirm the pipeline behaves as designed on representative inputs; they do not estimate real-world detection performance.

### Test coverage

`tests/unit/test_evaluation.py` asserts all 12 cases pass end-to-end plus scoring bounds and vacuous-set semantics. The evaluation command and its tests run offline with no network calls, no heavy dependencies, and no real response actions.
