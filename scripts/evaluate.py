#!/usr/bin/env python3
"""Deterministic evaluation of SOC detection, grouping, retrieval, and triage.

Runs every synthetic case in data/eval/synthetic_cases.jsonl through the real
pipeline and reports clear metrics:

* Alert match: expected vs fired alert rules
* Incident count: expected vs produced incident count
* Retrieval: expected vs retrieved playbook document IDs (precision/recall)
* Triage: expected vs produced recommendation actions (precision/recall)
* Evidence grounding: expected vs produced evidence event IDs (recall)

Offline, deterministic, no network calls, no heavy dependencies, no real response
actions. Use it as a behavioural regression check, not as a production accuracy
benchmark.

Usage:
    python scripts/evaluate.py [--case eval_bf_standard] [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.database.db import Database  # noqa: E402
from backend.pipeline import Pipeline  # noqa: E402
from backend.retrieval.index import PlaybookIndex  # noqa: E402
from backend.triage.summary import summarize_incident  # noqa: E402

CASES_PATH = ROOT / "data" / "eval" / "synthetic_cases.jsonl"


def load_cases(path: Path) -> list[dict]:
    """Load JSON objects from a file. Objects may span multiple lines;
    any whitespace (including blank lines) separates cases."""
    text = path.read_text(encoding="utf-8")
    cases = []
    decoder = json.JSONDecoder()
    idx = 0
    n = len(text)
    while idx < n:
        # Skip whitespace and comments.
        while idx < n and text[idx] in " \t\n\r":
            idx += 1
        if idx >= n:
            break
        if text[idx] == "#":
            # Skip to end of line for comment lines.
            while idx < n and text[idx] != "\n":
                idx += 1
            continue
        obj, end = decoder.raw_decode(text, idx)
        cases.append(obj)
        idx = end
    return cases


def eval_case(case: dict, index: PlaybookIndex) -> dict:
    """Run one synthetic case and compare to its expectations.

    Uses a fresh in-memory database per case so alerts never leak between cases.
    """
    db = Database(":memory:")
    try:
        pipeline = Pipeline(db)
        res = pipeline.run_full_pipeline(case["events"])

        incidents = res["incidents"]
        alerts = [a for a in db.list_alerts()]

        fired_rules = sorted({a["rule"] for a in alerts})
        expected_rules = sorted(case.get("expected_alerts", []))

        alert_match = fired_rules == expected_rules
        incident_count_match = len(incidents) == case.get("expected_incident_count", 0)

        # Retrieval: compare expected vs retrieved playbook doc IDs across all incidents.
        expected_playbooks = set(case.get("expected_playbook_doc_ids", []))
        retrieved_playbooks: set[str] = set()
        evidence_ids_produced: set[str] = set()
        rec_actions_produced: set[str] = set()

        for inc in incidents:
            inc_alerts = [a for a in alerts if a.get("incident_id") == inc["incident_id"]]
            triage = summarize_incident(inc, inc_alerts, db=db, index=index).to_dict()
            for h in triage["retrieved"]:
                retrieved_playbooks.add(h["doc_id"])
            for ev in triage["evidence"]:
                evidence_ids_produced.add(ev["event_id"])
            for rec in triage["recommendations"]:
                rec_actions_produced.add(rec["action"])

        # Precision/recall for retrieval and triage.
        # Vacuous truth: when both sets are empty, precision/recall are 1.0.
        tp_playbooks = retrieved_playbooks & expected_playbooks
        retrieval_precision = (
            1.0 if not expected_playbooks and not retrieved_playbooks
            else len(tp_playbooks) / max(1, len(retrieved_playbooks))
        )
        retrieval_recall = (
            1.0 if not expected_playbooks
            else len(tp_playbooks) / max(1, len(expected_playbooks))
        )

        expected_rec_actions = set(case.get("expected_recommendation_actions", []))
        tp_recs = rec_actions_produced & expected_rec_actions
        # Triage recall: are all expected recommendations produced? Playbook-derived
        # recommendations are legitimate extras and do not count against precision.
        triage_recall = (
            1.0 if not expected_rec_actions
            else len(tp_recs) / max(1, len(expected_rec_actions))
        )

        # Evidence grounding: did we produce evidence descriptions for alert evidence?
        expected_evidence: set[str] = set()
        for a in alerts:
            expected_evidence.update(a.get("evidence", []))
        tp_evidence = evidence_ids_produced & expected_evidence
        evidence_recall = len(tp_evidence) / max(1, len(expected_evidence))

        return {
            "case_id": case["case_id"],
            "description": case.get("description", ""),
            "alert_match": alert_match,
            "expected_alerts": expected_rules,
            "fired_alerts": fired_rules,
            "incident_count_match": incident_count_match,
            "expected_incident_count": case.get("expected_incident_count", 0),
            "actual_incident_count": len(incidents),
            "retrieval_precision": round(retrieval_precision, 3),
            "retrieval_recall": round(retrieval_recall, 3),
            "expected_playbooks": sorted(expected_playbooks),
            "retrieved_playbooks": sorted(retrieved_playbooks),
            "triage_recall": round(triage_recall, 3),
            "expected_recommendations": sorted(expected_rec_actions),
            "produced_recommendations": sorted(rec_actions_produced),
            "evidence_recall": round(evidence_recall, 3),
            "evidence_expected_count": len(expected_evidence),
            "evidence_produced_count": len(evidence_ids_produced),
            "errors": res["errors"],
        }
    finally:
        db.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="Run deterministic SOC evaluation cases")
    ap.add_argument("--case", help="Run only this case_id")
    ap.add_argument("--json", action="store_true", help="Emit JSON metrics instead of a table")
    args = ap.parse_args()

    cases = load_cases(CASES_PATH)
    if args.case:
        cases = [c for c in cases if c["case_id"] == args.case]
        if not cases:
            print(f"no case matching {args.case}", file=sys.stderr)
            return 1

    index = PlaybookIndex.from_directory(ROOT / "docs" / "playbooks")
    results = [eval_case(case, index) for case in cases]

    if args.json:
        print(json.dumps(results, indent=2))
        return 0

    # Table output
    header = (
        f"{'case_id':<24} {'alert':<6} {'incident':<10} {'ret_P':<6} {'ret_R':<6} "
        f"{'tri_R':<6} {'evid_R':<6} status"
    )
    print(header)
    print("-" * len(header))
    all_ok = True
    for r in results:
        ok = (
            r["alert_match"]
            and r["incident_count_match"]
            and r["retrieval_precision"] == 1.0
            and r["retrieval_recall"] == 1.0
            and r["triage_recall"] == 1.0
            and not r["errors"]
        )
        all_ok = all_ok and ok
        status = "PASS" if ok else "FAIL"
        print(
            f"{r['case_id']:<24} "
            f"{str(r['alert_match']):<6} "
            f"{r['actual_incident_count']}/{r['expected_incident_count']:<9} "
            f"{r['retrieval_precision']:<6} {r['retrieval_recall']:<6} "
            f"{r['triage_recall']:<6} {r['evidence_recall']:<6} {status}"
        )
        if not ok:
            print(f"  expected_alerts={r['expected_alerts']} fired={r['fired_alerts']}")
            print(f"  expected_playbooks={r['expected_playbooks']} retrieved={r['retrieved_playbooks']}")
            print(f"  expected_recs={r['expected_recommendations']} produced={r['produced_recommendations']}")
            if r["errors"]:
                print(f"  errors={r['errors']}")

    print(f"\n{sum(1 for r in results if all_ok)}/{len(results)} cases passed")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
