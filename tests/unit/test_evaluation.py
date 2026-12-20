import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import unittest

from scripts.evaluate import load_cases, eval_case
from backend.retrieval.index import PlaybookIndex
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parents[2]
CASES_PATH = ROOT / "data" / "eval" / "synthetic_cases.jsonl"


class TestEvaluationCases(unittest.TestCase):
    """Every synthetic evaluation case must pass end-to-end."""

    def setUp(self):
        self.index = PlaybookIndex.from_directory(ROOT / "docs" / "playbooks")
        self.cases = load_cases(CASES_PATH)

    def test_all_cases_pass(self):
        failures = []
        for case in self.cases:
            result = eval_case(case, self.index)
            # eval_case manages its own in-memory database.
            ok = (
                result["alert_match"]
                and result["incident_count_match"]
                and result["retrieval_precision"] == 1.0
                and result["retrieval_recall"] == 1.0
                and result["triage_recall"] == 1.0
                and not result["errors"]
            )
            if not ok:
                failures.append(
                    f"{case['case_id']}: alerts expected={result['expected_alerts']} "
                    f"fired={result['fired_alerts']} incidents "
                    f"{result['actual_incident_count']}/{result['expected_incident_count']} "
                    f"playbooks expected={result['expected_playbooks']} "
                    f"retrieved={result['retrieved_playbooks']} "
                    f"recs expected={result['expected_recommendations']} "
                    f"produced={result['produced_recommendations']}"
                )
        self.assertEqual(failures, [], "\n".join(failures))

    def test_below_threshold_produces_zero(self):
        case = next(c for c in self.cases if c["case_id"] == "eval_bf_below_threshold")
        result = eval_case(case, self.index)
        self.assertEqual(result["fired_alerts"], [])
        self.assertEqual(result["actual_incident_count"], 0)
        self.assertEqual(result["retrieved_playbooks"], [])
        self.assertEqual(result["produced_recommendations"], [])

    def test_benign_admin_produces_zero(self):
        case = next(c for c in self.cases if c["case_id"] == "eval_benign_admin")
        result = eval_case(case, self.index)
        self.assertEqual(result["fired_alerts"], [])
        self.assertEqual(result["actual_incident_count"], 0)

    def test_out_of_order_still_detects(self):
        case = next(c for c in self.cases if c["case_id"] == "eval_bf_out_of_order")
        result = eval_case(case, self.index)
        self.assertEqual(result["fired_alerts"], ["BRUTE_FORCE"])
        self.assertEqual(result["actual_incident_count"], 1)

    def test_success_first_still_detects(self):
        case = next(c for c in self.cases if c["case_id"] == "eval_cc_success_first")
        result = eval_case(case, self.index)
        self.assertEqual(result["fired_alerts"], ["POSSIBLE_CREDENTIAL_COMPROMISE"])
        self.assertEqual(result["actual_incident_count"], 1)


class TestScoring(unittest.TestCase):
    def setUp(self):
        self.index = PlaybookIndex.from_directory(ROOT / "docs" / "playbooks")
        self.cases = load_cases(CASES_PATH)

    def test_retrieval_precision_recall_bounds(self):
        from scripts.evaluate import eval_case

        for case in self.cases:
            result = eval_case(case, self.index)
            self.assertGreaterEqual(result["retrieval_precision"], 0.0)
            self.assertLessEqual(result["retrieval_precision"], 1.0)
            self.assertGreaterEqual(result["retrieval_recall"], 0.0)
            self.assertLessEqual(result["retrieval_recall"], 1.0)
            self.assertGreaterEqual(result["triage_recall"], 0.0)
            self.assertLessEqual(result["triage_recall"], 1.0)
            self.assertGreaterEqual(result["evidence_recall"], 0.0)
            self.assertLessEqual(result["evidence_recall"], 1.0)

    def test_vacuous_empty_sets_score_one(self):
        case = next(c for c in self.cases if c["case_id"] == "eval_bf_below_threshold")
        result = eval_case(case, self.index)
        self.assertEqual(result["retrieval_precision"], 1.0)
        self.assertEqual(result["retrieval_recall"], 1.0)
        self.assertEqual(result["triage_recall"], 1.0)
        self.assertEqual(result["evidence_recall"], 0.0)


if __name__ == "__main__":
    unittest.main()
