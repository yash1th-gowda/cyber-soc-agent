import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import unittest

from backend.retrieval.index import PlaybookIndex
from backend.triage.summary import summarize_incident

ROOT = Path(__file__).resolve().parents[2]


def build_incident():
    """A minimal realistic incident with alerts and recommendations."""
    return {
        "incident_id": "INC-TEST-1",
        "title": "Possible Multi-Stage Incident: Credential Compromise -> PowerShell",
        "severity": "critical",
        "confidence": 0.88,
        "entities": {
            "username": ["admin01"],
            "source_ip": ["185.220.101.45"],
            "hostname": ["WS-104"],
            "destination_ip": ["91.219.237.14"],
        },
        "recommendations": [
            {
                "action": "Temporarily disable the affected account pending verification",
                "priority": "P1",
                "reason": "Triggered by POSSIBLE_CREDENTIAL_COMPROMISE.",
                "evidence": ["cc_evt_005"],
                "requires_approval": True,
            },
            {
                "action": "Isolate the affected host from the network",
                "priority": "P1",
                "reason": "Triggered by SUSPICIOUS_POWERSHELL.",
                "evidence": ["cc_evt_006"],
                "requires_approval": True,
            },
            {
                "action": "Review PowerShell execution policy",
                "priority": "P3",
                "reason": "Triggered by SUSPICIOUS_POWERSHELL.",
                "evidence": ["cc_evt_006"],
                "requires_approval": True,
            },
        ],
    }


def build_alerts():
    return [
        {
            "rule": "POSSIBLE_CREDENTIAL_COMPROMISE",
            "evidence": ["cc_evt_001", "cc_evt_005"],
        },
        {
            "rule": "SUSPICIOUS_POWERSHELL",
            "evidence": ["cc_evt_006"],
        },
    ]


class TestTriageSummary(unittest.TestCase):
    def setUp(self):
        self.idx = PlaybookIndex.from_directory(ROOT / "docs" / "playbooks")
        self.incident = build_incident()
        self.alerts = build_alerts()

    def test_provider_is_deterministic(self):
        t = summarize_incident(self.incident, self.alerts, index=self.idx)
        self.assertEqual(t.provider, "deterministic")

    def test_summary_includes_rule_names_and_entities(self):
        t = summarize_incident(self.incident, self.alerts, index=self.idx)
        self.assertIn("POSSIBLE_CREDENTIAL_COMPROMISE", t.summary)
        self.assertIn("admin01", t.summary)
        self.assertIn("WS-104", t.summary)

    def test_retrieved_playbooks_with_citations(self):
        t = summarize_incident(self.incident, self.alerts, index=self.idx)
        self.assertTrue(t.retrieved)
        for h in t.retrieved:
            self.assertTrue(h["citation"])
            self.assertTrue(h["text"])
            self.assertTrue(h["section"])
        # Should include the credential compromise playbook
        doc_ids = {h["doc_id"] for h in t.retrieved}
        self.assertIn("credential_compromise", doc_ids)

    def test_evidence_from_alerts(self):
        # Without a db, evidence descriptions are empty but evidence ids are used.
        t = summarize_incident(self.incident, self.alerts, index=self.idx, db=None)
        # Evidence requires db; with None it is empty but that is expected.
        self.assertIsInstance(t.evidence, list)

    def test_evidence_with_db(self):
        from backend.database.db import Database

        db = Database(":memory:")
        try:
            # Insert minimal events for evidence ids
            for eid in ["cc_evt_001", "cc_evt_005", "cc_evt_006"]:
                db.insert_event(
                    {
                        "event_id": eid,
                        "timestamp": "2026-10-01T03:11:00",
                        "source": "test",
                        "event_type": "login_failure",
                        "severity": "low",
                        "message": f"event {eid}",
                    }
                )
            t = summarize_incident(
                self.incident, self.alerts, index=self.idx, db=db
            )
            self.assertEqual(len(t.evidence), 3)
            self.assertEqual(t.evidence[0]["event_id"], "cc_evt_001")
        finally:
            db.close()

    def test_recommendations_sorted_by_priority(self):
        t = summarize_incident(self.incident, self.alerts, index=self.idx)
        priorities = [r["priority"] for r in t.recommendations]
        prio_order = {"P1": 0, "P2": 1, "P3": 2}
        ordered = sorted(priorities, key=lambda p: prio_order.get(p, 9))
        self.assertEqual(priorities, ordered)

    def test_all_recommendations_require_approval(self):
        t = summarize_incident(self.incident, self.alerts, index=self.idx)
        self.assertTrue(t.recommendations)
        for r in t.recommendations:
            self.assertTrue(r["requires_approval"])
            self.assertIn("rationale", r)

    def test_retrieved_recommendations_have_sources(self):
        t = summarize_incident(self.incident, self.alerts, index=self.idx)
        # Rule-based recs have alert evidence sources; playbook recs have citations
        for r in t.recommendations:
            self.assertTrue(r["sources"])
            for s in r["sources"]:
                self.assertTrue(s)

    def test_no_playbook_index_returns_no_retrieval(self):
        t = summarize_incident(self.incident, self.alerts, index=None)
        self.assertEqual(t.retrieved, [])
        self.assertIn("No playbook guidance", t.summary)

    def test_empty_incident_does_not_crash(self):
        inc = {"incident_id": "INC-EMPTY", "title": "Empty", "severity": "low",
               "confidence": 0.0, "entities": {}, "recommendations": []}
        t = summarize_incident(inc, [], index=self.idx)
        self.assertEqual(t.incident_id, "INC-EMPTY")
        self.assertIn("no", t.summary.lower())


if __name__ == "__main__":
    unittest.main()
