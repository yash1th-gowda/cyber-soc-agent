import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.api.app import create_app
from backend.retrieval.index import PlaybookIndex


ROOT = Path(__file__).resolve().parents[2]


class TestTriageAPI(unittest.TestCase):
    def setUp(self):
        self.path = tempfile.mktemp(suffix=".db")
        self.app = create_app(self.path)
        self.client = self.app.test_client()
        # Point the app at the real playbooks directory.
        self.app.config["PLAYBOOK_INDEX"] = PlaybookIndex.from_directory(
            ROOT / "docs" / "playbooks"
        )

    def tearDown(self):
        db = self.app.config.get("DB")
        if db is not None:
            db.close()
        if Path(self.path).exists():
            Path(self.path).unlink()

    def _create_incident(self):
        events = json.loads(
            (ROOT / "data" / "scenarios" / "02_credential_compromise.json").read_text()
        )["events"]
        res = self.client.post("/events/upload", json={"events": events}).json
        return res["incidents"][0]["incident_id"]

    def test_triage_endpoint_exists(self):
        iid = self._create_incident()
        r = self.client.get(f"/incidents/{iid}/triage")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertIn("summary", body)
        self.assertIn("evidence", body)
        self.assertIn("retrieved", body)
        self.assertIn("recommendations", body)
        self.assertEqual(body["provider"], "deterministic")
        self.assertEqual(body["incident_id"], iid)

    def test_triage_returns_playbook_citations(self):
        iid = self._create_incident()
        r = self.client.get(f"/incidents/{iid}/triage")
        body = r.get_json()
        self.assertTrue(body["retrieved"])
        for h in body["retrieved"]:
            self.assertTrue(h["citation"])
            self.assertTrue(h["text"])
        doc_ids = {h["doc_id"] for h in body["retrieved"]}
        self.assertIn("credential_compromise", doc_ids)

    def test_triage_recommendations_require_approval(self):
        iid = self._create_incident()
        r = self.client.get(f"/incidents/{iid}/triage")
        body = r.get_json()
        self.assertTrue(body["recommendations"])
        for rec in body["recommendations"]:
            self.assertTrue(rec["requires_approval"])
            self.assertTrue(rec["sources"])

    def test_triage_unknown_incident_404(self):
        r = self.client.get("/incidents/INC-NOPE/triage")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.get_json(), {"error": "incident not found"})

    def test_triage_deterministic_across_calls(self):
        iid = self._create_incident()
        b1 = self.client.get(f"/incidents/{iid}/triage").get_json()
        b2 = self.client.get(f"/incidents/{iid}/triage").get_json()
        # Retrieved ordering and content should be stable (same index, no time-based fields)
        self.assertEqual([h["citation"] for h in b1["retrieved"]],
                         [h["citation"] for h in b2["retrieved"]])
        self.assertEqual(
            [r["action"] for r in b1["recommendations"]],
            [r["action"] for r in b2["recommendations"]],
        )


if __name__ == "__main__":
    unittest.main()
