import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import unittest

from backend.retrieval.index import PlaybookIndex, chunk_document


class TestChunking(unittest.TestCase):
    def test_heading_anchored_chunks(self):
        text = (
            "# Title\n"
            "intro line\n"
            "\n"
            "## Section A\n"
            "body A\n"
            "\n"
            "### Sub\n"
            "sub body\n"
            "\n"
            "## Section B\n"
            "body B\n"
        )
        chunks = chunk_document("doc1", "Doc One", text)
        sections = [c.section for c in chunks]
        self.assertIn("Title", sections)
        self.assertIn("Section A", sections)
        self.assertIn("Sub", sections)
        self.assertIn("Section B", sections)
        sec_a = [c for c in chunks if c.section == "Section A"][0]
        self.assertIn("body A", sec_a.text)

    def test_no_headings_single_chunk(self):
        text = "just some text without headings"
        chunks = chunk_document("d1", "Doc", text)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0].section, "Doc")
        self.assertEqual(chunks[0].citation, "d1#doc")

    def test_citation_is_stable(self):
        text = "## My Section\ncontent\n"
        c1 = chunk_document("doc1", "Doc", text)
        c2 = chunk_document("doc1", "Doc", text)
        self.assertEqual(c1[0].citation, c2[0].citation)


class TestPlaybookIndex(unittest.TestCase):
    def setUp(self):
        self.idx = PlaybookIndex()
        self.idx.add_document(
            "cred_compromise",
            "Credential Compromise",
            "# Credential Compromise\n\n## Detection\n\nThree failed logins then a success.",
        )
        self.idx.add_document(
            "powershell",
            "Suspicious PowerShell",
            "# Suspicious PowerShell\n\n## Detection\n\nObfuscated command line.",
        )

    def test_search_returns_relevant_chunk(self):
        hits = self.idx.search("credential compromise brute force", top_k=5)
        self.assertTrue(hits)
        self.assertEqual(hits[0].doc_id, "cred_compromise")

    def test_search_top_k_limit(self):
        hits = self.idx.search("detection", top_k=1)
        self.assertEqual(len(hits), 1)

    def test_search_no_match_returns_empty(self):
        hits = self.idx.search("zzz nonexistent token", top_k=5)
        self.assertEqual(hits, [])

    def test_deterministic_order(self):
        a = self.idx.search("detection", top_k=10)
        b = self.idx.search("detection", top_k=10)
        self.assertEqual([c.citation for c in a], [c.citation for c in b])

    def test_source_attribution(self):
        hits = self.idx.search("powershell", top_k=5)
        self.assertTrue(hits)
        self.assertEqual(hits[0].doc_id, "powershell")
        self.assertTrue(hits[0].citation.startswith("powershell#"))

    def test_from_directory_missing_returns_empty(self):
        idx = PlaybookIndex.from_directory("/nonexistent/path")
        self.assertEqual(idx.chunks, [])


class TestIntegrationWithTriage(unittest.TestCase):
    """End-to-end: playbook retrieval feeds the triage summary."""

    def test_triage_retrieves_playbook(self):
        from backend.triage.summary import summarize_incident

        idx = PlaybookIndex.from_directory(
            Path(__file__).resolve().parents[2] / "docs" / "playbooks"
        )
        incident = {
            "incident_id": "INC-TEST",
            "title": "Test",
            "severity": "critical",
            "confidence": 0.9,
            "entities": {"username": ["admin01"], "source_ip": ["185.220.101.45"]},
            "recommendations": [
                {
                    "action": "Temporarily disable the affected account pending verification",
                    "priority": "P1",
                    "reason": "Triggered by POSSIBLE_CREDENTIAL_COMPROMISE.",
                    "evidence": ["e1"],
                    "requires_approval": True,
                }
            ],
        }
        alerts = [{"rule": "POSSIBLE_CREDENTIAL_COMPROMISE", "evidence": ["e1"]}]
        triage = summarize_incident(incident, alerts, db=None, index=idx)
        self.assertEqual(triage.provider, "deterministic")
        self.assertTrue(triage.retrieved)
        for h in triage.retrieved:
            self.assertTrue(h["citation"])
        actions = [r["action"] for r in triage.recommendations]
        self.assertIn(
            "Temporarily disable the affected account pending verification", actions
        )
        for r in triage.recommendations:
            self.assertTrue(r["requires_approval"])
        self.assertIsInstance(triage.summary, str)


if __name__ == "__main__":
    unittest.main()
