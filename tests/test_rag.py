"""Tests for the retrieval-augmented correlation path (src/rag).

They use the pure-Python TF-IDF backend so they run without Ollama.
"""
import json
import unittest
from pathlib import Path

from src.detect.detect import correlate_event, correlate_from_file, load_rules
from src.rag.fallback import RETRIEVAL_CONFIDENCE, Retriever
from src.rag.retrieve import event_to_query, retrieve, retrieve_text
from src.rag.technique_index import load_index, load_techniques

ROOT = Path(__file__).resolve().parents[1]
INCIDENT_01 = ROOT / "data" / "samples" / "canonical_events_incident_01.json"


class TestTechniqueBase(unittest.TestCase):
    def test_technique_base_shape(self):
        techniques = load_techniques()
        self.assertGreater(len(techniques), 500)
        ids = [t["technique_id"] for t in techniques]
        self.assertEqual(len(ids), len(set(ids)), "technique IDs must be unique")
        by_id = {t["technique_id"]: t for t in techniques}
        lsass = by_id["T1003.001"]
        self.assertEqual(lsass["name"], "OS Credential Dumping: LSASS Memory")
        self.assertIn("Credential Access", lsass["tactics"])
        self.assertIn("Mimikatz", lsass["tools"])
        for t in techniques:
            self.assertTrue(t["name"] and t["description"], t["technique_id"])


class TestRetrieval(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = load_index(backend="tfidf")

    def test_topk_shape_and_order(self):
        results = retrieve_text("dump credentials from lsass memory", k=5, index=self.index)
        self.assertEqual(len(results), 5)
        self.assertEqual([r["rank"] for r in results], [1, 2, 3, 4, 5])
        scores = [r["score"] for r in results]
        self.assertEqual(scores, sorted(scores, reverse=True))
        for r in results:
            self.assertTrue({"technique_id", "name", "tactics", "score"} <= set(r))

    def test_lsass_access_retrieves_lsass_dumping(self):
        ev = {"artifact_id": "x", "event_type": "process_access", "object": "C:\\Windows\\System32\\lsass.exe"}
        top3 = [r["technique_id"] for r in retrieve(ev, k=3, index=self.index)]
        self.assertIn("T1003.001", top3)

    def test_query_never_uses_raw_or_labels(self):
        ev = {
            "event_type": "process_creation", "object": "powershell.exe", "command": "powershell -enc AAA",
            "raw": "1,...,T1059.001,Execution", "technique_id": "T1059.001",
            "technique_name": "PowerShell", "reason": "Detected PowerShell",
        }
        q = event_to_query(ev)
        self.assertNotIn("T1059", q)
        self.assertNotIn("Execution", q)
        self.assertNotIn("Detected", q)

    def test_external_ip_matches_rule_engine(self):
        # 203.0.113.0/24 is TEST-NET-3; Python's ipaddress calls it private, but
        # the rule engine treats it as external. Retrieval must agree.
        q = event_to_query({"event_type": "network_connection", "dst_ip": "203.0.113.55:443"})
        self.assertIn("external internet", q)

    def test_empty_event_returns_nothing(self):
        self.assertEqual(retrieve({}, index=self.index), [])


class TestCorrelationFallback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules()
        cls.index = load_index(backend="tfidf")

    def test_rules_win_and_retrieval_not_run(self):
        ev = {"artifact_id": "e1", "event_type": "process_creation", "object": "powershell.exe",
              "command": "powershell.exe -enc AAA"}
        out = correlate_event(ev, self.rules, retriever=Retriever(index=self.index, threshold=0.0))
        self.assertEqual(out["technique_id"], "T1059.001")
        self.assertEqual(out["technique_source"], "rule")
        self.assertNotIn("retrieval", out)

    def test_unmatched_event_gets_retrieval_sourced_technique(self):
        ev = {"artifact_id": "e2", "event_type": "process_access", "object": "C:\\Windows\\System32\\lsass.exe"}
        rules = {"techniques": [], "known_iocs": {}}  # no fixed rules at all
        out = correlate_event(ev, rules, retriever=Retriever(index=self.index, k=3, threshold=0.0))
        self.assertTrue(out["suspicious"])
        self.assertEqual(out["technique_source"], "retrieval")
        self.assertEqual(out["confidence"], RETRIEVAL_CONFIDENCE)
        self.assertTrue(out["retrieval"]["assigned"])
        self.assertEqual(len(out["retrieval"]["candidates"]), 3)
        self.assertEqual(out["mitre"][0]["source"], "retrieval")
        self.assertEqual(out["technique_id"], out["retrieval"]["candidates"][0]["technique_id"])
        self.assertTrue(out["reason"].startswith("Retrieval-suggested"))
        self.assertTrue(out["tactic"])

    def test_below_threshold_attaches_candidates_only(self):
        ev = {"artifact_id": "e3", "event_type": "process_creation", "object": "notepad.exe",
              "command": "notepad.exe notes.txt"}
        out = correlate_event(ev, self.rules, retriever=Retriever(index=self.index, threshold=99.0))
        self.assertFalse(out["suspicious"])
        self.assertEqual(out["technique_id"], "")
        self.assertEqual(out["technique_source"], "")
        self.assertFalse(out["retrieval"]["assigned"])
        self.assertTrue(out["retrieval"]["candidates"])

    def test_without_flag_output_has_no_rag_fields(self):
        result = correlate_from_file(str(INCIDENT_01))
        for ev in result["events"]:
            self.assertNotIn("technique_source", ev)
            self.assertNotIn("retrieval", ev)

    def test_contract_fields_kept_with_rag(self):
        with open(INCIDENT_01, encoding="utf-8") as f:
            original = json.load(f)["events"]
        result = correlate_from_file(str(INCIDENT_01), retriever=Retriever(index=self.index))
        self.assertEqual(len(result["events"]), len(original))
        for ev in result["events"]:
            for key in ("artifact_id", "technique_id", "technique_name", "suspicious", "confidence", "mitre"):
                self.assertIn(key, ev)


if __name__ == "__main__":
    unittest.main()
