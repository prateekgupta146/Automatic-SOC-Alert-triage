
import unittest

from src.triage_engine import triage_alert


class TestTriageEngine(unittest.TestCase):

    def setUp(self):
        self.alert = {
            "alert_id": "TEST-TRIAGE-001",
            "timestamp": "2026-12-23T10:00:00",
            "hostname": "WORKSTATION-01",
            "username": "testuser",
            "event_type": "Authentication",
            "description": "Repeated failed login attempts",
            "indicator": "repeated_failed_logins",
            "confidence": 95,
            "failed_attempts": 12,
            "asset_criticality": "critical"
        }

    def test_triage_returns_result(self):
        result = triage_alert(self.alert)

        self.assertIsInstance(result, dict)

    def test_triage_contains_classification(self):
        result = triage_alert(self.alert)

        self.assertIn("classification", result)

    def test_triage_contains_severity(self):
        result = triage_alert(self.alert)

        self.assertIn("severity", result)

    def test_triage_requires_analyst_review(self):
        result = triage_alert(self.alert)

        self.assertFalse(result["incident_confirmed"])


if __name__ == "__main__":
    unittest.main()
