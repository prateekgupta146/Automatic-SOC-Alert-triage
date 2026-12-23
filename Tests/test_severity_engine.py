
import unittest

from src.severity_engine import assess_severity


class TestSeverityEngine(unittest.TestCase):

    def create_alert(self, confidence, criticality, indicator):
        return {
            "alert_id": "TEST-SEVERITY",
            "confidence": confidence,
            "asset_criticality": criticality,
            "indicator": indicator,
            "failed_attempts": 12
        }

    def test_critical_severity(self):
        alert = self.create_alert(
            100,
            "critical",
            "repeated_failed_logins"
        )

        result = assess_severity(alert)

        self.assertEqual(result["severity"], "Critical")

    def test_high_severity(self):
        alert = self.create_alert(
            80,
            "high",
            "encoded_powershell"
        )

        result = assess_severity(alert)

        self.assertIn(
            result["severity"],
            ["High", "Critical"]
        )

    def test_risk_score_within_valid_range(self):
        alert = self.create_alert(
            90,
            "critical",
            "suspicious_executable"
        )

        result = assess_severity(alert)

        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertLessEqual(result["risk_score"], 100)


if __name__ == "__main__":
    unittest.main()
