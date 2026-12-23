
import unittest

from src.alert_parser import parse_alerts


class TestAlertParser(unittest.TestCase):

    def setUp(self):
        self.valid_alert = {
            "alert_id": "TEST-001",
            "timestamp": "2026-12-23T10:00:00",
            "hostname": "WORKSTATION-01",
            "username": "analyst",
            "event_type": "Authentication",
            "description": "Multiple failed login attempts",
            "indicator": "repeated_failed_logins",
            "confidence": 90,
            "failed_attempts": 8,
            "asset_criticality": "high"
        }

    def test_valid_alert_parsing(self):
        alerts = parse_alerts([self.valid_alert])
        self.assertEqual(len(alerts), 1)

    def test_missing_required_field(self):
        invalid_alert = self.valid_alert.copy()
        del invalid_alert["alert_id"]

        with self.assertRaises((ValueError, KeyError)):
            parse_alerts([invalid_alert])

    def test_duplicate_alert_ids(self):
        duplicate_alerts = [
            self.valid_alert,
            self.valid_alert.copy()
        ]

        with self.assertRaises(ValueError):
            parse_alerts(duplicate_alerts)

    def test_confidence_normalization(self):
        alerts = parse_alerts([self.valid_alert])
        self.assertEqual(alerts[0]["confidence"], 90)


if __name__ == "__main__":
    unittest.main()
