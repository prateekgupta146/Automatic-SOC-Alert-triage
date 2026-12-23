
import unittest

from src.alert_classifier import classify_alert


class TestAlertClassifier(unittest.TestCase):

    def test_failed_login_classification(self):
        alert = {
            "indicator": "repeated_failed_logins"
        }

        result = classify_alert(alert)

        self.assertEqual(
            result["classification"],
            "Suspicious Authentication"
        )

    def test_encoded_powershell_classification(self):
        alert = {
            "indicator": "encoded_powershell"
        }

        result = classify_alert(alert)

        self.assertEqual(
            result["classification"],
            "Suspicious Process Execution"
        )

    def test_network_scanning_classification(self):
        alert = {
            "indicator": "network_scanning"
        }

        result = classify_alert(alert)

        self.assertEqual(
            result["classification"],
            "Reconnaissance Activity"
        )

    def test_routine_activity_classification(self):
        alert = {
            "indicator": "routine_system_query"
        }

        result = classify_alert(alert)

        self.assertEqual(
            result["classification"],
            "Informational Activity"
        )


if __name__ == "__main__":
    unittest.main()
