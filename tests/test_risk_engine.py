
import unittest

from core.risk_engine import calculate_risk


class TestRiskEngine(unittest.TestCase):

    def test_no_indicators(self):
        message_result = {"indicators": []}

        result = calculate_risk(message_result, [])

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(
            result["risk_level"],
            "No indicators detected"
        )

    def test_high_risk(self):
        message_result = {
            "indicators": [
                {
                    "name": "OTP request",
                    "severity": "High",
                    "evidence": "share your OTP",
                    "description": "Sensitive information request"
                }
            ]
        }

        result = calculate_risk(message_result, [])

        self.assertEqual(result["risk_score"], 20)
        self.assertEqual(result["risk_level"], "Medium")


    def test_score_capped_at_100(self):
        message_result = {
            "indicators": [
                {
                    "name": f"Test indicator {i}",
                    "severity": "High",
                    "evidence": f"test evidence {i}",
                    "description": "Test"
                }
                for i in range(5)
            ]
        }

        result = calculate_risk(message_result, [])

        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["risk_level"], "Critical")

if __name__ == "__main__":
    unittest.main()
