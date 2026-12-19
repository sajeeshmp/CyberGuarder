import unittest

from core.text_analyzer import analyze_message
from core.url_analyzer import analyze_url
from core.risk_engine import calculate_risk


class TestDetectionRegression(unittest.TestCase):

    def message_risk(self, message):
        return calculate_risk(
            analyze_message(message),
            []
        )

    def url_risk(self, url):
        return calculate_risk(
            {"indicators": []},
            [analyze_url(url)]
        )

    def test_legitimate_message(self):
        result = self.message_risk(
            "Your college lecture starts tomorrow."
        )
        self.assertEqual(result["risk_score"], 0)

    def test_safety_advice(self):
        result = self.message_risk(
            "Never share your OTP or password with anyone."
        )
        self.assertEqual(result["risk_score"], 0)

    def test_sensitive_request(self):
        result = self.message_risk(
            "Share your OTP immediately."
        )
        self.assertEqual(result["risk_score"], 20)

    def test_combined_social_engineering(self):
        result = self.message_risk(
            "Your bank account will be suspended. "
            "Share your OTP immediately."
        )
        self.assertEqual(result["risk_score"], 50)
        self.assertEqual(result["risk_level"], "High")

    def test_mixed_safety_warning(self):
        result = self.message_risk(
            "Your account will be suspended. "
            "Do not share your OTP with anyone."
        )
        self.assertEqual(result["risk_score"], 10)

    def test_https_url(self):
        result = self.url_risk(
            "https://example.com"
        )
        self.assertEqual(result["risk_score"], 0)

    def test_http_warning(self):
        result = self.url_risk(
            "http://example.com"
        )
        self.assertEqual(result["risk_score"], 5)

    def test_suspicious_ip_url(self):
        result = self.url_risk(
            "http://192.0.2.10/verify/account"
        )
        self.assertEqual(result["risk_score"], 30)


if __name__ == "__main__":
    unittest.main()