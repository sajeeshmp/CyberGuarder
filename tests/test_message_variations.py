import unittest

from core.analyzer import analyze_input


class TestMessageVariations(unittest.TestCase):

    def test_otp_request(self):
        result = analyze_input("Send your OTP.")
        self.assertEqual(result["risk_result"]["risk_score"], 20)

    def test_combined_warning(self):
        result = analyze_input("Urgent! Send your OTP immediately.")
        self.assertEqual(result["risk_result"]["risk_score"], 50)

    def test_legitimate_message(self):
        result = analyze_input("Your college classes start tomorrow.")
        self.assertEqual(result["risk_result"]["risk_score"], 0)

    def test_safety_advice(self):
        result = analyze_input("Never send your OTP to anyone.")
        self.assertEqual(result["risk_result"]["risk_score"], 0)


if __name__ == "__main__":
    unittest.main()
