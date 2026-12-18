
import unittest

from core.analyzer import analyze_input


class TestUnifiedAnalyzer(unittest.TestCase):

    def test_empty_input(self):
        result = analyze_input("")

        self.assertFalse(result["success"])
        self.assertIsNone(result["risk_result"])

    def test_clean_message(self):
        result = analyze_input(
            "Hello, how are you? See you tomorrow."
        )

        self.assertTrue(result["success"])
        self.assertEqual(result["risk_result"]["risk_score"], 0)

    def test_suspicious_message(self):
        result = analyze_input(
            "Your bank account will be suspended. "
            "Share your OTP immediately."
        )

        self.assertTrue(result["success"])
        self.assertGreater(
            result["risk_result"]["risk_score"], 0
        )

    def test_message_with_url(self):
        result = analyze_input(
            "Congratulations! You have won a prize. "
            "Visit https://bit.ly/example to claim it."
        )

        self.assertEqual(len(result["urls_found"]), 1)
        self.assertEqual(len(result["url_results"]), 1)
        self.assertGreater(
            result["risk_result"]["risk_score"], 0
        )


if __name__ == "__main__":
    unittest.main()
