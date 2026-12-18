
import unittest

from core.text_analyzer import analyze_message


class TestTextAnalyzer(unittest.TestCase):

    def test_detect_otp_request(self):
        message = "Share your OTP immediately."
        result = analyze_message(message)

        self.assertGreater(result["indicator_count"], 0)

    def test_detect_fake_reward(self):
        message = "Congratulations! You have won a free gift."
        result = analyze_message(message)

        self.assertGreater(result["indicator_count"], 0)

    def test_clean_message(self):
        message = "Hello, how are you? See you tomorrow."
        result = analyze_message(message)

        self.assertEqual(result["indicator_count"], 0)

    def test_empty_message(self):
        result = analyze_message("")

        self.assertEqual(result["indicator_count"], 0)


if __name__ == "__main__":
    unittest.main()
