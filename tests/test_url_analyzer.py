
import unittest

from core.url_analyzer import extract_urls, analyze_url


class TestURLAnalyzer(unittest.TestCase):

    def test_extract_urls(self):
        message = "Visit https://example.com and www.google.com"
        urls = extract_urls(message)

        self.assertEqual(len(urls), 2)

    def test_detect_ip_address(self):
        result = analyze_url("http://192.168.1.1/login")

        self.assertTrue(result["valid"])
        self.assertGreater(result["indicator_count"], 0)

    def test_detect_shortener(self):
        result = analyze_url("https://bit.ly/example")

        self.assertTrue(
            any(
                item["name"] == "URL shortener"
                for item in result["indicators"]
            )
        )

    def test_normal_url(self):
        result = analyze_url("https://example.com")

        self.assertTrue(result["valid"])
        self.assertEqual(result["indicator_count"], 0)

    def test_invalid_url(self):
        result = analyze_url("")

        self.assertFalse(result["valid"])


if __name__ == "__main__":
    unittest.main()
