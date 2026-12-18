
import unittest

from core.threat_intelligence import normalize_url


class TestThreatIntelligence(unittest.TestCase):

    def test_normalize_url(self):
        result = normalize_url(
            "HTTPS://Example.com/"
        )

        self.assertEqual(
            result,
            "https://example.com"
        )

    def test_remove_fragment(self):
        result = normalize_url(
            "https://example.com/login#section"
        )

        self.assertEqual(
            result,
            "https://example.com/login"
        )

    def test_invalid_url(self):
        result = normalize_url(
            "not a valid URL"
        )

        self.assertEqual(result, "")

    def test_empty_url(self):
        result = normalize_url("")

        self.assertEqual(result, "")


if __name__ == "__main__":
    unittest.main()
