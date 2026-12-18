import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from core.url_analyzer import get_base_domain
from core.threat_intelligence import (
    normalize_url,
    check_url_reputation
)
from core.ml_service import predict_saved_message
from core.risk_engine import calculate_risk
from core.recommendations import generate_recommendations

from database import db_manager
from components.reports import generate_pdf_report


class TestProjectIntegration(unittest.TestCase):

    def setUp(self):

        self.risk_result = calculate_risk(
            {"indicators": []},
            []
        )

    # Domain parsing
    def test_public_suffix(self):

        self.assertEqual(
            get_base_domain("www.example.co.in"),
            "example"
        )

    # URL normalization
    def test_url_normalization(self):

        self.assertEqual(
            normalize_url("www.example.com"),
            "https://www.example.com"
        )

        self.assertEqual(
            normalize_url("https://example.com/path/"),
            "https://example.com/path/"
        )

    # IPv6 normalization
    def test_ipv6_normalization(self):

        self.assertEqual(
            normalize_url("https://[2001:db8::1]/"),
            "https://[2001:db8::1]"
        )

    # Offline threat intelligence
    def test_threat_feed_cache(self):

        with tempfile.TemporaryDirectory() as folder:

            cache = Path(folder) / "test_feed.txt"

            cache.write_text(
                "https://example.invalid/test",
                encoding="utf-8"
            )

            with patch(
                "core.threat_intelligence.CACHE_FILE",
                str(cache)
            ):

                with patch(
                    "core.threat_intelligence.requests.get"
                ) as mock_request:

                    result = check_url_reputation(
                        "https://example.invalid/test"
                    )

                    self.assertTrue(result["matched"])

                    mock_request.assert_not_called()

    # Recommendations
    def test_recommendations(self):

        risk = {
            "risk_level": "High",
            "indicators": [
                {"name": "Sensitive information request"}
            ]
        }

        recommendations = generate_recommendations(risk)

        self.assertGreater(len(recommendations), 0)

        self.assertTrue(
            any("OTP" in item for item in recommendations)
        )

    # Saved ML model
    def test_saved_model_prediction(self):

        result = predict_saved_message(
            "The college lecture starts tomorrow."
        )

        self.assertIn(
            result["prediction"],
            ["legitimate", "phishing"]
        )

        self.assertAlmostEqual(
            sum(result["confidence"].values()),
            1.0
        )

    # Database storage
    def test_database_save(self):

        with tempfile.TemporaryDirectory() as folder:

            test_db = Path(folder) / "test.db"

            with patch.object(
                db_manager,
                "DB_PATH",
                test_db
            ):

                db_manager.save_scan(
                    "Message",
                    self.risk_result
                )

                history = db_manager.get_scan_history()

                self.assertEqual(len(history), 1)
                self.assertEqual(history[0]["scan_type"], "Message")

    # Database deletion
    def test_database_delete(self):

        with tempfile.TemporaryDirectory() as folder:

            test_db = Path(folder) / "test.db"

            with patch.object(
                db_manager,
                "DB_PATH",
                test_db
            ):

                scan_id = db_manager.save_scan(
                    "URL",
                    self.risk_result
                )

                db_manager.delete_scan(scan_id)

                self.assertEqual(
                    len(db_manager.get_scan_history()),
                    0
                )

    # Message PDF generation
    def test_message_pdf(self):

        pdf = generate_pdf_report(
            "Message",
            self.risk_result,
            ["Verify unexpected messages independently."],
            {
                "prediction": "legitimate",
                "phishing_confidence": 0.10
            }
        )

        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))

    # URL PDF generation
    def test_url_pdf(self):

        pdf = generate_pdf_report(
            "URL",
            self.risk_result,
            ["Verify unfamiliar websites."]
        )

        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))


if __name__ == "__main__":
    unittest.main()