
import unittest

from core.ml_engine import train_model, predict_message


class TestMLEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.model, cls.metrics = train_model()

    def test_model_training(self):
        self.assertIsNotNone(self.model)

    def test_prediction(self):
        result = predict_message(
            self.model,
            "Your account is suspended. Verify your password now."
        )

        self.assertIn(
            result["prediction"],
            ["phishing", "legitimate"]
        )

    def test_confidence_range(self):
        result = predict_message(
            self.model,
            "Your account is suspended. Verify your password now."
        )

        self.assertGreaterEqual(
            result["phishing_confidence"], 0
        )

        self.assertLessEqual(
            result["phishing_confidence"], 1
        )

    def test_empty_message(self):
        with self.assertRaises(ValueError):
            predict_message(self.model, "")


if __name__ == "__main__":
    unittest.main()
