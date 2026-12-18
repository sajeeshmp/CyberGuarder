import re
import joblib

from pathlib import Path
from functools import lru_cache
from core.ml_engine import predict_message


MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "models"
    / "phishing_model.joblib"
)


@lru_cache(maxsize=1)
def load_saved_model():

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained ML model not found."
        )

    return joblib.load(MODEL_PATH)


def predict_saved_message(message):

    cleaned_message = re.sub(
        r"\s+",
        " ",
        message[:12000].lower()
    ).strip()

    model = load_saved_model()

    return predict_message(
        model,
        cleaned_message
    )