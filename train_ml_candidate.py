from pathlib import Path

import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    confusion_matrix
)

from core.ml_engine import build_model

BASE_DIR = Path(__file__).resolve().parent

DATASET_PATH = BASE_DIR / "sample_data" / "Phishing_Email.csv"
ORIGINAL_MODEL = BASE_DIR / "models" / "phishing_model.joblib"
CANDIDATE_MODEL = BASE_DIR / "models" / "phishing_model_candidate.joblib"

print("Loading dataset...")

df = pd.read_csv(
    DATASET_PATH,
    usecols=["Email Text", "Email Type"]
)

df = df.rename(columns={
    "Email Text": "message",
    "Email Type": "label"
})

df = df.dropna(subset=["message", "label"])

df["label"] = df["label"].str.strip().map({
    "Safe Email": "legitimate",
    "Phishing Email": "phishing"
})

df = df.dropna(subset=["label"])

df["message"] = (
    df["message"]
    .astype(str)
    .str.slice(0, 12000)
    .str.lower()
    .str.replace(r"\s+", " ", regex=True)
    .str.strip()
)

df = df[df["message"] != ""]

df = df.drop_duplicates(
    subset=["message", "label"]
)

df = df[
    ~df["message"].duplicated(keep=False)
]

X_train, X_test, y_train, y_test = train_test_split(
    df["message"],
    df["label"],
    test_size=0.20,
    random_state=42,
    stratify=df["label"]
)

# Identify short training emails.
short_train = X_train.str.split().str.len() <= 30
short_test = X_test.str.split().str.len() <= 30

print("\n===== SHORT EMAIL DISTRIBUTION =====")

print(y_train[short_train].value_counts())

# Experimental weighting for shorter emails.
weights = short_train.map({
    True: 3.0,
    False: 1.0
}).to_numpy()

print("\nTraining candidate model...")

candidate = build_model()

candidate.fit(
    X_train,
    y_train,
    classifier__sample_weight=weights
)

original = joblib.load(ORIGINAL_MODEL)


def evaluate(name, model, X, y):

    if len(X) == 0:
        print("\nNo samples available.")
        return

    predictions = model.predict(X)

    tn, fp, fn, tp = confusion_matrix(
        y,
        predictions,
        labels=["legitimate", "phishing"]
    ).ravel()

    print(f"\n===== {name} =====")
    print(f"Samples: {len(X)}")
    print(f"Accuracy: {accuracy_score(y, predictions):.2%}")
    print(f"Precision: {precision_score(y, predictions, pos_label='phishing', zero_division=0):.2%}")
    print(f"Recall: {recall_score(y, predictions, pos_label='phishing', zero_division=0):.2%}")
    print(f"False positives: {fp}")
    print(f"False negatives: {fn}")

    if fp + tn:
        print(f"False positive rate: {fp / (fp + tn):.2%}")


evaluate(
    "ORIGINAL MODEL - ALL TEST EMAILS",
    original,
    X_test,
    y_test
)

evaluate(
    "CANDIDATE MODEL - ALL TEST EMAILS",
    candidate,
    X_test,
    y_test
)

evaluate(
    "ORIGINAL MODEL - SHORT EMAILS",
    original,
    X_test[short_test],
    y_test[short_test]
)

evaluate(
    "CANDIDATE MODEL - SHORT EMAILS",
    candidate,
    X_test[short_test],
    y_test[short_test]
)

joblib.dump(candidate, CANDIDATE_MODEL)

print("\nCandidate model saved successfully.")
print("Original model preserved.")
print("Location:", CANDIDATE_MODEL)