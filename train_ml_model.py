from pathlib import Path

import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

from core.ml_engine import build_model


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "sample_data" / "Phishing_Email.csv"
MODEL_PATH = BASE_DIR / "models" / "phishing_model.joblib"

# 1. Load dataset

print("Loading dataset...")

df = pd.read_csv(
    DATASET_PATH,
    usecols=["Email Text", "Email Type"]
)

df = df.rename(columns={
    "Email Text": "message",
    "Email Type": "label"
})

print("Original records:", len(df))

# 2. Clean dataset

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

# Remove duplicates
df = df.drop_duplicates(
    subset=["message", "label"]
)

# Remove messages with conflicting labels
df = df[
    ~df["message"].duplicated(keep=False)
]

print("Cleaned records:", len(df))

print("\nClass distribution:")
print(df["label"].value_counts())

# 3. Split dataset

X = df["message"]
y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining samples:", len(X_train))
print("Testing samples:", len(X_test))

# 4. Train model

print("\nTraining CyberGuarder ML model...")

model = build_model()
model.fit(X_train, y_train)

# 5. Evaluate model

predictions = model.predict(X_test)

print("\n===== MODEL PERFORMANCE =====")

print(f"Accuracy:  {accuracy_score(y_test, predictions):.2%}")

print(f"Precision: {precision_score(y_test, predictions, pos_label='phishing', zero_division=0):.2%}")

print(f"Recall:    {recall_score(y_test, predictions, pos_label='phishing', zero_division=0):.2%}")

print(f"F1 Score:  {f1_score(y_test, predictions, pos_label='phishing', zero_division=0):.2%}")

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    zero_division=0
))

print("\nConfusion Matrix:")

matrix = confusion_matrix(
    y_test,
    predictions,
    labels=["legitimate", "phishing"]
)

print(matrix)

tn, fp, fn, tp = matrix.ravel()

print("True Negatives:", tn)
print("False Positives:", fp)
print("False Negatives:", fn)
print("True Positives:", tp)

# 6. Save trained model

MODEL_PATH.parent.mkdir(
    parents=True,
    exist_ok=True
)

joblib.dump(model, MODEL_PATH)

print("\nModel saved successfully!")
print("Location:", MODEL_PATH)