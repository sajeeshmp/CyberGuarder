
# ==================================================
# CYBERGUARDER - MACHINE LEARNING ENGINE
# ==================================================

import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report
)


# ==================================================
# TEMPORARY TRAINING DATASET
# Demonstration data - will be replaced with a
# larger, properly labelled dataset.
# ==================================================

TRAINING_DATA = [
    # Phishing examples
    ("Your account is suspended. Verify your password immediately.", "phishing"),
    ("Congratulations! You won a free prize. Claim it now.", "phishing"),
    ("Your bank account is blocked. Update your details.", "phishing"),
    ("Send your OTP to verify your account.", "phishing"),
    ("Urgent: Your payment failed. Click here to retry.", "phishing"),
    ("Your package is waiting. Pay the delivery fee now.", "phishing"),
    ("Your account will close today unless you verify.", "phishing"),
    ("You have won a lottery. Submit your bank details.", "phishing"),
    ("Unusual login detected. Confirm your password immediately.", "phishing"),
    ("Your credit card is locked. Verify your identity.", "phishing"),
    ("Claim your exclusive reward by entering your details.", "phishing"),
    ("Your subscription expires today. Update your payment.", "phishing"),
    ("You are selected for a cash reward. Pay a processing fee.", "phishing"),
    ("Your account has suspicious activity. Share your OTP.", "phishing"),
    ("Immediate action required to prevent account suspension.", "phishing"),
    ("Click the link to receive your free gift card.", "phishing"),
    ("Your tax refund is ready. Submit your banking information.", "phishing"),
    ("We detected a problem. Login to restore your account.", "phishing"),
    ("Your electricity connection will be disconnected. Pay now.", "phishing"),
    ("Verify your identity to unlock your account.", "phishing"),

    # Legitimate examples
    ("Your appointment is confirmed for tomorrow.", "legitimate"),
    ("Thank you for attending our meeting today.", "legitimate"),
    ("Your order has been shipped successfully.", "legitimate"),
    ("The college examination timetable is available.", "legitimate"),
    ("Your monthly bank statement is ready to view.", "legitimate"),
    ("Reminder: Your team meeting starts at 10 AM.", "legitimate"),
    ("Your payment receipt is available in your account.", "legitimate"),
    ("The library will remain open until 6 PM.", "legitimate"),
    ("Your application has been received successfully.", "legitimate"),
    ("The assignment submission deadline is Friday.", "legitimate"),
    ("Your train ticket booking is confirmed.", "legitimate"),
    ("Thank you for contacting customer support.", "legitimate"),
    ("Your monthly electricity bill is now available.", "legitimate"),
    ("The lecture notes have been uploaded.", "legitimate"),
    ("Your parcel has been delivered successfully.", "legitimate"),
    ("Please attend the scheduled project review.", "legitimate"),
    ("Your registration was completed successfully.", "legitimate"),
    ("The office will remain closed on Sunday.", "legitimate"),
    ("Your course certificate is ready.", "legitimate"),
    ("The meeting has been rescheduled to Monday.", "legitimate"),
]


# ==================================================
# MODEL TRAINING
# ==================================================

def build_model():

    model = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                lowercase=True,
                ngram_range=(1, 2),
                max_features=5000,
                sublinear_tf=True
            )
        ),
        (
            "classifier",
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=42
            )
        )
    ])

    return model


def train_model():

    dataframe = pd.DataFrame(
        TRAINING_DATA,
        columns=["message", "label"]
    )

    X = dataframe["message"]
    y = dataframe["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=42,
        stratify=y
    )

    model = build_model()

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    metrics = {
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(
            y_test,
            predictions,
            pos_label="phishing",
            zero_division=0
        ),
        "recall": recall_score(
            y_test,
            predictions,
            pos_label="phishing",
            zero_division=0
        ),
        "f1_score": f1_score(
            y_test,
            predictions,
            pos_label="phishing",
            zero_division=0
        ),
        "classification_report": classification_report(
            y_test,
            predictions,
            zero_division=0
        )
    }

    return model, metrics


# ==================================================
# MESSAGE PREDICTION
# ==================================================

def predict_message(model, message):

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        raise ValueError("Message cannot be empty.")

    prediction = model.predict([message])[0]

    probabilities = model.predict_proba([message])[0]

    classes = model.named_steps["classifier"].classes_

    confidence = {
        label: float(probability)
        for label, probability in zip(classes, probabilities)
    }

    return {
        "prediction": prediction,
        "confidence": confidence,
        "phishing_confidence": confidence.get("phishing", 0.0),
        "legitimate_confidence": confidence.get("legitimate", 0.0)
    }
