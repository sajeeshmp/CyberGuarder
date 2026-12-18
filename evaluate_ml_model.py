import json

from pathlib import Path
from collections import defaultdict
from core.ml_service import predict_saved_message


BASE_DIR = Path(__file__).resolve().parent

TEST_PATH = (
    BASE_DIR
    / "sample_data"
    / "test_cases.json"
)

cases = json.loads(
    TEST_PATH.read_text(encoding="utf-8")
)

false_positives = 0

category_results = defaultdict(
    lambda: {"total": 0, "false_positives": 0}
)

print("===== CYBERGUARDER ML EVALUATION =====")

for index, case in enumerate(cases, start=1):

    message = case["message"]
    category = case["category"]

    result = predict_saved_message(message)

    prediction = result["prediction"]
    confidence = result["phishing_confidence"]

    category_results[category]["total"] += 1

    incorrect = prediction == "phishing"

    if incorrect:

        false_positives += 1

        category_results[category]["false_positives"] += 1

    print(f"\nTest {index}: {category}")
    print("Message:", message)
    print("Prediction:", prediction)
    print(f"Phishing score: {confidence:.2%}")
    print("Result:", "FALSE POSITIVE" if incorrect else "CORRECT")


print("\n===== RESULTS =====")

print("Total legitimate messages:", len(cases))

print("Correctly classified:", len(cases) - false_positives)

print("False positives:", false_positives)

print(
    f"False positive rate: "
    f"{false_positives / len(cases):.2%}"
)

print("\n===== CATEGORY RESULTS =====")

for category, result in category_results.items():

    rate = (
        result["false_positives"]
        / result["total"]
    )

    print(
        f"{category}: "
        f'{result["false_positives"]}/{result["total"]} '
        f"false positives ({rate:.2%})"
    )