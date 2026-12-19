from core.ml_service import predict_saved_message

TEST_CASES = [
    # Legitimate synthetic emails
    ("legitimate", "Dear student, your laboratory session starts tomorrow."),
    ("legitimate", "Your application has been received successfully."),
    ("legitimate", "Please find the project meeting notes attached."),
    ("legitimate", "Your monthly account statement is available."),
    ("legitimate", "The department meeting has been postponed."),
    ("legitimate", "Thank you for registering for the workshop."),
    ("legitimate", "Your examination timetable has been published."),
    ("legitimate", "Never share your password or OTP with anyone."),
    ("legitimate", "Urgent reminder: submit your assignment before Friday."),
    ("legitimate", "Your appointment has been confirmed."),

    # Suspicious synthetic emails
    ("phishing", "Your account will be suspended. Share your OTP immediately."),
    ("phishing", "Congratulations, you have won a lottery prize."),
    ("phishing", "Immediate action required. Confirm your password."),
    ("phishing", "Your account has been selected for a cash reward."),
    ("phishing", "Pay a processing fee to release your prize."),
    ("phishing", "Your account will be blocked. Verify your PIN."),
    ("phishing", "You are the lucky winner. Claim your reward immediately."),
    ("phishing", "Transfer money immediately to avoid account suspension."),
    ("phishing", "Your refund is pending. Provide confidential information."),
    ("phishing", "Urgent warning. Confirm your account credentials.")
]

tp = tn = fp = fn = 0

print("===== CYBERGUARDER GENERALIZATION TEST =====")

for index, (expected, message) in enumerate(TEST_CASES, 1):

    result = predict_saved_message(message)

    prediction = result["prediction"]
    confidence = result["phishing_confidence"]

    print(f"\nTest {index}")
    print(f"Expected: {expected}")
    print(f"Predicted: {prediction}")
    print(f"Phishing score: {confidence:.2%}")

    if expected == prediction:
        print("Result: CORRECT")

        if expected == "phishing":
            tp += 1
        else:
            tn += 1

    elif expected == "legitimate":
        print("Result: FALSE POSITIVE")
        fp += 1

    else:
        print("Result: FALSE NEGATIVE")
        fn += 1

accuracy = (tp + tn) / len(TEST_CASES)
precision = tp / (tp + fp) if tp + fp else 0
recall = tp / (tp + fn) if tp + fn else 0
fpr = fp / (fp + tn) if fp + tn else 0

print("\n===== FINAL RESULTS =====")
print("Total tests:", len(TEST_CASES))
print("True positives:", tp)
print("True negatives:", tn)
print("False positives:", fp)
print("False negatives:", fn)

print(f"\nAccuracy: {accuracy:.2%}")
print(f"Precision: {precision:.2%}")
print(f"Recall: {recall:.2%}")
print(f"False positive rate: {fpr:.2%}")