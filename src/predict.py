import sys
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "models" / "scam_classifier.pkl"

_model = None


def _load_model():
    global _model
    if _model is None:
        _model = joblib.load(MODEL_PATH)
    return _model


def analyze_message(message):
    if message is None or not str(message).strip():
        raise ValueError("Message cannot be empty.")

    model = _load_model()
    text = str(message).strip()
    proba = model.predict_proba([text])[0]
    classes = list(model.classes_)
    spam_index = classes.index(1)
    spam_score = round(float(proba[spam_index]) * 100.0, 2)

    if spam_score >= 50.0:
        prediction = "Potential Spam"
        action = "Do not click links or share personal details. Verify via official channels."
    else:
        prediction = "Likely Legitimate"
        action = "Remain cautious with unexpected requests."

    return {
        "prediction": prediction,
        "spam_score": spam_score,
        "recommended_action": action,
    }


def main():
    print("=" * 45)
    print("ScamShield AI - Message Detection")
    print("=" * 45)
    while True:
        try:
            message = input("\nEnter a message (or type exit): ")
        except (KeyboardInterrupt, EOFError):
            print("\nApplication closed.")
            return

        if message.strip().lower() == "exit":
            print("Application closed.")
            return

        if not message.strip():
            print("Empty input. Please type a message or 'exit'.")
            continue

        result = analyze_message(message)
        print("\n----- Analysis Result -----")
        print("Classification:", result["prediction"])
        print("Action:", result["recommended_action"])
        print(f"Model spam score: {result['spam_score']:.2f}%")
        print("---------------------------")


if __name__ == "__main__":
    main()