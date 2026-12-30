import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.predict import analyze_message
from src.database import save_detection

SAMPLE = (
    "Your bank account will be blocked today. "
    "Complete your KYC immediately at https://bank-verify.example."
)


def main():
    result = analyze_message(SAMPLE)
    print("Prediction result:", result)

    payload = {
        "prediction": result.get("prediction"),
        "scam_category": result.get("scam_category", "Unknown"),
        "spam_score": result.get("spam_score"),
        "risk_score": result.get("risk_score"),
        "risk_level": result.get("risk_level", "Unknown"),
        "suspicious_urls": result.get("suspicious_urls", []),
        "detected_indicators": result.get("detected_indicators", []),
        "recommended_action": result.get("recommended_action", "Review manually."),
    }

    detection_id = save_detection(SAMPLE, "SMS", payload)
    print("Saved detection_id:", detection_id)


if __name__ == "__main__":
    main()