import re
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.gmail_reader import fetch_recent_emails
from src.predict import analyze_message
from src.database import save_detection
from src.url_analyzer import analyze_urls
from src.risk_engine import compute_risk
from src.explainability import build_indicators

TRUSTED_DOMAINS = {
    "linkedin.com", "facebookmail.com", "facebook.com",
    "github.com", "axis.bank.in", "indusind.com",
    "openai.com", "tm.openai.com", "kodekloud.com",
    "udemy.com", "moneyview.in", "airtel.com", "mailer.airtel.com",
    "google.com", "accounts.google.com", "microsoft.com"
}


def clean_email_text(subject, body):
    text = re.sub(r"<style[^>]*>.*?</style>", " ", body or "", flags=re.S | re.I)
    text = re.sub(r"<script[^>]*>.*?</script>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"&nbsp;", " ", text, flags=re.I)
    text = re.sub(r"\s+", " ", text)
    return f"{subject or ''} {text}".strip()


def extract_sender_domain(sender):
    if not sender:
        return ""
    match = re.search(r"@([A-Za-z0-9.-]+)", sender)
    if not match:
        return ""
    return match.group(1).lower().strip(">").strip()


def sender_domain_trust(sender_domain):
    if not sender_domain:
        return 0, ["Sender address has no valid domain"]
    for d in TRUSTED_DOMAINS:
        if sender_domain == d or sender_domain.endswith("." + d):
            return 90, []
    return 30, [f"Sender domain '{sender_domain}' is not in the trusted list"]


def detect_rule_indicators(text):
    indicators = []
    score = 0
    lower = (text or "").lower()
    urgent_terms = ["immediately", "urgent", "account blocked", "kyc", "verify now", "act now", "final notice"]
    for term in urgent_terms:
        if term in lower:
            indicators.append(f"Urgency or threat phrase detected: '{term}'")
            score += 15
            if score >= 60:
                break
    if "otp" in lower:
        indicators.append("Mentions OTP — banks never ask for OTP by email")
        score += 20
    return min(score, 100), indicators


def scan_daily_mail(max_results=20, query="newer_than:1d"):
    emails = fetch_recent_emails(max_results=max_results, query=query)
    print(f"Fetched {len(emails)} emails\n")

    suspicious = []
    for e in emails:
        text = clean_email_text(e["subject"], e["body"])
        ml = analyze_message(text)
        ml_score = ml.get("spam_score", 0)

        links = e.get("links", [])
        url_result = analyze_urls(links)

        sender_domain = extract_sender_domain(e.get("sender", ""))
        sender_trust, sender_inds = sender_domain_trust(sender_domain)

        rule_score, rule_inds = detect_rule_indicators(text)

        risk = compute_risk(
            ml_score=ml_score,
            url_score=url_result["url_score"],
            rule_score=rule_score,
            sender_trust=sender_trust,
        )

        indicators = build_indicators(
            ml_score=ml_score,
            url_result=url_result,
            sender_indicators=sender_inds,
            rule_indicators=rule_inds,
        )

        payload = {
            "prediction": ml.get("prediction"),
            "scam_category": "Email",
            "spam_score": ml_score,
            "risk_score": risk["risk_score"],
            "risk_level": risk["risk_level"],
            "suspicious_urls": url_result["suspicious_urls"][:5],
            "detected_indicators": indicators,
            "recommended_action": risk["recommended_action"],
        }

        try:
            detection_id = save_detection(text, "Email", payload)
        except Exception as exc:
            detection_id = None
            print(f"  [!] Could not save to MySQL: {exc}")

        print(
            f"[{payload['risk_level']:6}] risk={payload['risk_score']:5.2f}% "
            f"ml={payload['spam_score']:5.2f}% id={detection_id} | "
            f"{e['sender']} | {e['subject']}"
        )

        if payload["risk_level"] in ("High", "Medium"):
            suspicious.append((e, payload))

    print("\n" + "=" * 60)
    print(f"Suspicious emails: {len(suspicious)}")
    for e, p in suspicious:
        print("-" * 60)
        print("From:    ", e["sender"])
        print("Subject: ", e["subject"])
        print("Risk:    ", p["risk_level"], f"({p['risk_score']}%)")
        print("ML:      ", f"{p['spam_score']}%")
        print("Action:  ", p["recommended_action"])
        print("Indicators:")
        for ind in p["detected_indicators"]:
            print("  -", ind)


if __name__ == "__main__":
    scan_daily_mail(max_results=20, query="newer_than:1d")