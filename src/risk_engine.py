def compute_risk(
    ml_score=0.0,
    url_score=0.0,
    rule_score=0.0,
    sender_trust=0.0,
):
    """
    Weighted hybrid risk score (0-100).
    ml_score: model spam_score 0-100
    url_score: from url_analyzer 0-100
    rule_score: scam category / keyword rule score 0-100
    sender_trust: 0-100 (100 = trusted sender reduces risk)
    """
    ml_score = max(0.0, min(100.0, float(ml_score or 0)))
    url_score = max(0.0, min(100.0, float(url_score or 0)))
    rule_score = max(0.0, min(100.0, float(rule_score or 0)))
    sender_trust = max(0.0, min(100.0, float(sender_trust or 0)))

    base = 0.35 * ml_score + 0.25 * url_score + 0.25 * rule_score + 0.15 * (100 - sender_trust)

    if base < 40:
        level = "Low"
        action = "No major phishing indicators found. Stay cautious with unexpected requests."
    elif base < 70:
        level = "Medium"
        action = "Verify the sender and avoid clicking links unless confirmed."
    else:
        level = "High"
        action = "Do not click links or share personal details. Delete or report as phishing."

    return {
        "risk_score": round(base, 2),
        "risk_level": level,
        "recommended_action": action,
    }