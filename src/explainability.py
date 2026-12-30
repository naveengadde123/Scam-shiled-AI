def build_indicators(ml_score, url_result, sender_indicators, rule_indicators=None):
    indicators = []

    if ml_score >= 70:
        indicators.append(f"ML model flagged the text with high spam score ({ml_score:.1f}%)")
    elif ml_score >= 40:
        indicators.append(f"ML model showed moderate spam score ({ml_score:.1f}%)")

    if url_result:
        for ind in url_result.get("indicators", []):
            if ind not in indicators:
                indicators.append(ind)

    for ind in sender_indicators or []:
        if ind not in indicators:
            indicators.append(ind)

    for ind in rule_indicators or []:
        if ind not in indicators:
            indicators.append(ind)

    if not indicators:
        indicators.append("No strong phishing indicators detected")

    return indicators