import re
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "shorturl.at", "rb.gy", "cutt.ly",
    "tiny.cc", "lnkd.in", "t.ly", "shorte.st", "bl.ink"
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".click", ".work", ".gq", ".tk",
    ".ml", ".cf", ".ga", ".link", ".online", ".site", ".live"
}

SUSPICIOUS_WORDS = {
    "verify", "login", "secure", "account", "update", "kyc",
    "bank", "wallet", "refund", "reward", "prize", "free"
}

IP_HOST_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def extract_links(text):
    if not text:
        return []
    return list(dict.fromkeys(re.findall(r"https?://[^\s<>\"']+", text)))


def analyze_url(url):
    indicators = []
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
    except Exception:
        return {"url": url, "suspicious": True, "score": 50, "indicators": ["Malformed URL"]}

    score = 0

    if IP_HOST_RE.match(host):
        score += 35
        indicators.append("URL uses raw IP address instead of a domain")

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 25
        indicators.append("Suspicious top-level domain (TLD)")

    if host in SHORTENERS or any(host == s or host.endswith("." + s) for s in SHORTENERS):
        score += 20
        indicators.append("Shortened URL hides the real destination")

    if len(url) > 120:
        score += 15
        indicators.append("Unusually long URL")

    if url.count("-") >= 3:
        score += 10
        indicators.append("Many hyphens in URL host")

    if url.count(".") >= 4:
        score += 10
        indicators.append("Unusual number of subdomains")

    for word in SUSPICIOUS_WORDS:
        if word in host or word in path:
            score += 5
            indicators.append(f"URL contains sensitive keyword: '{word}'")
            break

    if parsed.scheme == "http":
        score += 5
        indicators.append("URL uses unencrypted HTTP")

    score = min(score, 100)
    return {
        "url": url,
        "host": host,
        "suspicious": score >= 25,
        "score": score,
        "indicators": indicators,
    }


def analyze_urls(text_or_links):
    if isinstance(text_or_links, str):
        links = extract_links(text_or_links)
    else:
        links = list(text_or_links or [])

    results = [analyze_url(u) for u in links]
    if results:
        url_score = max(r["score"] for r in results)
    else:
        url_score = 0

    indicators = []
    for r in results:
        for ind in r["indicators"]:
            if ind not in indicators:
                indicators.append(ind)

    return {
        "links_checked": len(links),
        "url_score": url_score,
        "suspicious_urls": [r["url"] for r in results if r["suspicious"]],
        "details": results,
        "indicators": indicators,
    }