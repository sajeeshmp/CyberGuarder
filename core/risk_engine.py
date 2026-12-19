
# ==================================================
# CYBERGUARDER - RISK SCORING ENGINE
# ==================================================

SEVERITY_POINTS = {
    "Low": 5,
    "Medium": 10,
    "High": 20,
}


def calculate_risk(message_result, url_results):

    indicators = []
    seen_indicators = set()

    # Collect message indicators.
    for item in message_result.get("indicators", []):

        unique_key = ("Message", item["name"])

        # Avoid repeatedly scoring the same detection rule.
        if unique_key in seen_indicators:
            continue

        seen_indicators.add(unique_key)

        indicators.append({
            "source": "Message",
            "name": item["name"],
            "severity": item["severity"],
            "evidence": item["evidence"],
            "description": item["description"],
        })

    # Collect URL indicators.
    for url_result in url_results:

        for item in url_result.get("indicators", []):

            unique_key = (
                "URL",
                url_result.get("url", ""),
                item["name"]
            )

            if unique_key in seen_indicators:
                continue

            seen_indicators.add(unique_key)

            indicators.append({
                "source": "URL",
                "name": item["name"],
                "severity": item["severity"],
                "evidence": url_result.get("url", ""),
                "description": item["description"],
            })


    # Combined social engineering indicators.
    message_indicators = {
        item["name"]
        for item in indicators
        if item["source"] == "Message"
    }

    if {
        "Urgency and pressure",
        "Sensitive information request"
    }.issubset(message_indicators):

        indicators.append({
            "source": "Message",
            "name": "Combined social-engineering warning",
            "severity": "High",
            "evidence": "Urgency combined with a sensitive information request",
            "description": (
                "The message combines pressure to act with a "
                "request for confidential information. "
                "Independent verification is strongly recommended."
            )
        })

    # Calculate score.
    raw_score = sum(
        SEVERITY_POINTS.get(item["severity"], 0)
        for item in indicators
    )

    score = min(raw_score, 100)

    # Determine risk level.
    if score >= 70:
        risk_level = "Critical"
    elif score >= 45:
        risk_level = "High"
    elif score >= 20:
        risk_level = "Medium"
    elif score > 0:
        risk_level = "Low"
    else:
        risk_level = "No indicators detected"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "indicator_count": len(indicators),
        "indicators": indicators,
    }
