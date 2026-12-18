
from core.text_analyzer import analyze_message
from core.url_analyzer import extract_urls, analyze_url
from core.risk_engine import calculate_risk
from core.threat_intelligence import check_url_reputation


def analyze_input(message):

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        return {
            "success": False,
            "message": "Please provide a message to analyse.",
            "message_result": None,
            "urls_found": [],
            "url_results": [],
            "risk_result": None
        }

    # 1. Analyze message patterns.
    message_result = analyze_message(message)

    # 2. Extract URLs.
    urls_found = extract_urls(message)

    # 3. Analyze each URL.
    url_results = []

    for url in urls_found:

        url_result = analyze_url(url)

        if url_result["valid"]:

            # 4. Check against public threat intelligence.
            intelligence_result = check_url_reputation(url)

            url_result["threat_intelligence"] = intelligence_result

            # 5. Add a high-severity indicator for confirmed feed matches.
            if (
                intelligence_result["available"]
                and intelligence_result["matched"]
            ):
                url_result["indicators"].append({
                    "name": "Known phishing URL",
                    "severity": "High",
                    "description": (
                        "This URL exactly matches an entry "
                        "in the OpenPhish community feed."
                    )
                })

                url_result["indicator_count"] = len(
                    url_result["indicators"]
                )

        url_results.append(url_result)

    # 6. Calculate combined risk.
    risk_result = calculate_risk(
        message_result,
        url_results
    )

    return {
        "success": True,
        "message_result": message_result,
        "urls_found": urls_found,
        "url_results": url_results,
        "risk_result": risk_result
    }
