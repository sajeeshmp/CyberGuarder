RECOMMENDATION_RULES = {

    "Urgency and pressure":
        "Pause and verify the request independently.",

    "Sensitive information request":
        "Never disclose your OTP, password, PIN or card details.",

    "Prize or reward claim":
        "Verify the reward through the organization's official website.",

    "Financial pressure":
        "Do not make payments until the request has been independently verified.",

    "Impersonation indicators":
        "Contact the organization through a trusted, official contact channel.",

    "Threatening language":
        "Avoid responding to threats. Seek help from a trusted person.",

    "Possible brand impersonation":
        "Access the organization's website directly instead of using the submitted link.",

    "Possible lookalike domain":
        "Confirm that the domain belongs to the organization it claims to represent.",

    "URL shortener":
        "Avoid opening shortened links from unknown or unexpected sources.",

    "Known phishing URL":
        "Do not interact with this link. Report it through a trusted reporting channel.",

    "IP-based address":
        "Verify the website's identity before entering any personal information.",

    "At-sign in URL":
        "Verify the actual website destination before interacting with the link."
}


def generate_recommendations(risk_result, ml_result=None):

    recommendations = []

    indicators = risk_result.get("indicators", [])

    risk_level = risk_result.get("risk_level", "")

    for indicator in indicators:

        name = indicator.get("name", "")

        if name in RECOMMENDATION_RULES:

            recommendations.append(
                RECOMMENDATION_RULES[name]
            )

    if risk_level in ["High", "Critical"]:

        recommendations.append(
            "Avoid interacting with the content until its authenticity is verified."
        )

        recommendations.append(
            "Consider reporting the suspicious content."
        )

    if ml_result and ml_result.get("prediction") == "phishing":

        recommendations.append(
            "The ML model flagged this message. Verify its authenticity independently."
        )

    if not recommendations:

        recommendations.append(
            "No specific warning-based action is recommended. Remain cautious."
        )

    recommendations.append(
        "A low risk score does not guarantee safety."
    )

    return list(dict.fromkeys(recommendations))