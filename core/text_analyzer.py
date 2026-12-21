
import re


# ==================================================
# CYBERGUARDER - MESSAGE THREAT ANALYZER
# ==================================================

# Each rule looks for a specific suspicious pattern.
# A match is an indicator, not proof of a scam.

DETECTION_RULES = [
    {
        "name": "Urgency and pressure",
        "category": "Social Engineering",
        "severity": "Medium",
        "description": "The message pressures the recipient to act immediately.",
        "patterns": [
            r"\bact immediately\b",
            r"\bact now\b",
            r"\burgent action required\b",
            r"\bimmediate action (?:is )?required\b",
            r"\burgent\b[^\n]{0,80}\bimmediately\b",
            r"\bwithin \d+ hours?\b",
            r"\bwithin \d+ minutes?\b",
            r"\baccount.{0,25}(?:suspend|block|deactivat)",
            r"\bwill be suspended\b",
            r"\blast warning\b",
        ],
    },
    {
        "name": "Sensitive information request",
        "category": "Credential Theft",
        "severity": "High",
        "description": "The message may be requesting confidential information.",
        "patterns": [
            r"\bshare your otp\b",
            r"\bsend your otp\b",
            r"\benter your otp\b",
            r"\bprovide your otp\b",
            r"\bshare your password\b",
            r"\bconfirm your password\b",
            r"\bverify your pin\b",
            r"\benter your pin\b",
            r"\bcard details\b",
            r"\baccount credentials\b",
        ],
    },
    {
        "name": "Prize or reward claim",
        "category": "Fake Rewards",
        "severity": "Medium",
        "description": "The message uses a prize or reward claim that could be deceptive.",
        "patterns": [
            r"\byou have won\b",
            r"\byou are the winner\b",
            r"\bclaim your prize\b",
            r"\bclaim your reward\b",
            r"\bfree gift\b",
            r"\blucky winner\b",
            r"\bcongratulations.{0,40}(?:won|prize|reward)\b",
        ],
    },
    {
        "name": "Financial pressure",
        "category": "Financial Fraud",
        "severity": "High",
        "description": "The message uses payment or financial pressure.",
        "patterns": [
            r"\bpay immediately\b",
            r"\btransfer money\b",
            r"\bsend money now\b",
            r"\bpay a processing fee\b",
            r"\bpay to release\b",
            r"\brefund pending\b",
            r"\bpayment failed.{0,40}(?:click|verify|update)\b",
        ],
    },
    {
        "name": "Impersonation indicators",
        "category": "Impersonation",
        "severity": "Medium",
        "description": "The sender may be pretending to represent a trusted organisation.",
        "patterns": [
            r"\bwe are from your bank\b",
            r"\bbank support team\b",
            r"\bgovernment department\b",
            r"\bpolice department\b",
            r"\bcustoms department\b",
            r"\byour account has been selected\b",
        ],
    },
    {
        "name": "Threatening language",
        "category": "Threat and Intimidation",
        "severity": "High",
        "description": "The message uses threats or intimidation to influence the recipient.",
        "patterns": [
            r"\blegal action will be taken\b",
            r"\byou will be arrested\b",
            r"\byour account will be blocked\b",
            r"\bcase will be registered\b",
            r"\bpay or face\b",
            r"\bpolice will contact you\b",
        ],
    },
]



# Narrow recognition of complete safety-advice sentences.
SAFETY_ADVICE_PATTERN = re.compile(
    r"(?:^|(?<=[.!?])|(?<=\n))[ \t]*"
    r"(?:never|do not|don't)[ \t]+"
    r"(?:share|disclose|reveal|provide|send)[ \t]+"
    r"(?:your[ \t]+)?"
    r"(?:otp|password|pin|card details|account credentials)"
    r"(?:[ \t]+(?:and|or)[ \t]+(?:your[ \t]+)?"
    r"(?:otp|password|pin|card details|account credentials))*"
    r"[ \t]+(?:with|to)[ \t]+anyone[ \t]*"
    r"(?:[.!?](?=\s|$)|(?=$))",
    re.IGNORECASE
)


def analyze_message(message):
    """
    Analyse a message and return detected security indicators.

    This function does not prove that a message is malicious.
    It identifies patterns that may require further investigation.
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        return {
            "message_length": 0,
            "indicator_count": 0,
            "indicators": [],
            "summary": "No message was provided.",
        }

    safety_spans = [
        match.span()
        for match in SAFETY_ADVICE_PATTERN.finditer(message)
    ]

    indicators = []
    checked_matches = set()

    for rule in DETECTION_RULES:
        for pattern in rule["patterns"]:
            matches = re.finditer(
                pattern,
                message,
                flags=re.IGNORECASE
            )

            for match in matches:
                if (
                    rule['name'] == 'Sensitive information request'
                    and any(
                        start <= match.start()
                        and match.end() <= end
                        for start, end in safety_spans
                    )
                ):
                    continue

                matched_text = match.group(0).strip()
                unique_key = (
                    rule["name"],
                    matched_text.lower()
                )

                if unique_key in checked_matches:
                    continue

                checked_matches.add(unique_key)

                indicators.append({
                    "name": rule["name"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "evidence": matched_text,
                })

    count = len(indicators)

    if count == 0:
        summary = (
            "No known suspicious message patterns were detected. "
            "This does not guarantee that the message is safe."
        )
    else:
        summary = (
            f"Detected {count} suspicious indicator(s). "
            "Further investigation is recommended."
        )

    return {
        "message_length": len(message),
        "indicator_count": count,
        "indicators": indicators,
        "summary": summary,
    }
