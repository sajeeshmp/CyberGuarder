import tldextract
DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True
)
import re
import ipaddress
from urllib.parse import urlsplit, unquote


# ==================================================
# CYBERGUARDER - ADVANCED URL ANALYZER
# ==================================================

URL_PATTERN = re.compile(
    r"""(?i)\b(?:https?://|www\.)[^\s<>"']+"""
)

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
}

SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "password",
    "banking",
    "payment",
    "confirm",
}

# Brand names and their known official domains.
BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com"],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "amazon": ["amazon.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "whatsapp": ["whatsapp.com"],
    "linkedin": ["linkedin.com"],
    "youtube": ["youtube.com"],
    "sbi": ["sbi.co.in"],
    "icici": ["icicibank.com"],
}


def extract_urls(message):
    """Extract URLs without visiting them."""

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    matches = URL_PATTERN.findall(message)
    urls = []

    for item in matches:
        cleaned = item.rstrip(".,!?;:)]}")

        if cleaned:
            urls.append(cleaned)

    return list(dict.fromkeys(urls))


def edit_distance(first, second):
    """Calculate Levenshtein edit distance."""

    if len(first) < len(second):
        first, second = second, first

    previous = list(range(len(second) + 1))

    for i, char1 in enumerate(first):
        current = [i + 1]

        for j, char2 in enumerate(second):
            insertions = current[j] + 1
            deletions = previous[j + 1] + 1
            substitutions = previous[j] + (char1 != char2)

            current.append(
                min(insertions, deletions, substitutions)
            )

        previous = current

    return previous[-1]


def get_base_domain(hostname):
    """Extract the main domain label using offline suffix data."""

    extracted = DOMAIN_EXTRACTOR(hostname)

    return extracted.domain or hostname


def is_official_brand_domain(hostname, official_domains):
    """Check whether hostname is an official domain or its subdomain."""

    return any(
        hostname == domain or hostname.endswith("." + domain)
        for domain in official_domains
    )


def analyze_brand_impersonation(hostname, add_indicator):
    """Look for suspicious brand usage and lookalike domains."""

    labels = hostname.split(".")
    base_domain = get_base_domain(hostname)

    for brand, official_domains in BRANDS.items():

        # Ignore official domains and their legitimate subdomains.
        if is_official_brand_domain(hostname, official_domains):
            continue

        # Brand name appears somewhere in the hostname.
        if any(brand in label for label in labels):

            add_indicator(
                "Possible brand impersonation",
                "High",
                f"The hostname contains the brand name '{brand}' "
                "but does not match its known official domain."
            )

            return

        # Compare the main domain label with known brand names.
        distance = edit_distance(base_domain, brand)

        if distance == 1:
            add_indicator(
                "Possible lookalike domain",
                "High",
                f"The domain label '{base_domain}' closely resembles "
                f"the brand name '{brand}'."
            )

            return


def analyze_url(url):
    """
    Inspect URL structure and suspicious patterns.
    Does not open URLs or make network requests.
    """

    if not isinstance(url, str):
        raise TypeError("URL must be a string.")

    url = url.strip()

    if not url:
        return {
            "url": url,
            "valid": False,
            "indicators": [],
            "indicator_count": 0,
            "summary": "No URL provided."
        }

    candidate = url

    if candidate.lower().startswith("www."):
        candidate = "https://" + candidate

    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname

        if not hostname or parsed.scheme not in {"http", "https"}:
            raise ValueError("Invalid URL")

        hostname = hostname.lower().rstrip(".")

        if any(char.isspace() for char in hostname):
            raise ValueError("Invalid hostname")

        # Basic hostname label validation.
        if len(hostname) > 253:
            raise ValueError("Hostname too long")

        labels = hostname.split(".")

        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        ):
            raise ValueError("Invalid hostname label")

    except ValueError:
        return {
            "url": url,
            "valid": False,
            "indicators": [],
            "indicator_count": 0,
            "summary": "The supplied URL is invalid or unsupported."
        }

    indicators = []

    def add_indicator(name, severity, description):
        # Prevent duplicate warnings with the same name.
        if not any(item["name"] == name for item in indicators):
            indicators.append({
                "name": name,
                "severity": severity,
                "description": description
            })


    # Unencrypted HTTP connection warning.
    if parsed.scheme == "http":
        add_indicator(
            "Unencrypted HTTP connection",
            "Low",
            "This URL uses HTTP rather than HTTPS. "
            "Avoid entering sensitive information on an "
            "unencrypted connection. "
            "HTTP alone does not prove phishing."
        )

    # 1. IP address instead of a domain name.
    try:
        ipaddress.ip_address(hostname)

        add_indicator(
            "IP-based address",
            "High",
            "The website uses an IP address instead of a normal domain name."
        )

    except ValueError:
        pass

    # 2. URL shortener.
    if hostname in SHORTENERS:
        add_indicator(
            "URL shortener",
            "Medium",
            "The link uses a shortening service that hides its final destination."
        )

    # 3. Suspicious @ symbol.
    if "@" in parsed.netloc:
        add_indicator(
            "At-sign in URL",
            "High",
            "The URL contains an @ symbol, which can obscure the actual destination."
        )

    # 4. Unusually long hostname.
    if len(hostname) > 40:
        add_indicator(
            "Long hostname",
            "Low",
            "The hostname is unusually long and deserves closer inspection."
        )

    # 5. Many subdomains.
    if hostname.count(".") >= 4:
        add_indicator(
            "Multiple subdomains",
            "Medium",
            "The hostname contains several subdomain levels."
        )

    # 6. Sensitive-action keywords.
    decoded_url = unquote(url).lower()

    found_keywords = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in decoded_url
    ]

    if found_keywords:
        add_indicator(
            "Sensitive-action keywords",
            "Low",
            "The URL contains words associated with login, verification "
            "or payments: " + ", ".join(found_keywords)
        )

    # 7. Punycode and Unicode domain checks.
    if "xn--" in hostname:
        add_indicator(
            "Punycode domain",
            "Medium",
            "The domain uses encoded international characters. "
            "Inspect carefully for possible lookalikes."
        )

    try:
        if any(ord(char) > 127 for char in hostname):
            add_indicator(
                "Unicode hostname",
                "Medium",
                "The hostname contains non-ASCII characters. "
                "Some characters may visually resemble ordinary Latin letters."
            )
    except Exception:
        pass

    # 8. Non-standard port.
    try:
        port = parsed.port

        if port and port not in {80, 443}:
            add_indicator(
                "Non-standard port",
                "Medium",
                f"The URL uses port {port} instead of the usual web ports."
            )

    except ValueError:
        return {
            "url": url,
            "valid": False,
            "indicators": indicators,
            "indicator_count": len(indicators),
            "summary": "The URL contains an invalid port."
        }

    # 9. Brand impersonation and lookalike detection.
    analyze_brand_impersonation(hostname, add_indicator)

    # Final summary.
    if not indicators:
        summary = (
            "No known structural warning indicators were detected. "
            "This does not guarantee that the URL is safe."
        )
    else:
        summary = (
            f"Detected {len(indicators)} URL warning indicator(s). "
            "Further investigation is recommended."
        )

    return {
        "url": url,
        "valid": True,
        "hostname": hostname,
        "scheme": parsed.scheme,
        "indicators": indicators,
        "indicator_count": len(indicators),
        "summary": summary
    }
