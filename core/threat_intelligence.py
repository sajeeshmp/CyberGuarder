import ipaddress
import re
import os
import time
import requests

from urllib.parse import urlsplit, urlunsplit


# ==================================================
# CYBERGUARDER - THREAT INTELLIGENCE ENGINE
# ==================================================

FEED_URL = (
    "https://openphish.com/feed.txt"
)

CACHE_FILE = os.path.join(
    os.path.dirname(__file__),
    "openphish_feed.txt"
)

CACHE_DURATION = 12 * 60 * 60  # 12 hours

REQUEST_TIMEOUT = 20


def normalize_url(url):

    if not isinstance(url, str):
        return ""

    url = url.strip()

    if not url:
        return ""

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return ""

    if "://" not in url:
        url = "https://" + url

    try:

        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"}:
            return ""

        if not parsed.hostname:
            return ""

        hostname = parsed.hostname.lower().rstrip(".")

        try:

            ip = ipaddress.ip_address(hostname)

            if ip.version == 6:
                netloc = f"[{ip}]"
            else:
                netloc = str(ip)

        except ValueError:

            hostname = hostname.encode("idna").decode("ascii")

            labels = hostname.split(".")

            if len(hostname) > 253:
                return ""

            if any(
                not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                    label
                )
                for label in labels
            ):
                return ""

            netloc = hostname

        port = parsed.port

        default_port = 443 if scheme == "https" else 80

        if port is not None and port != default_port:
            netloc = f"{netloc}:{port}"

        if "@" in parsed.netloc:
            user_info = parsed.netloc.rsplit("@", 1)[0]
            netloc = f"{user_info}@{netloc}"

        path = "" if parsed.path in {"", "/"} else parsed.path

        return urlunsplit((
            scheme,
            netloc,
            path,
            parsed.query,
            ""
        ))

    except (ValueError, UnicodeError):
        return ""
def load_cached_feed():
    """Read previously downloaded threat indicators."""

    if not os.path.exists(CACHE_FILE):
        return None

    try:
        age = time.time() - os.path.getmtime(CACHE_FILE)

        if age > CACHE_DURATION:
            return None

        with open(
            CACHE_FILE,
            "r",
            encoding="utf-8"
        ) as file:
            return {
                normalize_url(line)
                for line in file
                if normalize_url(line)
            }

    except OSError:
        return None


def download_feed():
    """
    Download the public OpenPhish community feed.
    Only contacts the trusted feed provider.
    Never contacts submitted URLs.
    """

    try:
        response = requests.get(
            FEED_URL,
            timeout=REQUEST_TIMEOUT,
            headers={
                "User-Agent": "CyberGuarder/1.0"
            }
        )

        response.raise_for_status()

        if len(response.content) > 10 * 1024 * 1024:
            return None, "Threat feed is unexpectedly large."

        feed_urls = {
            normalize_url(line)
            for line in response.text.splitlines()
            if normalize_url(line)
        }

        if not feed_urls:
            return None, "Threat feed returned no usable indicators."

        # Save the downloaded feed locally.
        os.makedirs(
            os.path.dirname(CACHE_FILE),
            exist_ok=True
        )

        with open(
            CACHE_FILE,
            "w",
            encoding="utf-8"
        ) as file:
            file.write("\n".join(sorted(feed_urls)))

        return feed_urls, None

    except requests.RequestException:
        return None, "Unable to download the threat feed."

    except OSError:
        return None, "Unable to save the local threat feed."


def get_threat_feed(force_refresh=False):
    """Get cached feed or download a fresh copy."""

    if not force_refresh:
        cached = load_cached_feed()

        if cached is not None:
            return cached, "Local cached feed"

    feed, error = download_feed()

    if feed is not None:
        return feed, "Freshly downloaded feed"

    # If download fails, try an older cached copy.
    if os.path.exists(CACHE_FILE):
        try:
            with open(
                CACHE_FILE,
                "r",
                encoding="utf-8"
            ) as file:
                old_feed = {
                    normalize_url(line)
                    for line in file
                    if normalize_url(line)
                }

            if old_feed:
                return old_feed, "Older cached feed"

        except OSError:
            pass

    return None, error


def check_url_reputation(url, force_refresh=False):
    """
    Compare a submitted URL against known phishing URLs.

    Exact URL matching only.
    """

    normalized = normalize_url(url)

    if not normalized:
        return {
            "available": False,
            "matched": False,
            "source": None,
            "message": "Invalid URL for threat-intelligence lookup."
        }

    feed, source = get_threat_feed(
        force_refresh=force_refresh
    )

    if feed is None:
        return {
            "available": False,
            "matched": False,
            "source": None,
            "message": source
        }

    matched = normalized in feed

    return {
        "available": True,
        "matched": matched,
        "source": source,
        "message": (
            "Exact match found in the OpenPhish community feed."
            if matched
            else "No exact match found in the OpenPhish community feed."
        )
    }
