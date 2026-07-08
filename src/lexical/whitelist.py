import json
import os
from typing import Set
from urllib.parse import urlparse


def load_trusted_domains() -> Set[str]:
    """
    Load trusted domains from config file.

    Returns:
        Set[str]: trusted domains
    """

    config_path = "config/trusted_domains.json"

    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                config = json.load(f)

            domains = config.get("trusted_domains", [])

            return {
                domain.strip().lower()
                for domain in domains
            }

        except Exception:
            pass

    return {
        "google.com",
        "facebook.com",
        "github.com",
        "paypal.com",
        "amazon.com",
        "microsoft.com",
        "apple.com",
        "linkedin.com",
        "instagram.com",
        "youtube.com",
        "openai.com",
        "wikipedia.org",
        "stackoverflow.com",
        "cnn.com",
        "twitter.com",
        "netflix.com",
        "spotify.com",
        "adobe.com",
        "ibm.com",
        "intel.com",
        "nvidia.com",
        "oracle.com",
        "cloudflare.com",
        "zoom.us",
        "slack.com",
        "dropbox.com",
        "reddit.com",
        "tumblr.com"
    }


TRUSTED_DOMAINS = load_trusted_domains()


def extract_domain(url: str) -> str:
    """
    Extract normalized domain from URL.
    """

    try:
        parsed = urlparse(url)

        domain = parsed.netloc.lower()

        if ":" in domain:
            domain = domain.split(":")[0]

        if domain.startswith("www."):
            domain = domain[4:]

        return domain

    except Exception:
        return ""


def is_trusted(url: str) -> bool:
    """
    Check if URL belongs to a trusted domain.

    Examples:
        https://google.com              -> True
        https://mail.google.com         -> True
        https://google-security.com     -> False
        https://paypal-secure-login.xyz -> False
    """

    domain = extract_domain(url)

    if not domain:
        return False

    # Exact match

    if domain in TRUSTED_DOMAINS:
        return True

    # Valid subdomains only

    for trusted_domain in TRUSTED_DOMAINS:

        if domain.endswith("." + trusted_domain):
            return True

    return False

