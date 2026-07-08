"""Lexical feature extraction for the HybridShield AI lexical module.

Implements exactly the sixteen descriptors of Table 2 of the paper.
This is the reference implementation used to produce the results reported
in the paper (Tables 4-5, Fig. 6) and in Supplementary Material S1.
"""

import math
import re
from typing import Dict, Optional
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "secure", "security", "verify", "verification",
    "account", "update", "confirm", "password", "banking", "bank", "paypal",
    "webscr", "invoice", "alert", "suspend", "free", "bonus",
)
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "info",
    "zip", "mov", "country", "stream", "icu", "cam",
}
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_TOKEN_RE = re.compile(r"[\/\.\-_?=&]+")

FEATURE_ORDER = [
    "url_length", "host_length", "path_length", "num_subdomains", "has_ip",
    "count_dash", "count_at", "count_percent", "count_qmark", "count_equal",
    "count_digits", "num_suspicious_kw", "host_entropy", "suspicious_tld",
    "num_tokens", "mean_token_len",
]


def calculate_entropy(text: str) -> float:
    """Shannon entropy of a string (bits per character)."""
    if not text:
        return 0.0
    n = len(text)
    counts: Dict[str, int] = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def extract_features(url: str) -> Optional[Dict[str, float]]:
    """Return the 16 lexical features of Table 2 for a raw URL string."""
    try:
        url = str(url)
        u = url if "://" in url else "http://" + url
        try:
            p = urlparse(u)
            host = p.netloc.split("@")[-1].split(":")[0].lower()
            path = (p.path or "") + ("?" + p.query if p.query else "")
        except Exception:
            host, path = "", url
        lo = url.lower()
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        tokens = [t for t in _TOKEN_RE.split(lo) if t]
        return {
            "url_length": len(url),
            "host_length": len(host),
            "path_length": len(path),
            "num_subdomains": max(host.count(".") - 1, 0),
            "has_ip": 1 if _IP_RE.match(host) else 0,
            "count_dash": url.count("-"),
            "count_at": url.count("@"),
            "count_percent": url.count("%"),
            "count_qmark": url.count("?"),
            "count_equal": url.count("="),
            "count_digits": sum(c.isdigit() for c in url),
            "num_suspicious_kw": sum(lo.count(k) for k in SUSPICIOUS_KEYWORDS),
            "host_entropy": calculate_entropy(host),
            "suspicious_tld": 1 if tld in SUSPICIOUS_TLDS else 0,
            "num_tokens": len(tokens),
            "mean_token_len": (sum(map(len, tokens)) / len(tokens)) if tokens else 0.0,
        }
    except Exception as e:  # pragma: no cover
        print(f"Error extracting features for URL {url}: {e}")
        return None
