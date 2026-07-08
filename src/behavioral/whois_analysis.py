from datetime import datetime
from typing import Dict, Any, Optional

import requests
from urllib.parse import urlparse


def _parse_date(date_str: str) -> Optional[datetime]:
    """
    Try to parse a WHOIS/RDAP date string into datetime.
    """
    if not date_str:
        return None

    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(date_str, fmt)
        except ValueError:
            continue
    return None


def whois_analysis(url: str, timeout: float = 5.0) -> Dict[str, Any]:
    """
    Perform WHOIS / RDAP-style analysis via public HTTP APIs.

    Returns:
        {
          "domain": str | None,
          "domain_age_days": int | None,
          "creation_date": str | None,
          "whois_available": bool,
          "error": str | None
        }
    """
    result: Dict[str, Any] = {
        "domain": None,
        "domain_age_days": None,
        "creation_date": None,
        "whois_available": False,
        "error": None,
    }

    try:
        parsed = urlparse(url)
        domain = parsed.netloc.replace("www.", "").split(":")[0]
        result["domain"] = domain

        if not domain:
            result["error"] = "Empty domain"
            return result

        # Example using RDAP-like public service (you can swap to your own)
        # NOTE: For production, configure endpoint in settings, and handle rate limits.
        rdap_url = f"https://rdap.org/domain/{domain}"

        resp = requests.get(rdap_url, timeout=timeout)
        if resp.status_code != 200:
            result["error"] = f"RDAP HTTP {resp.status_code}"
            return result

        data = resp.json()

        # Extract registration date
        events = data.get("events", [])
        creation_str = None
        for ev in events:
            if ev.get("eventAction") in ("registration", "create"):
                creation_str = ev.get("eventDate")
                break

        if not creation_str:
            result["error"] = "No creation date in RDAP data"
            return result

        creation_dt = _parse_date(creation_str)
        if not creation_dt:
            result["error"] = "Unable to parse creation date"
            return result

        now = datetime.utcnow()
        age_days = (now - creation_dt).days

        result["whois_available"] = True
        result["creation_date"] = creation_dt.strftime("%Y-%m-%d")
        result["domain_age_days"] = age_days

        return result

    except requests.Timeout:
        result["error"] = "RDAP / WHOIS request timed out"
        return result
    except Exception as e:
        result["error"] = f"WHOIS analysis error: {e}"
        return result