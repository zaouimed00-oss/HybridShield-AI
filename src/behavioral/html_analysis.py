from typing import Dict, Any

import requests
from bs4 import BeautifulSoup


def html_analysis(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """
    Static HTML analysis for suspicious patterns.

    Returns:
        {
          "success": bool,
          "iframe_count": int,
          "hidden_inputs": int,
          "suspicious_js": bool,
          "js_risk_score": int,
          "error": str | None
        }
    """
    result: Dict[str, Any] = {
        "success": False,
        "iframe_count": 0,
        "hidden_inputs": 0,
        "suspicious_js": False,
        "js_risk_score": 0,
        "error": None,
    }

    try:
        resp = requests.get(url, timeout=timeout)
        if resp.status_code >= 400:
            result["error"] = f"HTTP error {resp.status_code}"
            return result

        soup = BeautifulSoup(resp.text, "html.parser")

        # Count iframes
        iframes = soup.find_all("iframe")
        result["iframe_count"] = len(iframes)

        # Count hidden inputs
        hidden_inputs = soup.find_all("input", {"type": "hidden"})
        result["hidden_inputs"] = len(hidden_inputs)

        # Very simple JS heuristics
        scripts = soup.find_all("script")
        js_risk = 0
        suspicious_patterns = [
            "onbeforeunload",
            "disableRightClick",
            "window.status",
            "display:none",
            "eval(",
        ]

        for s in scripts:
            text = s.get_text() or ""
            lower = text.lower()
            if any(pat.lower() in lower for pat in suspicious_patterns):
                js_risk += 5

        if js_risk > 0:
            result["suspicious_js"] = True
            result["js_risk_score"] = js_risk

        result["success"] = True
        return result

    except Exception as e:
        result["error"] = f"HTML analysis error: {e}"
        return result