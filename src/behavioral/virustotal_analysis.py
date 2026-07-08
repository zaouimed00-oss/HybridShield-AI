import os
from typing import Dict, Any
import requests
import base64


API_KEY = os.environ.get("VT_API_KEY", "")


def virustotal_analysis(url: str) -> Dict[str, Any]:
    print("VIRUSTOTAL STARTED:", url)
    result = {
        "success": False,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "reputation": 0,
        "error": None
    }

    try:

        url_id = base64.urlsafe_b64encode(
            url.encode()
        ).decode().strip("=")

        headers = {
            "x-apikey": API_KEY
        }

        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=15
        )

        print("VT STATUS =", response.status_code)
        print("VT RESPONSE =", response.text[:1000])

        if response.status_code != 200:

            result["error"] = (
                f"VirusTotal HTTP {response.status_code}"
            )

            return result

        data = response.json()

        stats = (
            data["data"]
            ["attributes"]
            ["last_analysis_stats"]
        )

        result["success"] = True

        result["malicious"] = stats.get(
            "malicious",
            0
        )

        result["suspicious"] = stats.get(
            "suspicious",
            0
        )

        result["harmless"] = stats.get(
            "harmless",
            0
        )

        result["undetected"] = stats.get(
            "undetected",
            0
        )

        result["reputation"] = (
            data["data"]
            ["attributes"]
            .get("reputation", 0)
        )

        return result

    except Exception as e:

        result["error"] = str(e)

        return result