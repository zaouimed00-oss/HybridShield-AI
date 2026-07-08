import socket
from typing import Dict, Any
from urllib.parse import urlparse


def dns_analysis(url: str, timeout: float = 3.0) -> Dict[str, Any]:
    """
    Perform basic DNS analysis for a given URL.

    Returns:
        {
          "dns_exists": bool,
          "resolved_ip": str | None,
          "error": str | None
        }
    """
    result: Dict[str, Any] = {
        "dns_exists": False,
        "resolved_ip": None,
        "error": None,
    }

    try:
        parsed = urlparse(url)
        hostname = parsed.netloc.split(":")[0].replace("www.", "")

        if not hostname:
            result["error"] = "Empty hostname"
            return result

        # Set global default timeout for socket
        socket.setdefaulttimeout(timeout)

        ip_address = socket.gethostbyname(hostname)

        result["dns_exists"] = True
        result["resolved_ip"] = ip_address
        return result

    except socket.gaierror as e:
        # DNS lookup failed
        result["error"] = f"DNS resolution error: {e}"
        return result
    except socket.timeout:
        result["error"] = "DNS resolution timed out"
        return result
    except Exception as e:
        result["error"] = f"Unexpected DNS error: {e}"
        return result