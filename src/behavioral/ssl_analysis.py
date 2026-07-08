import ssl
import socket
from typing import Dict, Any
from urllib.parse import urlparse


def ssl_analysis(url: str, timeout: float = 5.0) -> Dict[str, Any]:
    """
    Check basic SSL/TLS certificate information.

    Returns:
        {
          "ssl_valid": bool,
          "issuer": str | None,
          "subject": str | None,
          "not_before": str | None,
          "not_after": str | None,
          "error": str | None
        }
    """
    result: Dict[str, Any] = {
        "ssl_valid": False,
        "issuer": None,
        "subject": None,
        "not_before": None,
        "not_after": None,
        "error": None,
    }

    try:
        parsed = urlparse(url)
        hostname = parsed.netloc.split(":")[0].replace("www.", "")
        port = 443

        if not hostname:
            result["error"] = "Empty hostname"
            return result

        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        # Basic info
        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))

        result["subject"] = subject.get("commonName")
        result["issuer"] = issuer.get("commonName")

        # Validity dates
        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")
        result["not_before"] = not_before
        result["not_after"] = not_after

        result["ssl_valid"] = True
        return result

    except ssl.SSLError as e:
        result["error"] = f"SSL error: {e}"
        return result
    except (socket.timeout, OSError) as e:
        result["error"] = f"SSL connection error: {e}"
        return result
    except Exception as e:
        result["error"] = f"Unexpected SSL analysis error: {e}"
        return result