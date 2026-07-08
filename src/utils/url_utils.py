# ✅ url_utils.py - AMÉLIORÉ
from urllib.parse import urlparse, unquote
import socket
from typing import Optional


def normalize_url(url: Optional[str], prefer_https: bool = True) -> Optional[str]:
    """
    Normalize URL to standard format.
    
    Args:
        url: URL to normalize
        prefer_https: If True, use https://, else http://
        
    Returns:
        Normalized URL or None if invalid
        
    Examples:
        normalize_url("google.com") → "https://google.com"
        normalize_url("  GOOGLE.COM  ") → "https://google.com"
        normalize_url(None) → None
    """
    try:
        # Handle None
        if url is None:
            return None
        
        # String conversion + normalization
        url = str(url).strip().lower()
        
        # Check empty
        if not url:
            return None
        
        # Remove URL encoding (if present)
        url = unquote(url)
        
        # Add HTTP if missing
        if not url.startswith(("http://", "https://")):
            scheme = "https://" if prefer_https else "http://"
            url = scheme + url
        
        # Parse URL
        parsed = urlparse(url)
        
        # Validate scheme
        if parsed.scheme not in ("http", "https"):
            return None
        
        # Validate netloc (domain exists)
        if not parsed.netloc:
            return None
        
        # Rebuild normalized URL
        normalized = parsed.geturl()
        
        return normalized
        
    except ValueError as e:
        # Specific URL parsing error
        print(f"URL parsing error: {e}")
        return None
    except Exception as e:
        # Other errors
        print(f"Unexpected error normalizing URL: {e}")
        return None


def validate_dns(url: str) -> bool:
    """
    Validate URL has valid DNS (domain exists).
    
    Args:
        url: URL to validate
        
    Returns:
        True if DNS valid, False otherwise
    """
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.replace("www.", "")
        
        # DNS lookup
        socket.gethostbyname(domain)
        return True
        
    except (socket.gaierror, OSError):
        return False


def extract_domain(url: str, remove_subdomain: bool = False) -> Optional[str]:
    """
    Extract domain from URL.
    
    Args:
        url: URL to extract domain from
        remove_subdomain: If True, return main domain only
        
    Returns:
        Domain string or None
        
    Examples:
        extract_domain("https://mail.google.com/search") → "mail.google.com"
        extract_domain("https://mail.google.com", remove_subdomain=True) → "google.com"
    """
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.replace("www.", "").lower()
        
        if remove_subdomain:
            # Get main domain (ex: mail.google.com → google.com)
            parts = domain.split(".")
            if len(parts) >= 2:
                domain = ".".join(parts[-2:])
        
        return domain
        
    except Exception:
        return None


def extract_path(url: str) -> Optional[str]:
    """
    Extract path from URL.
    
    Args:
        url: URL to extract path from
        
    Returns:
        Path string or None
    """
    try:
        parsed = urlparse(url)
        return parsed.path or "/"
    except Exception:
        return None


def extract_query(url: str) -> Optional[str]:
    """
    Extract query parameters from URL.
    
    Args:
        url: URL to extract query from
        
    Returns:
        Query string or None
    """
    try:
        parsed = urlparse(url)
        return parsed.query
    except Exception:
        return None