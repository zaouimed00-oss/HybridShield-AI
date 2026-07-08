# ✅ models.py - AMÉLIORÉ
from urllib.parse import urlparse
from typing import Optional, Dict, Any

from src.database.db import get_connection


def save_scan(url: str, result: Dict[str, Any]) -> Optional[int]:
    """
    Save scan result to database.
    
    Args:
        url: URL scanned
        result: Dictionary from hybrid_detect()
        
    Returns:
        scan_id: ID of new scan (or None if error)
    """
    try:
        # Validate result fields
        required_fields = ["decision", "confidence", "risk_score", "lexical_score"]
        for field in required_fields:
            if field not in result:
                raise KeyError(f"Missing field in result: {field}")
        
        # Extract domain
        domain = urlparse(url).netloc.replace("www.", "")
        
        # Save to database
        with get_connection() as conn:
            cursor = conn.execute("""
                INSERT INTO scans (url, domain, decision, confidence, risk_score, lexical_score)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                url,
                domain,
                result["decision"],
                result["confidence"],
                result["risk_score"],
                result["lexical_score"]
            ))
            
            conn.commit()
            return cursor.lastrowid  # Return new scan ID
            
    except Exception as e:
        print(f"Error saving scan: {e}")
        return None


def get_scans(limit: int = 100) -> list:
    """
    Get recent scans from database.
    
    Args:
        limit: Maximum number of scans to return
        
    Returns:
        List of scan records
    """
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT id, url, domain, decision, confidence, risk_score, lexical_score, timestamp
            FROM scans
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,)).fetchall()
        
        return [dict(row) for row in rows]


def get_scans_by_domain(domain: str) -> list:
    """
    Get scans for specific domain.
    
    Args:
        domain: Domain to filter (ex: "google.com")
        
    Returns:
        List of scan records for domain
    """
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT id, url, domain, decision, confidence, risk_score, lexical_score, timestamp
            FROM scans
            WHERE domain = ?
            ORDER BY timestamp DESC
        """, (domain,)).fetchall()
        
        return [dict(row) for row in rows]


def get_scan_statistics() -> Dict[str, Any]:
    """
    Get scan statistics from database.
    
    Returns:
        Dictionary with statistics
    """
    with get_connection() as conn:
        # Total scans
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        
        # By decision
        safe = conn.execute("SELECT COUNT(*) FROM scans WHERE decision = 'SAFE'").fetchone()[0]
        suspicious = conn.execute("SELECT COUNT(*) FROM scans WHERE decision = 'SUSPICIOUS'").fetchone()[0]
        malicious = conn.execute("SELECT COUNT(*) FROM scans WHERE decision = 'MALICIOUS'").fetchone()[0]
        
        # Average risk
        avg_risk = conn.execute("SELECT AVG(risk_score) FROM scans").fetchone()[0]
        
        return {
            "total": total,
            "safe": safe,
            "suspicious": suspicious,
            "malicious": malicious,
            "avg_risk": avg_risk or 0
        }


def delete_scan(scan_id: int) -> bool:
    """
    Delete scan by ID.
    
    Args:
        scan_id: ID of scan to delete
        
    Returns:
        True if deleted, False if error
    """
    try:
        with get_connection() as conn:
            conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            conn.commit()
            return True
    except Exception as e:
        print(f"Error deleting scan: {e}")
        return False