# ✅ db.py - AMÉLIORÉ
import sqlite3
import os
from contextlib import contextmanager

# Configuration
DB_PATH = os.getenv("DB_PATH", "reports/scans.db")


@contextmanager
def get_connection():
    """
    Database connection avec context manager.
    Auto-close connection après usage.
    
    Usage:
        with get_connection() as conn:
            conn.execute("SELECT * FROM scans")
    """
    conn = None
    try:
        # Create directory if not exists
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        
        # Enable foreign keys
        conn.execute("PRAGMA foreign_keys = ON")
        
        yield conn
        
    except sqlite3.Error as e:
        print(f"Database error: {e}")
        if conn:
            conn.close()
        raise
        
    finally:
        if conn:
            conn.close()


def init_database():
    """
    Initialize database schema.
    Create tables if not exists.
    """
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT,
                decision TEXT NOT NULL 
                    CHECK(decision IN ('SAFE', 'SUSPICIOUS', 'MALICIOUS')),
                confidence INTEGER 
                    CHECK(confidence BETWEEN 0 AND 100),
                risk_score INTEGER 
                    CHECK(risk_score BETWEEN 0 AND 100),
                lexical_score REAL 
                    CHECK(lexical_score BETWEEN 0 AND 1),
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Create indexes for faster queries
        conn.execute("CREATE INDEX IF NOT EXISTS idx_domain ON scans(domain)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON scans(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_decision ON scans(decision)")
        
        conn.commit()