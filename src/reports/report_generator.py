import json
import os
from datetime import datetime
from typing import Dict, Any, Optional

import pandas as pd


REPORTS_DIR = "reports/scans"


def _ensure_reports_dir() -> None:
    """Create reports directory if not exists."""
    os.makedirs(REPORTS_DIR, exist_ok=True)


def _build_filename(url: str, timestamp: Optional[datetime] = None) -> str:
    """
    Build a safe JSON filename for a given URL and timestamp.

    Example:
        scan_20260619_213045_google.com.json
    """
    if timestamp is None:
        timestamp = datetime.now()

    # Simplify URL for filename
    safe_url = (
        url.replace("https://", "")
        .replace("http://", "")
        .replace("/", "_")
        .replace(":", "_")
        .replace("?", "_")
        .replace("&", "_")
    )

    ts_str = timestamp.strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{ts_str}_{safe_url}.json"

    return os.path.join(REPORTS_DIR, filename)


def save_report(url: str, result: Dict[str, Any]) -> Optional[str]:
    """
    Save a scan result as JSON in reports/scans.

    Args:
        url: scanned URL
        result: dictionary from hybrid_detect()

    Returns:
        Path of saved JSON file, or None if error
    """
    try:
        _ensure_reports_dir()

        now = datetime.now()
        result_to_save = dict(result)  # shallow copy

        # Ensure timestamp field
        if "timestamp" not in result_to_save:
            result_to_save["timestamp"] = now.isoformat(timespec="seconds")

        # Ensure original URL field
        result_to_save["url"] = url

        path = _build_filename(url, now)

        with open(path, "w", encoding="utf-8") as f:
            json.dump(result_to_save, f, ensure_ascii=False, indent=2)

        return path

    except Exception as e:
        print(f"Error saving report: {e}")
        return None


def load_history(limit: Optional[int] = None) -> Optional[pd.DataFrame]:
    """
    Load scan history from JSON reports into a Pandas DataFrame.

    Args:
        limit: maximum number of files to load (most recent first).
               If None, load all.

    Returns:
        DataFrame with columns at least:
            url, decision, confidence, risk_score, lexical_score, timestamp
        or None if no files.
    """
    try:
        if not os.path.exists(REPORTS_DIR):
            return None

        files = [
            os.path.join(REPORTS_DIR, f)
            for f in os.listdir(REPORTS_DIR)
            if f.endswith(".json")
        ]

        if not files:
            return None

        # Sort by modification time (descending)
        files.sort(key=os.path.getmtime, reverse=True)

        if limit is not None and limit > 0:
            files = files[:limit]

        records = []
        for path in files:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)

                url = data.get("url")
                decision = data.get("decision")
                confidence = data.get("confidence")
                risk_score = data.get("risk_score")
                lexical_score = data.get("lexical_score")
                timestamp = data.get("timestamp")

                records.append(
                    {
                        "url": url,
                        "decision": decision,
                        "confidence": confidence,
                        "risk_score": risk_score,
                        "lexical_score": lexical_score,
                        "timestamp": timestamp,
                    }
                )
            except Exception as e:
                print(f"Error reading report {path}: {e}")

        if not records:
            return None

        df = pd.DataFrame(records)
        return df

    except Exception as e:
        print(f"Error loading history: {e}")
        return None