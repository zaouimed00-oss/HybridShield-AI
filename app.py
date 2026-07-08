#!/usr/bin/env python3
"""HybridShield AI - Main entry point.

Usage:
    streamlit run app.py          # launch the web interface (recommended)
    python app.py --url <URL>     # scan a single URL from the command line
"""

import sys


def _cli() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="HybridShield AI - scan a URL")
    parser.add_argument("--url", type=str, required=True, help="URL to scan")
    args = parser.parse_args()

    from src.pipeline.hybrid_detector import hybrid_detect

    result = hybrid_detect(args.url)
    print(f"Decision : {result['decision']}")
    print(f"Risk     : {result['risk_score']}/100")


# When executed with `streamlit run app.py`, Streamlit runs this file top to
# bottom, so we simply load the dashboard UI. When executed with
# `python app.py --url ...`, we fall back to the command-line scanner.
if "--url" in sys.argv:
    _cli()
else:
    import runpy
    runpy.run_path("dashboard.py", run_name="__main__")
