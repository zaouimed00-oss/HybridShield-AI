from typing import Dict, Any
from urllib.parse import urlparse
from pathlib import Path
import re
import os
import hashlib
import json

from playwright.sync_api import (
    sync_playwright,
    TimeoutError as PlaywrightTimeoutError
)


def browser_analysis(
    url: str,
    timeout: int = 15000
) -> Dict[str, Any]:

    result: Dict[str, Any] = {
        "status": "error",
        "final_url": url,
        "http_status": None,
        "num_forms": 0,
        "has_password_form": False,
        "dns_error": False,
        "ssl_error": False,
        "page_title": None,
        "screenshot_path": None,
        "redirect_count": 0,
        "error": None,
    }

    screenshot_dir = Path("reports/screenshots")
    screenshot_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    parsed = urlparse(url)

    safe_name = (
        parsed.netloc + parsed.path
    )

    safe_name = re.sub(
        r"[^a-zA-Z0-9_-]",
        "_",
        safe_name
    )

    safe_name = safe_name[:120]

    screenshot_path = screenshot_dir / f"{safe_name}.png"

    browser = None

    try:

        with sync_playwright() as p:

            browser = p.chromium.launch(
                headless=True,
                args=[
                    "--disable-blink-features=AutomationControlled"
                ]
            )

            context = browser.new_context(
                viewport={
                    "width": 1366,
                    "height": 768
                },
                ignore_https_errors=True,
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                )
            )

            page = context.new_page()

            response = page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=timeout
            )

            page.wait_for_timeout(2000)

            if response:

                result["http_status"] = response.status

                try:
                    result["redirect_count"] = len(
                        response.request.redirected_from
                    )
                except Exception:
                    result["redirect_count"] = (
                        0 if page.url == url else 1
                    )

            result["final_url"] = page.url

            try:
                result["page_title"] = page.title()
            except Exception:
                result["page_title"] = None

            result["num_forms"] = page.locator(
                "form"
            ).count()

            result["has_password_form"] = (
                page.locator(
                    'input[type="password"]'
                ).count() > 0
            )

            page.screenshot(
                path=str(screenshot_path),
                full_page=True
            )

            print(
                "SCREENSHOT FILE =",
                screenshot_path
            )

            print(
                "EXISTS =",
                screenshot_path.exists()
            )

            if screenshot_path.exists():

                result["screenshot_path"] = str(
                    screenshot_path
                )

            result["status"] = "success"

            context.close()

    except PlaywrightTimeoutError:

        result["error"] = (
            f"Page load timeout ({timeout} ms)"
        )

    except Exception as e:

        error_text = str(e)

        if (
            "ERR_NAME_NOT_RESOLVED" in error_text
            or "ERR_DNS" in error_text
            or "ENOTFOUND" in error_text
        ):
            result["dns_error"] = True

        if (
            "ERR_CERT" in error_text
            or "SSL" in error_text
            or "CERTIFICATE" in error_text
        ):
            result["ssl_error"] = True

        result["error"] = error_text

    finally:

        try:
            if browser:
                browser.close()
        except Exception:
            pass

    return result

