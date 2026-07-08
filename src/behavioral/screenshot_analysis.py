from playwright.sync_api import sync_playwright
from urllib.parse import urlparse

import pytesseract
from PIL import Image
import os


PHISHING_WORDS = [
    "login",
    "sign in",
    "verify",
    "password",
    "account",
    "paypal",
    "bank",
    "confirm",
    "secure"
]


def screenshot_analysis(url):

    try:

        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        parsed = urlparse(url)

        domain = parsed.netloc.replace(":", "_")

        os.makedirs(
            "reports/screenshots",
            exist_ok=True
        )

        screenshot_path = (
            f"reports/screenshots/{domain}.png"
        )

        with sync_playwright() as p:

            browser = p.chromium.launch(
                headless=True
            )

            try:

                page = browser.new_page(

                    user_agent=(
                        "Mozilla/5.0 "
                        "(Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 "
                        "(KHTML, like Gecko) "
                        "Chrome/125.0.0.0 Safari/537.36"
                    )

                )

                page.goto(
                    url,
                    timeout=30000,
                    wait_until="domcontentloaded"
                )

                page.screenshot(
                    path=screenshot_path,
                    full_page=True
                )

                title = page.title()

            finally:

                browser.close()

        # =====================
        # OCR
        # =====================

        image = Image.open(
            screenshot_path
        )

        extracted_text = (
            pytesseract.image_to_string(image)
        )

        text_lower = extracted_text.lower()

        found_words = []

        ocr_score = 0

        for word in PHISHING_WORDS:

            if word in text_lower:

                found_words.append(word)

                ocr_score += 1

        return {

            "success": True,

            "title": title,

            "screenshot_path": screenshot_path,

            "detected_text": extracted_text[:500],

            "phishing_keywords": found_words,

            "phishing_keyword_count": len(
                found_words
            ),

            "ocr_score": ocr_score
        }

    except Exception as e:

        return {

            "success": False,

            "title": None,

            "screenshot_path": None,

            "detected_text": "",

            "phishing_keywords": [],

            "phishing_keyword_count": 0,

            "ocr_score": 0,

            "error": str(e)
        }


if __name__ == "__main__":

    url = input(
        "Enter URL: "
    )

    result = screenshot_analysis(
        url
    )

    print(
        "\n=== SCREENSHOT ANALYSIS ===\n"
    )

    for k, v in result.items():

        print(
            f"{k}: {v}"
        )