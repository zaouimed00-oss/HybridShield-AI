from typing import Dict, Any
from PIL import Image
import pytesseract
import os
import hashlib
import json


import os as _os
_win_tess = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
if _os.path.exists(_win_tess):
    pytesseract.pytesseract.tesseract_cmd = _win_tess
# On macOS/Linux, Tesseract is found automatically on the PATH.

PHISHING_KEYWORDS = [
    "login",
    "sign in",
    "password",
    "verify",
    "verification",
    "confirm",
    "account",
    "update account",
    "reset password",
    "bank",
    "secure",
    "payment",
    "credit card",
    "wallet",
    "urgent",
    "click here"
]
OCR_CACHE_DIR = "cache/ocr"

os.makedirs(
    OCR_CACHE_DIR,
    exist_ok=True
)
print(
    "OCR CACHE PATH =",
    os.path.abspath(OCR_CACHE_DIR)
)

def get_file_hash(path):

    with open(path, "rb") as f:
        return hashlib.md5(
            f.read()
        ).hexdigest()


def load_ocr_cache(file_hash):

    cache_file = os.path.join(
        OCR_CACHE_DIR,
        f"{file_hash}.json"
    )

    if os.path.exists(cache_file):

        with open(
            cache_file,
            "r",
            encoding="utf-8"
        ) as f:

            return json.load(f)

    return None


def save_ocr_cache(
    file_hash,
    result
):

    cache_file = os.path.join(
        OCR_CACHE_DIR,
        f"{file_hash}.json"
    )

    with open(
        cache_file,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            result,
            f,
            ensure_ascii=False,
            indent=2
        )

def ocr_analysis(screenshot_path: str) -> Dict[str, Any]:
    print("OCR RECEIVED:", screenshot_path)
    if not screenshot_path:
        return {
            "success": False,
            "phishing_keyword_count": 0,
            "ocr_score": 0,
            "error": "No screenshot path provided"
        }

    if not os.path.exists(screenshot_path):
        return {
            "success": False,
            "phishing_keyword_count": 0,
            "ocr_score": 0,
            "error": f"Screenshot not found: {screenshot_path}"
        }

    try:
        file_hash = get_file_hash(
            screenshot_path
        )

        cached = load_ocr_cache(
            file_hash
        )

        if cached:
            return cached
        image = Image.open(screenshot_path)

        text = pytesseract.image_to_string(image)

        text = text.lower()

        found_keywords = []

        for keyword in PHISHING_KEYWORDS:
            if keyword.lower() in text:
                found_keywords.append(keyword)

        keyword_count = len(found_keywords)

        ocr_score = min(keyword_count * 10, 100)

        result = {
            "success": True,
            "phishing_keyword_count": keyword_count,
            "ocr_score": ocr_score,
            "keywords_found": found_keywords,
            "extracted_text": text[:1000]
        }

        save_ocr_cache(
            file_hash,
            result
        )
        print("OCR CACHE SAVED:", file_hash)

        return result

    except Exception as e:
        print("OCR ERROR:", str(e))
        return {
            "success": False,
            "phishing_keyword_count": 0,
            "ocr_score": 0,
            "error": str(e)
        }