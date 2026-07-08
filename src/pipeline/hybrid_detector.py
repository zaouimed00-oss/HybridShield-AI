import time
import re
from rapidfuzz import fuzz
from typing import Dict, Any

from urllib.parse import urlparse
from src.lexical.predict_lexical import predict
from src.lexical.whitelist import is_trusted
from src.behavioral.dns_analysis import dns_analysis
from src.behavioral.whois_analysis import whois_analysis
from src.behavioral.ssl_analysis import ssl_analysis
from src.behavioral.browser_analysis import browser_analysis
from src.behavioral.html_analysis import html_analysis
from src.behavioral.ocr_analysis import ocr_analysis
from src.utils.url_utils import normalize_url, extract_domain
from src.database.models import save_scan
from src.reports.report_generator import save_report
from concurrent.futures import ThreadPoolExecutor
from src.behavioral.virustotal_analysis import virustotal_analysis
from src.config.constants import *
from src.utils.logger import logger

def hybrid_detect(raw_url: str) -> Dict[str, Any]:
    """

    Hybrid Multi-Layer Phishing Detection Pipeline

    Pipeline:
        1) URL Normalization & Validation
        2) Trusted Domain / Whitelist Verification
        3) Domain Heuristic Analysis
           - Suspicious keywords
           - Suspicious TLDs
           - Hyphen analysis
           - Domain length
           - Subdomain analysis
        4) Brand Impersonation Detection (RapidFuzz)
        5) Lexical Machine Learning Classification
        6) Parallel Security Analysis:
           - DNS Resolution
           - WHOIS / RDAP
           - SSL/TLS Certificate
           - Browser Behavioral Analysis
           - HTML & JavaScript Analysis
           - VirusTotal Reputation Analysis
        7) OCR Screenshot & Visual Phishing Detection
        8) Hybrid Risk Scoring Engine
        9) Final Decision & Confidence Estimation
        10) Report & Database Persistence

    Returns:
    {
        "decision": "SAFE" | "SUSPICIOUS" | "MALICIOUS",
        "confidence": int(0-100),
        "risk_score": int(0-100),
        "lexical_score": float(0-1),
        "trusted": bool,
        "reasons": [str, ...],
        "dns": {...},
        "whois": {...},
        "ssl": {...},
        "browser": {...},
        "html": {...},
        "screenshot": {...},
        "virustotal": {...},
        "processing_time_ms": int
    }
    """
    start_time = time.time()
    logger.info(f"Starting analysis for URL: {raw_url}")
    reasons = []
    risk = 0
    lexical_score = 0.0
    trusted = False

    # ======================================================
    # 1. Normalize URL
    # ======================================================
    url = normalize_url(raw_url)

    if not url:
        logger.warning("Invalid URL received.")
        return {
            "decision": "MALICIOUS",
            "confidence": 99,
            "risk_score": 100,
            "lexical_score": 1.0,
            "trusted": False,
            "reasons": ["Invalid URL format"],

            "dns": {
                "dns_exists": False,
                "resolved_ip": None
            },

            "whois": {
                "domain": None,
                "domain_age_days": None,
                "creation_date": None,
                "whois_available": False,
                "error": "Invalid URL"
            },

            "ssl": {
                "ssl_valid": False,
                "issuer": None,
                "error": "Invalid URL"
            },

            "browser": {
                "status": "error",
                "error": "Invalid URL"
            },

            "html": {
                "success": False,
                "error": "Invalid URL"
            },

            "screenshot": {
                "success": False,
                "error": "Invalid URL"
            },

            "virustotal": {
                "success": False,
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "error": "Invalid URL"
            },

            "processing_time_ms": 0
        }


    parsed = urlparse(url)
    domain = extract_domain(url, remove_subdomain=False) or parsed.netloc

    domain_lower = domain.lower()

    # ======================================================
    # 2. Whitelist / Trusted domain
    # ======================================================

    try:
        trusted = is_trusted(url)
        logger.info(f"Trusted domain: {trusted}")
    except Exception:
        trusted = False

    if trusted:
        reasons.append(f"Trusted domain detected: {domain}")

    suspicious_keywords = SUSPICIOUS_KEYWORDS

    brand_similarity_list = BRANDS

    suspicious_tlds = SUSPICIOUS_TLDS


    # ======================================================
    # DOMAIN HEURISTICS
    # ======================================================

    hyphen_count = domain_lower.count("-")

    if hyphen_count >= 2:
        risk += RISK_MULTIPLE_HYPHENS
        reasons.append(
            f"Multiple hyphens detected in domain ({hyphen_count})"
        )

    # suspicious keywords in domain

    matched_keywords = [
        keyword
        for keyword in suspicious_keywords
        if keyword in domain_lower
    ]

    trusted_domain = any(
        domain_lower == d
        or domain_lower.endswith("." + d)
        for d in TRUSTED_DOMAINS
    )

    if matched_keywords and not trusted:
        keyword_risk = min(
            len(matched_keywords) * RISK_DOMAIN_KEYWORD,
            RISK_DOMAIN_KEYWORD_MAX
        )

        risk += keyword_risk

        reasons.append(
            "Suspicious keywords in domain: "
            + ", ".join(matched_keywords)
        )
    
    # ======================================================
    # ADVANCED BRAND IMPERSONATION DETECTION
    # ======================================================

    best_brand = None
    best_score = 0

    # Skip brand similarity for trusted domains
    if not trusted:

        domain_core = domain_lower

        if domain_core.startswith("www."):
            domain_core = domain_core[4:]

        # Remove TLD
        parts = domain_core.split(".")

        if len(parts) >= 2:
            domain_core = ".".join(parts[:-1])

        tokens = []

        for part in domain_core.split("."):
            tokens.extend(
                re.split(r"[-_0-9]+", part)
            )

        tokens.append(domain_core)

        for brand in brand_similarity_list:

            for token in tokens:

                if not token:
                    continue

                similarity = fuzz.ratio(token, brand)

                if similarity > best_score:
                    best_score = similarity
                    best_brand = brand

        if best_brand and best_score >= BRAND_SIMILARITY_THRESHOLD:

            trusted_brand_domain = (
                domain_lower == f"{best_brand}.com"
                or domain_lower.endswith(f".{best_brand}.com")
                or domain_lower == f"{best_brand}.org"
                or domain_lower.endswith(f".{best_brand}.org")
                or domain_lower == f"{best_brand}.net"
                or domain_lower.endswith(f".{best_brand}.net")
            )

            if not trusted_brand_domain:

                if best_score >= BRAND_SIMILARITY_VERY_HIGH:
                    risk += RISK_BRAND_HIGH

                elif best_score >= BRAND_SIMILARITY_HIGH:
                    risk += RISK_BRAND_MEDIUM

                else:
                    risk += RISK_BRAND_LOW

                reasons.append(
                    f"Potential brand impersonation: "
                    f"{best_brand} "
                    f"(similarity {best_score:.0f}%)"
                )

    # suspicious TLD

    matched_tld = next(
        (
            tld
            for tld in suspicious_tlds
            if domain_lower.endswith(tld)
        ),
        None
    )

    if matched_tld:
        risk += RISK_SUSPICIOUS_TLD

        reasons.append(
            f"Suspicious top-level domain detected ({matched_tld})"
        )

    # excessive domain length

    if len(domain_lower) > MAX_DOMAIN_LENGTH:
        risk += RISK_LONG_DOMAIN

        reasons.append(
            "Unusually long domain name"
        )

    # many subdomains

    subdomain_count = domain_lower.count(".")

    if subdomain_count >= MAX_SUBDOMAINS:
        risk += RISK_MANY_SUBDOMAINS

        reasons.append(
            "Multiple nested subdomains detected"
        )

   

    # ======================================================
    # 3. MACHINE LEARNING LEXICAL CLASSIFIER
    # ======================================================

    if not trusted:
    #cause : Lexical analysis skipped because domain is trusted
        try:

            ml_result = predict(url)

            if (
                ml_result
                and ml_result["prediction"] != "ERROR"
            ):

                lexical_score = float(
                    ml_result["score"]
                )

                if lexical_score >= 0.95:

                    risk += RISK_LEXICAL_EXTREME

                    reasons.append(
                        f"Lexical model extremely suspicious ({lexical_score:.2f})"
                    )

                elif lexical_score >= 0.85:

                    risk += RISK_LEXICAL_HIGH

                    reasons.append(
                        f"Lexical model high risk ({lexical_score:.2f})"
                    )

                elif lexical_score >= 0.70:

                    risk += RISK_LEXICAL_MEDIUM

                    reasons.append(
                        f"Lexical model suspicious ({lexical_score:.2f})"
                    )

                elif lexical_score >= 0.50:

                    risk += RISK_LEXICAL_LOW

                    reasons.append(
                        f"Lexical model moderate risk ({lexical_score:.2f})"
                    )

                else:

                    reasons.append(
                        f"Lexical model considers URL mostly safe ({lexical_score:.2f})"
                    )

        except Exception as e:

            lexical_score = 0.0
            logger.error(f"ML classifier failed: {e}")
            reasons.append(
                f"ML classifier error: {e}"
            )

    else:

        lexical_score = 0.0

        reasons.append(
            "Lexical analysis skipped for trusted domain"
        )
    # ======================================================
    # 4-8. PARALLEL ANALYSIS
    # ======================================================

    with ThreadPoolExecutor(max_workers=6) as executor:

        dns_future = executor.submit(
            dns_analysis,
            url
        )

        whois_future = executor.submit(
            whois_analysis,
            url
        )

        ssl_future = executor.submit(
            ssl_analysis,
            url
        )

        browser_future = executor.submit(
            browser_analysis,
            url
        )

        html_future = executor.submit(
            html_analysis,
            url
        )

        vt_result_future = executor.submit(
            virustotal_analysis,
            url
        )

        try:
            dns_result = dns_future.result(timeout=10)
        except Exception as e:
            logger.error(f"DNS analysis failed: {e}")
            dns_result = {
                "dns_exists": False,
                "resolved_ip": None,
                "error": str(e)
            }

        trusted_dns = (
            trusted
            and dns_result.get("dns_exists", False)
        )

        try:
            whois_result = whois_future.result(timeout=15)
        except Exception as e:
            logger.error(f"WHOIS analysis failed: {e}")
            whois_result = {
                "domain": domain,
                "domain_age_days": None,
                "creation_date": None,
                "whois_available": False,
                "error": str(e)
            }

        try:
            ssl_result = ssl_future.result(timeout=10)
        except Exception as e:
            logger.error(f"SSL analysis failed: {e}")
            ssl_result = {
                "ssl_valid": False,
                "issuer": None,
                "error": str(e)
            }

        try:
            browser_result = browser_future.result(timeout=30)
        except Exception as e:
            logger.error(f"Browser analysis failed: {e}")
            browser_result = {
                "status": "error",
                "error": str(e)
            }

        try:
            html_result = html_future.result(timeout=20)
        except Exception as e:
            logger.error(f"HTML analysis failed: {e}")
            html_result = {
                "success": False,
                "error": str(e)
            }
        try:
            vt_result = vt_result_future.result(timeout=30)

        except Exception as e:
            logger.error(f"VirusTotal analysis failed: {e}")
            vt_result = {
                "success": False,
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "error": str(e)
            }

        if vt_result.get("success", False):

            malicious = vt_result.get(
                "malicious",
                0
            )

            suspicious = vt_result.get(
                "suspicious",
                0
            )

            if malicious >= 10:

                risk += RISK_VT_HIGH

                reasons.append(
                    f"VirusTotal flagged by {malicious} security engines"
                )

            elif malicious >= 5:

                risk += RISK_VT_MEDIUM

                reasons.append(
                    f"VirusTotal suspicious ({malicious} detections)"
                )

            elif malicious > 0:

                risk += RISK_VT_LOW

                reasons.append(
                    f"VirusTotal detected {malicious} malicious engine(s)"
                )

            elif suspicious >= 5:

                risk += RISK_VT_SUSPICIOUS

                reasons.append(
                    f"VirusTotal reported {suspicious} suspicious engine(s)"
                )

    # ======================================================
    # DNS SCORING
    # ======================================================

    if not dns_result.get("dns_exists", False):

        if trusted:


            reasons.append(
                "Trusted subdomain does not resolve"
            )

        else:

            risk += RISK_DNS_FAILURE

            reasons.append(
                "DNS resolution failed (domain may not exist)"
            )

    # ======================================================
    # WHOIS SCORING
    # ======================================================

    if whois_result.get("whois_available", False):

        age_days = whois_result.get(
            "domain_age_days"
        )

        if age_days is not None:

            if age_days < 7:
                risk += RISK_DOMAIN_AGE_7_DAYS
                reasons.append(
                    "Domain younger than 7 days"
                )

            elif age_days < 30:
                risk += RISK_DOMAIN_AGE_30_DAYS
                reasons.append(
                    "Domain younger than 30 days"
                )

            elif age_days < 180:
                risk += RISK_DOMAIN_AGE_180_DAYS
                reasons.append(
                    "Domain younger than 6 months"
                )

            elif age_days > 3650:
                risk = max(risk - RISK_OLD_DOMAIN_BONUS, 0)

                reasons.append(
                    "Domain older than 10 years"
                )

    else:

        if not trusted:
            risk += RISK_WHOIS_UNAVAILABLE

            reasons.append(
                "WHOIS / RDAP unavailable"
            )

    # ======================================================
    # SSL SCORING
    # ======================================================

    if not ssl_result.get("ssl_valid", False):

        if trusted_dns and not dns_result.get("dns_exists", False):

            reasons.append(
                "SSL check skipped because trusted subdomain does not resolve"
            )

        else:

            risk += RISK_INVALID_SSL

            reasons.append(
                "Invalid or missing SSL/TLS certificate"
            )

    else:

        reasons.append(
            "Valid SSL/TLS certificate present"
        )

    # ======================================================
    # BRAND + SSL COMBINATION
    # ======================================================

    try:

        impersonation_detected = (
            best_score >= BRAND_SIMILARITY_THRESHOLD
            and not trusted_domain
        )

        if (
            impersonation_detected
            and not ssl_result.get("ssl_valid", False)
        ):

            risk += RISK_BRAND_SSL

            reasons.append(
                "Brand impersonation combined with invalid SSL"
            )

    except Exception as e:
        logger.warning(f"Brand/SSL combination skipped: {e}")

    # ======================================================
    # BROWSER SCORING
    # ======================================================

    if browser_result.get("status") == "success":

        final_url = browser_result.get(
            "final_url",
            url
        )

        if final_url != url and not trusted_domain:

            risk += RISK_REDIRECT

            reasons.append(
                "Redirect detected"
            )

        if (
            browser_result.get("has_password_form")
            and not trusted_dns
        ):
            risk += RISK_PASSWORD_FORM

            reasons.append(
                "Password form detected"
            )

        if browser_result.get(
            "num_forms",
            0
        ) > 3:

            risk += RISK_MULTIPLE_FORMS

            reasons.append(
                "Multiple forms detected"
            )

    else:
        if (
            not trusted_dns
            and not browser_result.get("dns_error", False)
        ):

            risk += RISK_BROWSER_FAILURE

            reasons.append(
                "Browser analysis failed"
            )

    # ======================================================
    # HTML SCORING
    # ======================================================

    if html_result.get("success", False):

        if html_result.get(
            "iframe_count",
            0
        ) > 3:

            risk += RISK_IFRAMES

            reasons.append(
                "High number of iframes"
            )

        if html_result.get(
            "hidden_inputs",
            0
        ) > 10:

            risk += RISK_HIDDEN_INPUTS

            reasons.append(
                "Many hidden inputs"
            )

        if (
            html_result.get("suspicious_js")
            and not trusted_domain
        ):

            js_score = html_result.get(
                "js_risk_score",
                0
            )

            risk += min(js_score, RISK_JS_MAX)

            reasons.append(
                f"Suspicious JavaScript detected ({js_score})"
            )

    else:

        if trusted_dns and not dns_result.get("dns_exists", False):

            reasons.append(
                "HTML analysis skipped because domain does not resolve"
            )

        else:
 
            risk += RISK_HTML_FAILURE

            reasons.append(
                "HTML analysis failed"
            )

    # ======================================================
    # 9. OCR Screenshot / Visual Analysis
    # ======================================================

    screenshot_path = browser_result.get("screenshot_path")

    try:
        screenshot_result = ocr_analysis(screenshot_path)

    except Exception as e:
        logger.error(f"OCR analysis failed: {e}")
        screenshot_result = {
            "success": False,
            "phishing_keyword_count": 0,
            "ocr_score": 0,
            "error": str(e)
        }

    if screenshot_result.get("success", False):

        phishing_kw_count = screenshot_result.get(
            "phishing_keyword_count",
            0
        )

        ocr_score = screenshot_result.get(
            "ocr_score",
            0
        )

        if not trusted_dns:

            if phishing_kw_count >= 5:

                risk += RISK_OCR_KEYWORDS_HIGH

                reasons.append(
                    f"OCR detected {phishing_kw_count} phishing-related keywords"
                )

            elif phishing_kw_count >= 2:

                risk += RISK_OCR_KEYWORDS_MEDIUM

                reasons.append(
                    f"OCR detected suspicious keywords ({phishing_kw_count})"
                )

            if ocr_score >= 50:

                risk += RISK_OCR_SCORE_HIGH

                reasons.append(
                    f"High OCR phishing score ({ocr_score})"
                )

            elif ocr_score >= 20:

                risk += RISK_OCR_SCORE_MEDIUM

                reasons.append(
                    f"Moderate OCR phishing score ({ocr_score})"
                )

    else:

        reasons.append(
            f"OCR analysis unavailable: {screenshot_result.get('error', 'unknown error')}"
        )

    # ======================================================
    # 10. Adjust risk for trusted domains
    # ======================================================

    if trusted:

        if dns_result.get("dns_exists", False):
  
            risk = max(risk - RISK_TRUSTED_REDUCTION, 0)

            reasons.append(
                "Risk reduced due to trusted domain whitelist"
            )

    # Clamp risk score between 0 and 100
    risk = max(0, min(int(risk), 100))

    # ======================================================
    # 11. Final Decision + Confidence
    # ======================================================
    if risk < 30:
        decision = "SAFE"
        confidence = 100 - risk  # higher confidence when risk low
    elif risk < 70:
        decision = "SUSPICIOUS"
        # confidence moderate
        confidence = 70 + ((risk - 30) // 2)
    else:
        decision = "MALICIOUS"
        confidence = min(90 + ((risk - 70) // 3), 100)

    # Ensure numeric types
    confidence = int(max(0, min(confidence, 100)))
    lexical_score = float(lexical_score)

    # ======================================================
    # 12. Build result object
    # ======================================================
    reasons = list(dict.fromkeys(reasons))
    result: Dict[str, Any] = {
        "decision": decision,
        "confidence": confidence,
        "risk_score": risk,
        "lexical_score": lexical_score,
        "trusted": bool(trusted),
        "reasons": reasons,
        "dns": dns_result,
        "whois": whois_result,
        "ssl": ssl_result,
        "browser": browser_result,
        "html": html_result,
        "screenshot": screenshot_result,
        "processing_time_ms": int((time.time() - start_time) * 1000),
        "virustotal": vt_result,
    }

    # ======================================================
    # 13. Persist scan (DB + JSON)
    # ======================================================
    try:
        # Save in database (optional)
        save_scan(url, result)
    except Exception as e:
        # Do not break pipeline if DB fails
        logger.error(f"Database save failed: {e}")

    try:
        # Save JSON report (for statistics page)
        save_report(url, result)
    except Exception as e:
        # Ignore report failures
        logger.error(f"Report save failed: {e}")


    logger.info(
        f"Finished analysis | Decision={decision} | Risk={risk} | Confidence={confidence}"
    )
    return result
