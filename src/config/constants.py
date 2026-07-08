# ======================================================
# RISK WEIGHTS
# ======================================================

# Domain heuristics
RISK_MULTIPLE_HYPHENS = 15
RISK_DOMAIN_KEYWORD = 10
RISK_DOMAIN_KEYWORD_MAX = 30
RISK_SUSPICIOUS_TLD = 20
RISK_LONG_DOMAIN = 10
RISK_MANY_SUBDOMAINS = 10

# Brand impersonation
RISK_BRAND_HIGH = 50
RISK_BRAND_MEDIUM = 40
RISK_BRAND_LOW = 30

# Lexical ML
RISK_LEXICAL_EXTREME = 25
RISK_LEXICAL_HIGH = 18
RISK_LEXICAL_MEDIUM = 10
RISK_LEXICAL_LOW = 5

# VirusTotal
RISK_VT_HIGH = 35
RISK_VT_MEDIUM = 20
RISK_VT_LOW = 10
RISK_VT_SUSPICIOUS = 5

# DNS
RISK_DNS_FAILURE = 30

# WHOIS
RISK_DOMAIN_AGE_7_DAYS = 35
RISK_DOMAIN_AGE_30_DAYS = 25
RISK_DOMAIN_AGE_180_DAYS = 10
RISK_OLD_DOMAIN_BONUS = 10
RISK_WHOIS_UNAVAILABLE = 5

# SSL
RISK_INVALID_SSL = 20

# Browser
RISK_REDIRECT = 5
RISK_PASSWORD_FORM = 20
RISK_MULTIPLE_FORMS = 5
RISK_BROWSER_FAILURE = 10

# HTML
RISK_IFRAMES = 10
RISK_HIDDEN_INPUTS = 10
RISK_JS_MAX = 20
RISK_HTML_FAILURE = 10

# OCR
RISK_OCR_KEYWORDS_HIGH = 20
RISK_OCR_KEYWORDS_MEDIUM = 10
RISK_OCR_SCORE_HIGH = 15
RISK_OCR_SCORE_MEDIUM = 8

# Trusted whitelist bonus
RISK_TRUSTED_REDUCTION = 20

# BRAND + SSL COMBINATION
BRAND_SIMILARITY_THRESHOLD = 80
RISK_BRAND_SSL = 20
BRAND_SIMILARITY_VERY_HIGH = 95
BRAND_SIMILARITY_HIGH = 90

# DOMAIN LENGTH
MAX_DOMAIN_LENGTH = 35
MAX_SUBDOMAINS = 3


# =====================================================
# Keyword lists
# =====================================================

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "secure",
    "security",
    "verify",
    "verification",
    "update",
    "account",
    "payment",
    "password",
    "wallet",
    "bank",
    "confirm",
    "auth",
]

BRANDS = [
    "google",
    "paypal",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "linkedin",
    "netflix",
    "github",
    "dropbox",
    "adobe",
    "twitter",
    "x",
    "steam",
]

SUSPICIOUS_TLDS = [
    ".xyz",
    ".top",
    ".click",
    ".shop",
    ".online",
    ".site",
    ".live",
    ".icu",
    ".buzz",
]

TRUSTED_DOMAINS = [
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "github.com",
    "paypal.com",
    "openai.com",
]