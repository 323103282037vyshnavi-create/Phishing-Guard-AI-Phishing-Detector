"""
feature_extractor.py
====================
Extracts 30+ mathematical/structural features from any given URL.
This is the heart of the ML approach: no URL database is needed.
Every URL — known or unknown — gets analyzed and receives a verdict.
"""

import re
import math
import urllib.parse
import tldextract
from collections import Counter

# ─────────────────────────────────────────────
# Known safe brands / well-known TLDs (heuristics)
# ─────────────────────────────────────────────
KNOWN_BRANDS = [
    "google", "youtube", "facebook", "amazon", "microsoft",
    "apple", "twitter", "instagram", "linkedin", "github",
    "netflix", "paypal", "ebay", "wikipedia", "yahoo",
    "reddit", "stackoverflow", "openai", "gmail", "outlook",
    "bing", "whatsapp", "telegram", "zoom", "spotify",
    "dropbox", "adobe", "oracle", "ibm", "salesforce",
    "shopify", "wordpress", "wix", "squarespace", "cloudflare",
]

SAFE_TLDS = {"com", "org", "edu", "gov", "net", "io", "co", "uk", "us"}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "banking", "confirm", "password", "credential", "access",
    "webscr", "logon", "authorize", "validation", "authenticate",
    "recovery", "suspended", "unlock", "unusual", "alert",
    "ebayisapi", "paypal", "invoice", "billing", "support",
    "helpdesk", "service", "notification", "click", "free",
    "winner", "prize", "lucky", "urgent", "limited", "offer",
    "bonus", "reward", "giveaway", "claim", "token", "reset",
    "manage", "redirect", "checkout", "transaction", "wallet",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co",
    "buff.ly", "is.gd", "shorte.st", "adf.ly", "tiny.cc",
    "cutt.ly", "rb.gy", "shorturl.at", "bl.ink", "rebrand.ly",
]


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string (measure of randomness)."""
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _has_ip_address(url: str) -> int:
    """Return 1 if URL uses an IP address instead of a domain name."""
    ipv4_pattern = re.compile(
        r'(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})'
    )
    match = ipv4_pattern.search(url)
    if match:
        parts = [int(match.group(i)) for i in range(1, 5)]
        if all(0 <= p <= 255 for p in parts):
            return 1
    return 0


def extract_features(url: str) -> dict:
    """
    Extract all features from a URL.
    Returns a dict of feature_name -> value, and a parallel list for ML.
    Works on ANY URL regardless of whether it's been seen before.
    """
    # Normalise: add scheme if missing
    if not url.startswith(("http://", "https://")):
        url_parsed = urllib.parse.urlparse("http://" + url)
    else:
        url_parsed = urllib.parse.urlparse(url)

    extracted = tldextract.extract(url)
    domain     = extracted.domain.lower()
    suffix     = extracted.suffix.lower()
    subdomain  = extracted.subdomain.lower()
    full_host  = url_parsed.hostname or ""
    path       = url_parsed.path or ""
    query      = url_parsed.query or ""
    full_url   = url

    # ── Feature 1: URL length ──
    url_length = len(full_url)

    # ── Feature 2: Hostname length ──
    hostname_length = len(full_host)

    # ── Feature 3: Number of dots in full URL ──
    num_dots = full_url.count(".")

    # ── Feature 4: Number of hyphens ──
    num_hyphens = full_url.count("-")

    # ── Feature 5: Number of underscores ──
    num_underscores = full_url.count("_")

    # ── Feature 6: Number of slashes ──
    num_slashes = full_url.count("/")

    # ── Feature 7: Number of question marks ──
    num_question_marks = full_url.count("?")

    # ── Feature 8: Number of ampersands ──
    num_ampersands = full_url.count("&")

    # ── Feature 9: Number of @ symbols ──
    num_at = full_url.count("@")

    # ── Feature 10: Number of equals signs ──
    num_equals = full_url.count("=")

    # ── Feature 11: Number of digits ──
    num_digits = sum(c.isdigit() for c in full_url)

    # ── Feature 12: Digit to letter ratio ──
    letters = sum(c.isalpha() for c in full_url)
    digit_ratio = num_digits / (letters + 1)

    # ── Feature 13: Has IP address ──
    has_ip = _has_ip_address(full_url)

    # ── Feature 14: Is HTTPS ──
    is_https = 1 if url_parsed.scheme == "https" else 0

    # ── Feature 15: Number of subdomains ──
    num_subdomains = len(subdomain.split(".")) if subdomain else 0

    # ── Feature 16: Domain length ──
    domain_length = len(domain)

    # ── Feature 17: Domain entropy ──
    domain_entropy = _shannon_entropy(domain)

    # ── Feature 18: Subdomain entropy ──
    subdomain_entropy = _shannon_entropy(subdomain) if subdomain else 0.0

    # ── Feature 19: Has suspicious keyword ──
    url_lower = full_url.lower()
    has_suspicious_keyword = 1 if any(k in url_lower for k in SUSPICIOUS_KEYWORDS) else 0
    suspicious_keyword_count = sum(1 for k in SUSPICIOUS_KEYWORDS if k in url_lower)

    # ── Feature 20: Suspicious keyword in domain ──
    keyword_in_domain = 1 if any(k in domain for k in SUSPICIOUS_KEYWORDS) else 0

    # ── Feature 21: Is URL shortener ──
    is_shortener = 1 if any(s in full_url.lower() for s in URL_SHORTENERS) else 0

    # ── Feature 22: Has port in URL ──
    has_port = 1 if url_parsed.port and url_parsed.port not in (80, 443) else 0

    # ── Feature 23: URL has double slash redirect ──
    has_double_slash = 1 if "//" in path else 0

    # ── Feature 24: Has hex encoding ──
    has_hex = 1 if re.search(r"%[0-9a-fA-F]{2}", full_url) else 0

    # ── Feature 25: TLD is suspicious ──
    suspicious_tld_list = [
        "xyz", "tk", "ml", "ga", "cf", "gq", "pw", "top", "club",
        "online", "site", "icu", "buzz", "live", "shop", "vip",
        "link", "info", "biz", "mobi", "ws", "cc", "to", "in",
    ]
    suspicious_tld = 1 if suffix in suspicious_tld_list else 0

    # ── Feature 26: TLD is safe ──
    safe_tld = 1 if suffix in SAFE_TLDS else 0

    # ── Feature 27: Is known brand domain ──
    is_known_brand = 1 if domain in KNOWN_BRANDS else 0

    # ── Feature 28: Brand name in subdomain (typosquatting) ──
    brand_in_subdomain = 1 if any(b in subdomain for b in KNOWN_BRANDS) else 0

    # ── Feature 29: Brand name in path (spoofing) ──
    brand_in_path = 1 if any(b in path.lower() for b in KNOWN_BRANDS) else 0

    # ── Feature 30: Query string length ──
    query_length = len(query)

    # ── Feature 31: Number of query parameters ──
    num_query_params = len(urllib.parse.parse_qs(query))

    # ── Feature 32: Path length ──
    path_length = len(path)

    # ── Feature 33: Has fragment (#) ──
    has_fragment = 1 if url_parsed.fragment else 0

    # ── Feature 34: Hyphen in domain ──
    hyphen_in_domain = 1 if "-" in domain else 0

    # ── Feature 35: Multiple hyphens in domain ──
    multi_hyphen_domain = 1 if domain.count("-") >= 2 else 0

    # ── Feature 36: Digit in domain ──
    digit_in_domain = 1 if any(c.isdigit() for c in domain) else 0

    features = {
        "url_length":              url_length,
        "hostname_length":         hostname_length,
        "num_dots":                num_dots,
        "num_hyphens":             num_hyphens,
        "num_underscores":         num_underscores,
        "num_slashes":             num_slashes,
        "num_question_marks":      num_question_marks,
        "num_ampersands":          num_ampersands,
        "num_at":                  num_at,
        "num_equals":              num_equals,
        "num_digits":              num_digits,
        "digit_ratio":             digit_ratio,
        "has_ip":                  has_ip,
        "is_https":                is_https,
        "num_subdomains":          num_subdomains,
        "domain_length":           domain_length,
        "domain_entropy":          domain_entropy,
        "subdomain_entropy":       subdomain_entropy,
        "has_suspicious_keyword":  has_suspicious_keyword,
        "suspicious_keyword_count":suspicious_keyword_count,
        "keyword_in_domain":       keyword_in_domain,
        "is_shortener":            is_shortener,
        "has_port":                has_port,
        "has_double_slash":        has_double_slash,
        "has_hex":                 has_hex,
        "suspicious_tld":          suspicious_tld,
        "safe_tld":                safe_tld,
        "is_known_brand":          is_known_brand,
        "brand_in_subdomain":      brand_in_subdomain,
        "brand_in_path":           brand_in_path,
        "query_length":            query_length,
        "num_query_params":        num_query_params,
        "path_length":             path_length,
        "has_fragment":            has_fragment,
        "hyphen_in_domain":        hyphen_in_domain,
        "multi_hyphen_domain":     multi_hyphen_domain,
        "digit_in_domain":         digit_in_domain,
    }

    return features


def features_to_vector(features: dict) -> list:
    """Convert feature dict to ordered list for ML model input."""
    ordered_keys = [
        "url_length", "hostname_length", "num_dots", "num_hyphens",
        "num_underscores", "num_slashes", "num_question_marks", "num_ampersands",
        "num_at", "num_equals", "num_digits", "digit_ratio", "has_ip",
        "is_https", "num_subdomains", "domain_length", "domain_entropy",
        "subdomain_entropy", "has_suspicious_keyword", "suspicious_keyword_count",
        "keyword_in_domain", "is_shortener", "has_port", "has_double_slash",
        "has_hex", "suspicious_tld", "safe_tld", "is_known_brand",
        "brand_in_subdomain", "brand_in_path", "query_length",
        "num_query_params", "path_length", "has_fragment",
        "hyphen_in_domain", "multi_hyphen_domain", "digit_in_domain",
    ]
    return [features[k] for k in ordered_keys]
