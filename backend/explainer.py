"""
explainer.py
============
Converts ML model features into plain-English explanations of
WHY a URL is suspicious, what danger signals it carries, and
what the user should do about it.

Works for EVERY URL — always returns a meaningful explanation.
"""

from model.feature_extractor import SUSPICIOUS_KEYWORDS, KNOWN_BRANDS, URL_SHORTENERS
import tldextract
import urllib.parse
import re


# ─────────────────────────────────────────────────────────────────
# Danger Signal Rules — each returns a message if triggered
# ─────────────────────────────────────────────────────────────────

def _explain_ip_address(features, url):
    if features["has_ip"]:
        return {
            "signal": "🔴 IP address used instead of domain",
            "detail": "Legitimate websites use domain names (e.g., google.com), not raw IP addresses like '192.168.1.1'. Attackers use IPs to hide the true owner of the server.",
            "severity": "high"
        }
    return None


def _explain_url_length(features, url):
    l = features["url_length"]
    if l > 200:
        return {
            "signal": "🔴 Extremely long URL ({}+ characters)".format(l),
            "detail": "Phishing URLs are often very long to bury the suspicious domain or confuse the user. The true domain is usually hidden near the beginning, while 'www.google.com' or 'www.paypal.com' appears later in the URL to deceive.",
            "severity": "high"
        }
    elif l > 100:
        return {
            "signal": "🟡 Unusually long URL ({} characters)".format(l),
            "detail": "URLs longer than 100 characters are uncommon for legitimate sites. This may be an attempt to confuse you about the actual destination.",
            "severity": "medium"
        }
    return None


def _explain_suspicious_keywords(features, url):
    url_lower = url.lower()
    found = [k for k in SUSPICIOUS_KEYWORDS if k in url_lower]
    if len(found) >= 3:
        return {
            "signal": f"🔴 Multiple alarm-word keywords found: {', '.join(found[:5])}",
            "detail": "Phishing sites typically use words like 'login', 'secure', 'verify', 'account', 'update', or 'confirm' to impersonate banks and services. Finding several of these in one URL is a strong red flag.",
            "severity": "high"
        }
    elif len(found) >= 1:
        return {
            "signal": f"🟡 Suspicious keyword(s) in URL: {', '.join(found)}",
            "detail": f"The keyword(s) '{', '.join(found)}' are commonly used in phishing URLs to trick users into thinking it's a legitimate login or account page.",
            "severity": "medium"
        }
    return None


def _explain_suspicious_tld(features, url):
    extracted = tldextract.extract(url)
    tld = extracted.suffix.lower()
    suspicious_tlds = {
        "xyz": "very cheap, heavily abused by spammers",
        "tk": "free domain, widely used for phishing",
        "ml": "free domain, heavily abused",
        "ga": "free domain, often used maliciously",
        "cf": "free domain (Central African Republic), abused by phishers",
        "gq": "free domain (Equatorial Guinea), heavily abused",
        "pw": "associated with spam",
        "top": "cheap TLD, frequently abused",
        "club": "used in many phishing campaigns",
        "online": "commonly used in scam sites",
        "site": "commonly used in phishing",
        "icu": "associated with cybercrime",
        "buzz": "used in spam/phishing",
        "live": "used in Microsoft/banking phishing",
        "shop": "used in fake e-commerce scams",
        "vip": "used in prize/reward scams",
        "link": "used in redirect phishing",
        "info": "low-cost, often used in fraud",
        "biz": "associated with spam",
    }
    if tld in suspicious_tlds:
        return {
            "signal": f"🔴 Suspicious domain extension (.{tld})",
            "detail": f"The '.{tld}' extension is {suspicious_tlds[tld]}. Legitimate companies like banks, social media, or e-commerce sites almost never use this TLD.",
            "severity": "high"
        }
    return None


def _explain_brand_typosquatting(features, url):
    extracted = tldextract.extract(url)
    domain = extracted.domain.lower()
    subdomain = extracted.subdomain.lower()
    suffix = extracted.suffix.lower()

    if features["brand_in_subdomain"] and not features["is_known_brand"]:
        brand_found = [b for b in KNOWN_BRANDS if b in subdomain]
        return {
            "signal": f"🔴 Brand name '{brand_found[0]}' found in subdomain (spoofing)",
            "detail": f"The real {brand_found[0].capitalize()} website would be at '{brand_found[0]}.com'. Here, '{brand_found[0]}' is placed in the subdomain (before the real domain), making it look official at a glance. This is a classic phishing trick called subdomain spoofing.",
            "severity": "high"
        }

    typo_pairs = [
        ("paypal", "paypa1"), ("google", "g00gle"), ("amazon", "amaz0n"),
        ("facebook", "faceb00k"), ("microsoft", "m1crosoft"), ("apple", "app1e"),
        ("netflix", "netf1ix"), ("instagram", "1nstagram"),
    ]
    for real, fake in typo_pairs:
        if fake in domain:
            return {
                "signal": f"🔴 Typosquatting detected: '{domain}' mimics '{real}'",
                "detail": f"The domain '{domain}' replaces letters with digits to look like '{real}.com'. This is called typosquatting — attackers register near-identical domain names to trick users into entering credentials.",
                "severity": "high"
            }

    return None


def _explain_shortener(features, url):
    if features["is_shortener"]:
        shortener = next((s for s in URL_SHORTENERS if s in url.lower()), "a URL shortener")
        return {
            "signal": f"🟡 URL shortener detected ({shortener})",
            "detail": "URL shorteners hide the real destination. Phishers use them to disguise malicious links. You cannot tell where this link actually takes you without clicking it, which is dangerous.",
            "severity": "medium"
        }
    return None


def _explain_at_symbol(features, url):
    if features["num_at"] > 0:
        return {
            "signal": "🔴 @ symbol found in URL",
            "detail": "The '@' symbol in a URL causes browsers to ignore everything before it and navigate to what comes after. For example, 'http://paypal.com@evil.com/login' actually takes you to 'evil.com', not PayPal.",
            "severity": "high"
        }
    return None


def _explain_https(features, url):
    if not features["is_https"]:
        return {
            "signal": "🟡 No HTTPS (insecure connection)",
            "detail": "The URL uses HTTP instead of HTTPS, meaning your connection is not encrypted. Any data you send — including passwords — could be intercepted by a third party.",
            "severity": "medium"
        }
    return None


def _explain_hex_encoding(features, url):
    if features["has_hex"]:
        return {
            "signal": "🟡 Hex-encoded characters detected in URL",
            "detail": "Characters like '%2E', '%2F', or '%40' are hex-encoded versions of '.', '/', and '@'. Phishers encode these to hide the true nature of the URL from security filters and human eyes.",
            "severity": "medium"
        }
    return None


def _explain_double_slash(features, url):
    if features["has_double_slash"]:
        return {
            "signal": "🟡 Double slash redirect in path",
            "detail": "A '//' in the URL path (not after 'http:') is often used in redirect attacks. It can trick browsers into navigating to a completely different server.",
            "severity": "medium"
        }
    return None


def _explain_subdomains(features, url):
    if features["num_subdomains"] >= 4:
        return {
            "signal": f"🔴 Excessive subdomains ({features['num_subdomains']})",
            "detail": "Having 4 or more subdomains is unusual. Phishers use deep subdomain chains like 'paypal.com.login.verify.evil.xyz' to make the URL look like it belongs to a legitimate domain (PayPal) while actually pointing to 'evil.xyz'.",
            "severity": "high"
        }
    elif features["num_subdomains"] >= 3:
        return {
            "signal": f"🟡 Multiple subdomains ({features['num_subdomains']})",
            "detail": "More than 2 subdomains can indicate an attempt to obscure the real domain. Legitimate websites rarely use more than 2 levels of subdomains.",
            "severity": "medium"
        }
    return None


def _explain_hyphen_in_domain(features, url):
    if features["multi_hyphen_domain"]:
        extracted = tldextract.extract(url)
        return {
            "signal": f"🟡 Multiple hyphens in domain name ('{extracted.domain}')",
            "detail": "Multiple hyphens in a domain name (e.g., 'secure-bank-login-verify.com') are a common phishing hallmark. Legitimate company domains rarely contain more than one hyphen.",
            "severity": "medium"
        }
    return None


def _explain_digit_in_domain(features, url):
    if features["digit_in_domain"] and not features["is_known_brand"]:
        return {
            "signal": "🟡 Digits used in domain name",
            "detail": "Inserting numbers into domain names (e.g., 'paypa1.com', 'amaz0n.com') is a typosquatting technique to mimic legitimate brands.",
            "severity": "medium"
        }
    return None


def _explain_port(features, url):
    if features["has_port"]:
        parsed = urllib.parse.urlparse(url if url.startswith("http") else "http://" + url)
        port = parsed.port
        return {
            "signal": f"🟡 Non-standard port used (:{port})",
            "detail": f"Legitimate websites use port 443 (HTTPS) or 80 (HTTP). Port {port} is non-standard and may indicate a malicious or poorly configured server.",
            "severity": "medium"
        }
    return None


# Positive (safe) signals to show for safe URLs
def _positive_https(features, url):
    if features["is_https"]:
        return {"signal": "✅ Secure HTTPS connection", "detail": "The site uses HTTPS, meaning your connection is encrypted and the server's identity has been verified by a certificate authority.", "severity": "safe"}
    return None


def _positive_known_brand(features, url):
    if features["is_known_brand"]:
        extracted = tldextract.extract(url)
        return {"signal": f"✅ Recognized domain: {extracted.domain}.{extracted.suffix}", "detail": f"'{extracted.domain}' is a well-known, established domain. Its structure matches what you'd expect from a legitimate website.", "severity": "safe"}
    return None


def _positive_safe_tld(features, url):
    if features["safe_tld"] and not features["suspicious_tld"]:
        extracted = tldextract.extract(url)
        return {"signal": f"✅ Reputable domain extension (.{extracted.suffix})", "detail": f"The '.{extracted.suffix}' TLD is a trusted, widely-used extension associated with legitimate businesses and organizations.", "severity": "safe"}
    return None


def _positive_short_url(features, url):
    if features["url_length"] < 60:
        return {"signal": "✅ Short, clean URL structure", "detail": "The URL is concise and doesn't contain excessive parameters, subdomains, or suspicious path components.", "severity": "safe"}
    return None


def _positive_no_keywords(features, url):
    if not features["has_suspicious_keyword"]:
        return {"signal": "✅ No suspicious keywords detected", "detail": "The URL does not contain alarm words like 'login', 'verify', 'secure', 'account', 'password', or 'confirm' that are hallmarks of phishing pages.", "severity": "safe"}
    return None


# ─────────────────────────────────────────────────────────────────
# Master explainer function
# ─────────────────────────────────────────────────────────────────

SUSPICIOUS_RULES = [
    _explain_ip_address,
    _explain_at_symbol,
    _explain_brand_typosquatting,
    _explain_suspicious_tld,
    _explain_suspicious_keywords,
    _explain_url_length,
    _explain_subdomains,
    _explain_shortener,
    _explain_hex_encoding,
    _explain_double_slash,
    _explain_hyphen_in_domain,
    _explain_digit_in_domain,
    _explain_https,
    _explain_port,
]

SAFE_RULES = [
    _positive_known_brand,
    _positive_https,
    _positive_safe_tld,
    _positive_short_url,
    _positive_no_keywords,
]


def generate_explanation(features: dict, url: str, is_phishing: bool, confidence: float) -> dict:
    """
    Generate a full explanation object for a URL analysis result.
    Always returns something meaningful — works for any URL.
    """
    danger_signals = []
    safe_signals   = []

    # Gather signals
    for rule in SUSPICIOUS_RULES:
        result = rule(features, url)
        if result:
            danger_signals.append(result)

    for rule in SAFE_RULES:
        result = rule(features, url)
        if result:
            safe_signals.append(result)

    # Build verdict summary
    high_count   = sum(1 for s in danger_signals if s["severity"] == "high")
    medium_count = sum(1 for s in danger_signals if s["severity"] == "medium")

    if is_phishing:
        if high_count >= 2:
            summary = (
                f"This URL shows {high_count} high-severity and {medium_count} medium-severity "
                f"phishing indicators. It is very likely a phishing or scam page designed to "
                f"steal your information."
            )
        else:
            summary = (
                f"This URL shows characteristics commonly found in phishing attacks. "
                f"Our model is {confidence:.0%} confident this is a malicious URL."
            )
    else:
        if len(danger_signals) == 0:
            summary = (
                f"This URL appears to be safe. No significant phishing indicators were detected. "
                f"Our model is {confidence:.0%} confident this is a legitimate URL."
            )
        elif len(danger_signals) <= 2 and high_count == 0:
            summary = (
                f"This URL appears to be mostly safe with {len(danger_signals)} minor concern(s). "
                f"Our model is {confidence:.0%} confident this is legitimate, but stay cautious."
            )
        else:
            summary = (
                f"This URL is classified as safe with {confidence:.0%} confidence, but "
                f"has {len(danger_signals)} unusual feature(s). Exercise caution."
            )

    # Safety recommendations
    if is_phishing:
        recommendations = [
            "🚫 Do NOT click this link or visit this website.",
            "🔒 Never enter your username, password, or payment info on this site.",
            "📧 If you received this via email/SMS, it is likely a phishing attempt — delete it.",
            "🛡️ Report this URL to your email provider and to Google Safe Browsing (https://safebrowsing.google.com/safebrowsing/report_phish/).",
            "🔄 If you already clicked and entered data, immediately change your password and enable 2FA on the real website.",
            "💻 Run a malware scan on your device if you visited the site.",
            "👥 Warn others if you received this link in a group message.",
        ]
    else:
        if len(danger_signals) == 0:
            recommendations = [
                "✅ This URL appears safe to visit.",
                "🔒 Always check that the address bar shows 'https://' and a padlock icon.",
                "🧠 Stay alert: even safe-looking URLs can occasionally be compromised.",
                "🔑 Use a password manager to avoid entering credentials on wrong sites.",
            ]
        else:
            recommendations = [
                "⚠️ This URL is likely safe but has some unusual features — proceed with caution.",
                "🔍 Double-check the domain name in your browser's address bar before logging in.",
                "🚫 Do not enter sensitive information if anything seems off.",
                "🔒 Make sure the connection is HTTPS (padlock icon).",
            ]

    return {
        "summary":         summary,
        "danger_signals":  danger_signals,
        "safe_signals":    safe_signals,
        "recommendations": recommendations,
        "high_severity_count":   high_count,
        "medium_severity_count": medium_count,
    }
