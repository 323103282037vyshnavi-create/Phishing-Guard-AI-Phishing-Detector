import os
from dotenv import load_dotenv
from groq import Groq

load_dotenv()

client = Groq(
    api_key=os.getenv("GROQ_API_KEY")
)
"""
chatbot.py
==========
Context-aware rule-based chatbot that answers follow-up questions
about a URL that was just analyzed, phishing in general, and
what the user should do to stay safe.

The chatbot always has context: the URL, its verdict, and its features.
"""

import re


# ─────────────────────────────────────────────────────────────────
# Chatbot intent patterns + response generators
# ─────────────────────────────────────────────────────────────────

INTENTS = [
    # 1. Is it safe?
    {
        "patterns": [
            r"is it safe",
            r"can i (visit|open|click|access|browse|go to)",
            r"should i (visit|open|click|access|use)",
            r"safe to",
            r"okay to visit",
        ],
        "handler": "handle_safe_to_visit",
    },
    # 2. Why phishing?
    {
        "patterns": [
            r"why (is it|is this) phishing",
            r"why (is it|is this) (dangerous|bad|suspicious|malicious)",
            r"how do you know",
            r"what makes it (phishing|dangerous|suspicious)",
            r"why did you (flag|detect|classify)",
            r"reason(s)? (for|behind|why)",
            r"explain (why|the|this)",
        ],
        "handler": "handle_why_phishing",
    },
    # 3. What is phishing?
    {
        "patterns": [
            r"what is phishing",
            r"what('s| is) a phishing",
            r"define phishing",
            r"explain phishing",
            r"phishing mean",
            r"how does phishing work",
        ],
        "handler": "handle_what_is_phishing",
    },
    # 4. What to do?
    {
        "patterns": [
            r"what (should|do) i do",
            r"what (can|should) i do",
            r"how (should|do) i (handle|deal with|respond|react)",
            r"what (action|step)s",
            r"i (already |)clicked",
            r"i (already |)visited",
            r"i entered (my |)(password|info|credentials|data|email|username)",
        ],
        "handler": "handle_what_to_do",
    },
    # 5. Report / block
    {
        "patterns": [
            r"how (do i|can i|to) report",
            r"how (do i|can i|to) block",
            r"where (to|do i) report",
            r"report (this|the) (url|link|site|website)",
        ],
        "handler": "handle_report",
    },
    # 6. How does the ML model work?
    {
        "patterns": [
            r"how does (the |your |)(model|ml|machine learning|detector|system|algorithm) work",
            r"how (is|was|are) (this|the) (url|link) (analyzed|checked|detected|classified)",
            r"what (features|factors|signals) (do you|does the model) (use|look at|check)",
            r"accuracy",
            r"confidence (score|level|percentage)",
            r"how accurate",
        ],
        "handler": "handle_how_model_works",
    },
    # 7. Signs of phishing
    {
        "patterns": [
            r"(what|tell me) (are|the) (signs|indicators|signals|red flags|warning signs)",
            r"how (can i|to) (identify|spot|detect|recognize) phishing",
            r"(signs|indicators) of phishing",
            r"red flag",
            r"warning sign",
        ],
        "handler": "handle_phishing_signs",
    },
    # 8. Protect yourself
    {
        "patterns": [
            r"how (can i|to|do i) (protect|stay safe|avoid|prevent|secure)",
            r"(protect|secure|defend) (myself|yourself|my account)",
            r"how to (stay|be) safe",
            r"(tips|advice) (for|on) (staying|being) safe",
            r"(online |cyber |internet )safety",
            r"best practice",
        ],
        "handler": "handle_protect",
    },
    # 9. What is the URL / domain?
    {
        "patterns": [
            r"what (is|does) (the |this |)(url|domain|site|link|website) (mean|do|look like|say|contain)",
            r"(tell me|info|information) (about|on) (the |this |)(url|domain|site|link)",
            r"domain name",
            r"what website",
        ],
        "handler": "handle_url_info",
    },
    # 10. Thank you
    {
        "patterns": [
            r"thank(s| you)",
            r"great|awesome|helpful|good job|well done",
            r"appreciate",
        ],
        "handler": "handle_thanks",
    },
    # 11. Hello / greeting
    {
        "patterns": [
            r"^(hi|hello|hey|howdy|greetings|good (morning|afternoon|evening))[\s!?]*$",
        ],
        "handler": "handle_greeting",
    },
]


def _match_intent(message: str) -> str | None:
    msg = message.lower().strip()
    for intent in INTENTS:
        for pattern in intent["patterns"]:
            if re.search(pattern, msg):
                return intent["handler"]
    return None


def handle_safe_to_visit(context: dict) -> str:
    is_phishing = context.get("is_phishing", False)
    confidence  = context.get("confidence", 0.5)
    url         = context.get("url", "this URL")

    if is_phishing:
        return (
            f"🚫 **No, do NOT visit this URL.**\n\n"
            f"Our system is **{confidence:.0%} confident** that `{url}` is a phishing or malicious link. "
            f"Visiting it could expose you to:\n"
            f"- **Credential theft** — a fake login page steals your password\n"
            f"- **Malware** — malicious scripts could infect your device\n"
            f"- **Financial fraud** — fake payment pages steal card details\n\n"
            f"Please close this URL immediately and do not share it with others."
        )
    else:
        if confidence > 0.85:
            return (
                f"✅ **Yes, this URL appears safe to visit.**\n\n"
                f"Our model is **{confidence:.0%} confident** that `{url}` is a legitimate website. "
                f"That said, always:\n"
                f"- Check the address bar shows **https://** and a 🔒 padlock\n"
                f"- Make sure the domain matches what you expect (e.g., 'google.com' not 'google.com.login.xyz')\n"
                f"- Use a password manager to avoid entering credentials on wrong sites"
            )
        else:
            return (
                f"⚠️ **This URL seems mostly safe, but exercise caution.**\n\n"
                f"Our model classifies it as legitimate with **{confidence:.0%} confidence**, but some unusual "
                f"features were detected. Avoid entering sensitive information unless you are certain about the site's identity."
            )


def handle_why_phishing(context: dict) -> str:
    is_phishing     = context.get("is_phishing", False)
    danger_signals  = context.get("danger_signals", [])
    confidence      = context.get("confidence", 0.5)
    url             = context.get("url", "this URL")

    if not is_phishing:
        return (
            f"Actually, `{url}` was **not classified as phishing** — our model marked it as **safe** "
            f"with {confidence:.0%} confidence. "
            f"If you want to know about suspicious features it might have, I can explain those."
        )

    if not danger_signals:
        return (
            f"The model detected a combination of subtle features in `{url}` that, taken together, "
            f"indicate phishing. This is based on patterns learned from thousands of phishing and safe URLs. "
            f"Even if no single feature stands out, the overall profile strongly suggests malicious intent."
        )

    lines = [f"Here's why `{url}` was flagged as phishing:\n"]
    for i, s in enumerate(danger_signals[:6], 1):
        lines.append(f"**{i}. {s['signal']}**")
        lines.append(f"   {s['detail']}\n")

    lines.append(
        f"\nOur Random Forest model analyzed **37 different URL features** and determined "
        f"this URL matches phishing patterns with **{confidence:.0%} confidence**."
    )
    return "\n".join(lines)


def handle_what_is_phishing(context: dict) -> str:
    return (
        "## 🎣 What is Phishing?\n\n"
        "**Phishing** is a type of cyber attack where criminals create **fake websites, emails, or messages** "
        "that impersonate trusted organizations (banks, Google, PayPal, Amazon, etc.) to trick you into:\n\n"
        "- Entering your **username and password**\n"
        "- Providing **credit card or banking details**\n"
        "- Installing **malware** on your device\n"
        "- Revealing **personal information** (SSN, date of birth, etc.)\n\n"
        "**How it works:**\n"
        "1. You receive a fake email/SMS saying your account is suspended, you won a prize, or urgent action is needed\n"
        "2. You click a link that looks like a real website\n"
        "3. You enter your credentials — which go straight to the attacker\n"
        "4. The attacker now has your login details and can access your real accounts\n\n"
        "**Key stat:** Phishing accounts for over **80% of reported security incidents** worldwide. "
        "It's the #1 attack vector for data breaches."
    )


def handle_what_to_do(context: dict) -> str:
    is_phishing = context.get("is_phishing", False)
    url         = context.get("url", "this URL")

    msg = context.get("message", "").lower()
    already_clicked = any(w in msg for w in ["already clicked", "already visited", "i clicked", "i visited"])
    entered_data    = any(w in msg for w in ["entered", "typed", "put in", "password", "credentials"])

    if entered_data:
        return (
            "## 🚨 Emergency Steps — You Entered Your Information\n\n"
            "Act **immediately** to protect yourself:\n\n"
            "1. **Change your password** on the REAL website right now (open it yourself, don't click any link)\n"
            "2. **Enable Two-Factor Authentication (2FA)** on that account immediately\n"
            "3. **Check your account activity** for any unauthorized access\n"
            "4. If it was a **banking site**, call your bank and report it — freeze your card if needed\n"
            "5. **Check other accounts** that use the same password and change those too\n"
            "6. **Run a malware scan** on your device (Windows Defender, Malwarebytes, etc.)\n"
            "7. **Monitor your email** for unusual messages or password reset requests\n"
            "8. **Report the phishing site** to Google: https://safebrowsing.google.com/safebrowsing/report_phish/\n\n"
            "⏰ The faster you act, the better your chances of preventing damage."
        )
    elif already_clicked:
        return (
            "## ⚠️ You Clicked a Suspicious Link — Here's What to Do\n\n"
            "1. **Close the tab/window immediately** and do not enter any information\n"
            "2. **Disconnect from WiFi** briefly to stop any auto-downloads\n"
            "3. **Run a malware scan** on your device immediately\n"
            "4. **Clear your browser cache** and cookies\n"
            "5. **Check if anything was downloaded** — delete any unknown files\n"
            "6. If your device behaves strangely, consider a **factory reset** or professional help\n"
            "7. **Report the URL** at https://safebrowsing.google.com/safebrowsing/report_phish/\n\n"
            "If you didn't enter any information, you're likely okay — but the scan is important."
        )

    if is_phishing:
        return (
            f"## 🛡️ What To Do About This Phishing URL\n\n"
            f"Since `{url}` has been identified as **phishing**:\n\n"
            f"1. 🚫 **Do NOT visit, click, or share** this URL\n"
            f"2. 🗑️ **Delete the message/email** containing this link\n"
            f"3. 📧 **Report it** — to your email provider as phishing, and to Google Safe Browsing\n"
            f"4. 👥 **Warn others** if you received this in a group chat or forwarded email\n"
            f"5. 🔒 **Change passwords** if you've interacted with any similar-looking pages recently\n"
            f"6. 📱 **Enable 2FA** on your important accounts as a preventive measure\n\n"
            f"**Report link:** https://safebrowsing.google.com/safebrowsing/report_phish/"
        )
    else:
        return (
            f"Since `{url}` appears to be **safe**, no urgent action is needed. "
            f"As always, ensure you're on the correct website before entering any personal information, "
            f"and keep your browser and antivirus software up to date."
        )


def handle_report(context: dict) -> str:
    url = context.get("url", "the URL")
    return (
        f"## 📣 How to Report a Phishing URL\n\n"
        f"You can report `{url}` (or any suspicious URL) to these authorities:\n\n"
        f"| Platform | Report Link |\n"
        f"|----------|-------------|\n"
        f"| **Google Safe Browsing** | https://safebrowsing.google.com/safebrowsing/report_phish/ |\n"
        f"| **Microsoft** | https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site |\n"
        f"| **PhishTank** | https://www.phishtank.com/add_web_phish.php |\n"
        f"| **Anti-Phishing WG** | https://reportphishing.antiphishing.org/ |\n"
        f"| **NCSC (UK)** | https://www.ncsc.gov.uk/section/about-ncsc/report-scam-website |\n"
        f"| **US-CERT** | https://us-cert.cisa.gov/report |\n\n"
        f"You can also **block the sender** in your email client and mark the message as spam."
    )


def handle_how_model_works(context: dict) -> str:
    confidence = context.get("confidence", 0.5)
    return (
        f"## 🤖 How the Detection Model Works\n\n"
        f"Our system uses a **Random Forest Classifier** — an ensemble of 300 decision trees trained "
        f"on thousands of phishing and legitimate URLs.\n\n"
        f"**What makes it special:** It doesn't use a database of known URLs. Instead, it extracts "
        f"**37 mathematical features** from the URL structure itself:\n\n"
        f"| Category | Features |\n"
        f"|----------|----------|\n"
        f"| **Length & Structure** | URL length, hostname length, path length, query length |\n"
        f"| **Special Characters** | Count of dots, hyphens, @, ?, &, =, slashes |\n"
        f"| **Domain Analysis** | Domain entropy, subdomain count, TLD safety |\n"
        f"| **Security** | HTTPS usage, IP address detection, non-standard ports |\n"
        f"| **Keywords** | Suspicious terms like 'login', 'verify', 'account', 'secure' |\n"
        f"| **Spoofing** | Brand names in subdomains, typosquatting patterns |\n"
        f"| **Obfuscation** | Hex encoding, double slashes, URL shorteners |\n\n"
        f"The model then combines all 37 features to compute a **confidence score** "
        f"(this URL scored **{confidence:.0%}**) and outputs a Phishing/Safe verdict.\n\n"
        f"**Accuracy:** ~95%+ on test data with 5-fold cross-validation."
    )


def handle_phishing_signs(context: dict) -> str:
    return (
        "## 🚩 Top Signs of a Phishing URL\n\n"
        "Here's what to look for when evaluating any link:\n\n"
        "| Red Flag | Example |\n"
        "|----------|---------||\n"
        "| **IP address instead of domain** | `http://192.168.1.1/login` |\n"
        "| **Suspicious TLD** | `paypal-login.xyz`, `.tk`, `.ml`, `.ga` |\n"
        "| **Brand in subdomain** | `paypal.com.evil.xyz` (the real domain is `evil.xyz`) |\n"
        "| **Typosquatting** | `paypa1.com`, `g00gle.com`, `amaz0n.com` |\n"
        "| **Excessive hyphens** | `secure-bank-login-verify.com` |\n"
        "| **@ symbol in URL** | `http://legit.com@evil.com` |\n"
        "| **Alarm keywords** | `verify`, `account`, `login`, `password`, `secure`, `confirm` |\n"
        "| **URL shortener** | `bit.ly/xyz123` (destination hidden) |\n"
        "| **No HTTPS** | `http://` instead of `https://` |\n"
        "| **Very long URL** | Over 100 characters, hard to read |\n"
        "| **Hex encoding** | `%2E`, `%2F`, `%40` hiding special chars |\n\n"
        "**Golden Rule:** Before entering any credentials, manually type the website address "
        "in your browser rather than clicking a link."
    )


def handle_protect(context: dict) -> str:
    return (
        "## 🛡️ How to Protect Yourself from Phishing\n\n"
        "**Immediate habits:**\n"
        "- Always hover over links before clicking — check the actual destination URL\n"
        "- Type important URLs directly in the address bar instead of clicking links\n"
        "- Look for **https://** and the 🔒 padlock before entering credentials\n"
        "- Never share passwords via email, phone, or chat — legitimate companies never ask\n\n"
        "**Account security:**\n"
        "- Enable **Two-Factor Authentication (2FA)** on all important accounts\n"
        "- Use a **password manager** (Bitwarden, 1Password, etc.) — it won't autofill on fake sites\n"
        "- Use **unique, strong passwords** for every site\n\n"
        "**Technology:**\n"
        "- Install a browser extension like **uBlock Origin** or **Bitdefender TrafficLight**\n"
        "- Enable **Google Safe Browsing** in your browser settings\n"
        "- Keep your OS, browser, and antivirus **up to date**\n\n"
        "**Stay informed:**\n"
        "- Be skeptical of unexpected emails about 'account suspension', 'prize wins', or 'urgent action'\n"
        "- When in doubt, contact the company directly through their official website"
    )


def handle_url_info(context: dict) -> str:
    url         = context.get("url", "the URL")
    features    = context.get("features", {})
    is_phishing = context.get("is_phishing", False)
    confidence  = context.get("confidence", 0.5)

    import tldextract
    extracted  = tldextract.extract(url)
    domain     = extracted.domain
    suffix     = extracted.suffix
    subdomain  = extracted.subdomain

    verdict = "🔴 **Phishing / Malicious**" if is_phishing else "✅ **Safe / Legitimate**"

    lines = [
        f"## 🔗 URL Analysis Details\n",
        f"**Full URL:** `{url}`",
        f"**Verdict:** {verdict} ({confidence:.0%} confidence)",
        f"",
        f"| Property | Value |",
        f"|----------|-------|",
        f"| Domain | `{domain}.{suffix}` |",
        f"| Subdomain | `{subdomain or 'none'}` |",
        f"| TLD | `.{suffix}` |",
        f"| URL Length | {features.get('url_length', 'N/A')} characters |",
        f"| HTTPS | {'Yes ✅' if features.get('is_https') else 'No ❌'} |",
        f"| IP Address | {'Yes 🔴' if features.get('has_ip') else 'No ✅'} |",
        f"| Subdomains | {features.get('num_subdomains', 0)} |",
        f"| Suspicious Keywords | {features.get('suspicious_keyword_count', 0)} |",
        f"| Domain Entropy | {features.get('domain_entropy', 0):.2f} |",
    ]
    return "\n".join(lines)


def handle_thanks(context: dict) -> str:
    return (
        "You're welcome! 😊 Stay safe online. If you have any more URLs to check or questions about "
        "cybersecurity, I'm here to help. Remember: **when in doubt, don't click!** 🛡️"
    )


def handle_greeting(context: dict) -> str:
    url         = context.get("url", "a URL")
    is_phishing = context.get("is_phishing", None)

    if is_phishing is True:
        return (
            f"Hello! 👋 I've just analyzed `{url}` and found it to be **suspicious**. "
            f"Feel free to ask me anything — why it's flagged, what to do, or general phishing safety questions."
        )
    elif is_phishing is False:
        return (
            f"Hello! 👋 I've analyzed `{url}` and it appears **safe**. "
            f"Ask me anything about the analysis, phishing in general, or how to stay secure online."
        )
    return "Hello! 👋 I'm your phishing detection assistant. Analyze a URL first, then ask me any questions!"


def handle_fallback(context: dict) -> str:
    url         = context.get("url", "the URL")
    is_phishing = context.get("is_phishing", False)
    verdict     = "phishing" if is_phishing else "safe"

    return (
        f"I'm not sure I fully understood that. I'm here to help with questions about `{url}` "
        f"(classified as **{verdict}**) or phishing in general. You can ask me:\n\n"
        f"- *Why is this URL phishing?*\n"
        f"- *Is it safe to visit?*\n"
        f"- *What should I do?*\n"
        f"- *What is phishing?*\n"
        f"- *How to protect myself?*\n"
        f"- *How does your model work?*\n"
        f"- *How to report this URL?*"
    )


# ─────────────────────────────────────────────────────────────────
# Main entry point
# ─────────────────────────────────────────────────────────────────

HANDLER_MAP = {
    "handle_safe_to_visit":   handle_safe_to_visit,
    "handle_why_phishing":    handle_why_phishing,
    "handle_what_is_phishing":handle_what_is_phishing,
    "handle_what_to_do":      handle_what_to_do,
    "handle_report":          handle_report,
    "handle_how_model_works": handle_how_model_works,
    "handle_phishing_signs":  handle_phishing_signs,
    "handle_protect":         handle_protect,
    "handle_url_info":        handle_url_info,
    "handle_thanks":          handle_thanks,
    "handle_greeting":        handle_greeting,
}

def get_chatbot_response(message: str, context: dict) -> str:

    try:
        url = context.get("url", "")
        verdict = context.get("is_phishing", "")

        response = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {
                    "role": "system",
                    "content": """
You are PhishGuard AI Assistant.

You help users understand phishing, suspicious URLs,
cybersecurity and online safety.

Answer naturally like ChatGPT.
Do not use fixed answers.
Explain clearly with examples.
"""
                },
                {
                    "role": "user",
                    "content": f"""
User question:
{message}

Previously analyzed URL:
{url}

Phishing result:
{verdict}
"""
                }
            ],
            temperature=0.7,
            max_tokens=500
        )

        return response.choices[0].message.content

    except Exception as e:
        print("GROQ ERROR:", e)
        return "Sorry, AI assistant is temporarily unavailable."
