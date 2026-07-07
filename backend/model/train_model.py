"""
train_model.py
==============
Generates a rich synthetic phishing/legitimate URL dataset,
extracts features, trains a Random Forest classifier, and saves
the model as phishing_model.pkl.

Run once before starting the Flask server:
    python train_model.py
"""

import os
import sys
import random
import string
import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

# Allow running from anywhere
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from model.feature_extractor import extract_features, features_to_vector

random.seed(42)
np.random.seed(42)

# ─────────────────────────────────────────────────────────────────
# URL Generators
# ─────────────────────────────────────────────────────────────────

REAL_SAFE_URLS = [
    "https://www.google.com",
    "https://google.com/search?q=hello",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.facebook.com",
    "https://www.amazon.com/s?k=laptop",
    "https://www.microsoft.com/en-us",
    "https://www.apple.com/iphone",
    "https://twitter.com/home",
    "https://www.instagram.com",
    "https://www.linkedin.com/feed",
    "https://github.com/octocat",
    "https://www.netflix.com/browse",
    "https://www.paypal.com/myaccount",
    "https://www.ebay.com",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.yahoo.com",
    "https://www.reddit.com/r/python",
    "https://stackoverflow.com/questions",
    "https://www.dropbox.com",
    "https://www.spotify.com",
    "https://www.zoom.us",
    "https://outlook.live.com/mail/0",
    "https://www.cloudflare.com",
    "https://www.adobe.com",
    "https://www.salesforce.com",
    "https://www.oracle.com",
    "https://www.ibm.com",
    "https://www.shopify.com",
    "https://www.wordpress.com",
    "https://www.wix.com",
    "https://www.bing.com/search?q=python",
    "https://www.whatsapp.com",
    "https://telegram.org",
    "https://www.openai.com",
    "https://chat.openai.com",
    "https://www.nytimes.com",
    "https://www.bbc.com/news",
    "https://www.cnn.com",
    "https://www.theguardian.com",
    "https://docs.python.org/3",
    "https://pypi.org/project/flask",
    "https://www.w3schools.com/html",
    "https://developer.mozilla.org/en-US/docs/Web/HTML",
    "https://www.coursera.org",
    "https://www.udemy.com",
    "https://www.khanacademy.org",
    "https://www.edx.org",
    "https://www.mit.edu",
    "https://www.harvard.edu",
    "https://www.stanford.edu",
    "https://www.gov.uk",
    "https://www.irs.gov",
    "https://www.fbi.gov",
    "https://www.nasa.gov",
    "https://www.cdc.gov",
    "https://www.who.int",
    "https://www.un.org",
    "https://www.imdb.com",
    "https://www.twitch.tv",
    "https://www.discord.com",
    "https://www.notion.so",
    "https://www.figma.com",
    "https://www.canva.com",
    "https://www.medium.com",
    "https://www.quora.com",
    "https://www.pinterest.com",
    "https://www.tumblr.com",
    "https://www.tiktok.com",
    "https://www.snapchat.com",
    "https://www.airbnb.com",
    "https://www.booking.com",
    "https://www.tripadvisor.com",
    "https://www.expedia.com",
    "https://www.uber.com",
    "https://www.lyft.com",
    "https://www.doordash.com",
    "https://www.grubhub.com",
    "https://www.yelp.com",
    "https://www.etsy.com",
    "https://www.target.com",
    "https://www.walmart.com",
    "https://www.bestbuy.com",
    "https://www.ikea.com",
    "https://www.nike.com",
    "https://www.adidas.com",
    "https://www.zara.com",
    "https://www.hm.com",
    "https://www.tesla.com",
    "https://www.ford.com",
    "https://www.bmw.com",
    "https://www.toyota.com",
    "https://www.honda.com",
    "https://www.samsung.com",
    "https://www.sony.com",
    "https://www.lg.com",
    "https://www.dell.com",
    "https://www.hp.com",
    "https://www.lenovo.com",
    "https://www.acer.com",
    "https://www.asus.com",
]

REAL_PHISHING_URLS = [
    "http://paypal-login-secure-verify.xyz/account",
    "http://192.168.1.1/phishing/login.php",
    "http://secure-bankofamerica-login.com/signin",
    "http://google.com.account-secure.tk/signin",
    "http://bit.ly/3xPhish",
    "http://amaz0n-order-confirm.ml/verify",
    "http://www.paypa1.com/webscr?cmd=_login",
    "http://login-facebook-security.cf/auth",
    "http://netflix-billing-update.gq/account",
    "http://apple-id-verify-account.pw/reset",
    "http://microsofft.support-helpdesk.online/login",
    "http://update-your-paypal-account-now.xyz",
    "http://secure.login.bankingportal.club/signin",
    "http://verify-your-account-suspended.live/confirm",
    "http://account-security-alert.top/verify",
    "http://ebay-login-verify.icu/signin",
    "http://amazon.com.fake-billing.vip/order",
    "http://dropbox-reset-password.link/auth",
    "http://instagram-support-helpdesk.site/login",
    "http://twitter-security-verify.buzz/confirm",
    "http://linkedin-account-update.shop/login",
    "http://steam-free-prize-winner.xyz/claim",
    "http://bank-of-america-login-secure.ml/signin",
    "http://chase-bank-verify-account.cf/auth",
    "http://wells-fargo-account-suspended.ga/login",
    "http://citibank-security-update.gq/verify",
    "http://hsbc-account-alert-login.pw/signin",
    "http://paypal.com.user-verification.xyz/webscr",
    "http://google-account-suspended-alert.club/recover",
    "http://outlook-email-verify-login.online/auth",
    "http://apple-store-free-iphone.tk/claim",
    "http://amazon-gift-card-winner.ml/redeem",
    "http://fedex-package-delivery.cf/track?id=12345",
    "http://dhl-shipment-alert-verify.ga/parcel",
    "http://ups-delivery-confirm.gq/notification",
    "http://irs-tax-refund-claim.pw/refund",
    "http://covid-stimulus-check.xyz/apply",
    "http://netflix-free-trial-extend.club/offer",
    "http://spotify-premium-free.online/activate",
    "http://youtube-monetization-suspended.site/appeal",
]


def random_safe_url():
    """Generate a realistic-looking safe URL."""
    domains = [
        "techblog", "newsdaily", "shoppingmart", "infoguide",
        "learnmore", "healthplus", "travelworld", "sportsnews",
        "financeadvice", "cookingrecipes", "musicstream", "artgallery",
        "sciencehub", "businessreview", "educationportal", "fitnesstracker",
        "petcare", "gardeningtips", "photographyclub", "bookstore",
    ]
    tlds = ["com", "net", "org", "io", "co"]
    paths = ["", "/about", "/blog", "/products", "/contact", "/faq",
             "/news", "/services", "/portfolio", "/shop"]
    domain = random.choice(domains)
    tld = random.choice(tlds)
    path = random.choice(paths)
    scheme = "https" if random.random() > 0.1 else "http"
    return f"{scheme}://www.{domain}.{tld}{path}"


def random_phishing_url():
    """Generate a realistic phishing-style URL."""
    phishing_patterns = [
        # IP-based
        lambda: f"http://{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,255)}/login/verify.php",
        # Brand + suspicious TLD
        lambda: f"http://{''.join(random.choices(['paypal','amazon','google','apple','ebay','netflix','microsoft'], k=1)[0])}-{''.join(random.choices(string.ascii_lowercase, k=4))}.{''.join(random.choices(['xyz','tk','ml','ga','cf','gq','pw','top','club','online','site','icu','buzz','live','shop','vip'], k=1))}/{''.join(random.choices(['signin','login','verify','confirm','account','update','reset'], k=1))}",
                # Long suspicious URL
        lambda: f"http://secure-account-{''.join(random.choices(string.ascii_lowercase + string.digits, k=8))}-verify-login.com/{''.join(random.choices(string.ascii_lowercase, k=5))}/signin.php?redirect=https://legit.com",

        # URL shortener
        lambda: f"http://{random.choice(['bit.ly', 'tinyurl.com', 'ow.ly', 'is.gd', 'cutt.ly'])}/{''.join(random.choices(string.ascii_letters + string.digits, k=6))}",
        # Hex-encoded
        lambda: f"http://paypal%2Ecom%2Flogin@{''.join(random.choices(string.ascii_lowercase, k=8))}.xyz",
        # @ symbol redirect
        lambda: f"http://www.google.com@{''.join(random.choices(string.ascii_lowercase, k=10))}.tk/login",
        # Typosquatting with numbers
        lambda: f"http://{''.join(random.choices(['g00gle','amaz0n','paypa1','faceb00k','m1crosoft','app1e'], k=1)[0])}.com/{''.join(random.choices(['login','signin','verify','account'], k=1))}",
        # Subdomain abuse
        lambda: f"http://paypal.com.{''.join(random.choices(string.ascii_lowercase, k=8))}.{''.join(random.choices(['xyz','ml','tk','cf','gq'], k=1))}/webscr",
        # Suspicious keywords + suspicious TLD
        lambda: f"http://verify-{''.join(random.choices(['bank','account','payment','password','credential'], k=1)[0])}-login.{''.join(random.choices(['club','online','site','live','shop'], k=1))}/confirm",
        # Lots of query params + suspicious
        lambda: f"http://secure-update.{''.join(random.choices(['xyz','tk','ml'], k=1)[0])}/login.php?user=victim&token={''.join(random.choices(string.digits, k=16))}&redirect=http://evil.com",
    ]
    return random.choice(phishing_patterns)()


def generate_dataset(n_safe=800, n_phishing=800):
    """Build a balanced dataset of safe and phishing URLs."""
    records = []

    # Real curated URLs first
    for url in REAL_SAFE_URLS:
        try:
            feat = extract_features(url)
            vec  = features_to_vector(feat)
            records.append(vec + [0])  # 0 = safe
        except Exception:
            pass

    for url in REAL_PHISHING_URLS:
        try:
            feat = extract_features(url)
            vec  = features_to_vector(feat)
            records.append(vec + [1])  # 1 = phishing
        except Exception:
            pass

    # Synthetic safe URLs
    for _ in range(n_safe - len(REAL_SAFE_URLS)):
        url = random_safe_url()
        try:
            feat = extract_features(url)
            vec  = features_to_vector(feat)
            records.append(vec + [0])
        except Exception:
            pass

    # Synthetic phishing URLs
    for _ in range(n_phishing - len(REAL_PHISHING_URLS)):
        url = random_phishing_url()
        try:
            feat = extract_features(url)
            vec  = features_to_vector(feat)
            records.append(vec + [1])
        except Exception:
            pass

    random.shuffle(records)

    columns = [
        "url_length", "hostname_length", "num_dots", "num_hyphens",
        "num_underscores", "num_slashes", "num_question_marks", "num_ampersands",
        "num_at", "num_equals", "num_digits", "digit_ratio", "has_ip",
        "is_https", "num_subdomains", "domain_length", "domain_entropy",
        "subdomain_entropy", "has_suspicious_keyword", "suspicious_keyword_count",
        "keyword_in_domain", "is_shortener", "has_port", "has_double_slash",
        "has_hex", "suspicious_tld", "safe_tld", "is_known_brand",
        "brand_in_subdomain", "brand_in_path", "query_length",
        "num_query_params", "path_length", "has_fragment",
        "hyphen_in_domain", "multi_hyphen_domain", "digit_in_domain", "label"
    ]
    df = pd.DataFrame(records, columns=columns)
    return df


def train():
    print("=" * 60)
    print("  Intelligent Phishing URL Detector — Model Training")
    print("=" * 60)
    print("\n[1/4] Generating dataset...")
    df = generate_dataset(n_safe=800, n_phishing=800)
    print(f"      Dataset size: {len(df)} samples  "
          f"(Safe: {(df['label']==0).sum()}, Phishing: {(df['label']==1).sum()})")

    X = df.drop("label", axis=1).values
    y = df["label"].values

    print("\n[2/4] Splitting into train/test sets (80/20)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("\n[3/4] Training Random Forest classifier...")
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_split=2,
        min_samples_leaf=1,
        max_features="sqrt",
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    print(f"\n      Accuracy : {acc*100:.2f}%")
    print("\n      Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe", "Phishing"]))

    print("\n      Confusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"      [[TN={cm[0,0]}  FP={cm[0,1]}]")
    print(f"       [FN={cm[1,0]}  TP={cm[1,1]}]]")

    # Cross-validation
    cv_scores = cross_val_score(model, X, y, cv=5, scoring="accuracy")
    print(f"\n      5-Fold CV Accuracy: {cv_scores.mean()*100:.2f}% ± {cv_scores.std()*100:.2f}%")

    print("\n[4/4] Saving model...")
    model_dir  = os.path.dirname(__file__)
    model_path = os.path.join(model_dir, "phishing_model.pkl")
    joblib.dump(model, model_path)
    print(f"      Saved to: {model_path}")

    print("\n✅ Training complete! You can now start the Flask server.\n")
    return model


if __name__ == "__main__":
    train()
