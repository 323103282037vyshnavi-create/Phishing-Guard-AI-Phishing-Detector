# 🛡️ PhishGuard — Intelligent Phishing URL Detection System

An AI-powered system that analyzes **any URL** in real time, classifies it as phishing or safe,
explains WHY, and provides an interactive chatbot for follow-up questions.

---

## 🚀 Quick Start

### 1. Install Python Dependencies
```bash
cd backend
pip install -r requirements.txt
```

### 2. Train the ML Model (run ONCE)
```bash
cd backend
python model/train_model.py
```
This generates `backend/model/phishing_model.pkl`.

### 3. Start the Flask Backend
```bash
cd backend
python app.py
```
Backend runs at: **http://localhost:5000**

### 4. Open the Frontend
Open `frontend/index.html` in your browser.

---

## 📁 Project Structure

```
phishing-detector/
├── backend/
│   ├── app.py                    # Flask REST API
│   ├── chatbot.py                # AI chatbot (11 intents)
│   ├── explainer.py              # Phishing reason explainer
│   ├── requirements.txt          # Python dependencies
│   └── model/
│       ├── feature_extractor.py  # 37-feature URL extractor
│       ├── train_model.py        # ML model trainer
│       └── phishing_model.pkl    # Trained model (auto-generated)
└── frontend/
    ├── index.html                # Main UI
    ├── style.css                 # Styling
    └── app.js                    # Frontend logic
```

---

## 🔬 How It Works

### Why It Works on ANY URL
Unlike database-lookup systems, PhishGuard extracts **37 mathematical features**
from the URL's structure itself — so it can analyze ANY URL in the world.

### Features Extracted
| Category | Features |
|----------|----------|
| Length & Structure | URL length, hostname length, path length, query length |
| Special Characters | Dots, hyphens, @, ?, &, =, slashes, underscores |
| Domain Analysis | Entropy, subdomain count, TLD safety, brand match |
| Security | HTTPS, IP address, non-standard ports |
| Obfuscation | Hex encoding, double slashes, URL shorteners |
| Keywords | 50+ suspicious terms (login, verify, secure, etc.) |
| Spoofing | Brand names in subdomain/path, typosquatting patterns |

### ML Model
- **Algorithm:** Random Forest (300 trees)
- **Training Data:** ~1,600 URLs (safe + phishing, real + synthetic)
- **Accuracy:** ~95%+ with 5-fold cross-validation
- **Output:** Phishing/Safe verdict + confidence score (0-100%)

---

## 🌐 API Endpoints

### POST /api/analyze
```json
Request:  { "url": "http://paypal-login.xyz/verify" }
Response: {
  "verdict": "Phishing",
  "is_phishing": true,
  "confidence": 0.97,
  "risk_level": "High",
  "features": { ... },
  "explanation": {
    "summary": "...",
    "danger_signals": [...],
    "recommendations": [...]
  }
}
```

### POST /api/chat
```json
Request:  { "url": "http://...", "message": "Why is it phishing?" }
Response: { "reply": "Here's why..." }
```

---

## 🔍 Test Examples

| URL | Expected |
|-----|----------|
| `https://www.google.com` | ✅ Safe |
| `https://github.com` | ✅ Safe |
| `http://paypal-login-secure-verify.xyz` | 🔴 Phishing |
| `http://192.168.1.1/login/verify.php` | 🔴 Phishing |
| `http://google.com.account-secure.tk/signin` | 🔴 Phishing |
| `http://bit.ly/3xPhish` | 🔴 Phishing |
