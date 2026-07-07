"""
app.py
======
Flask REST API for the Intelligent Phishing URL Detection System.

Endpoints:
  POST /api/analyze  — Analyze a URL and return verdict + explanation
  POST /api/chat     — Ask a follow-up question about a previously analyzed URL
  GET  /api/health   — Health check
"""

import os
import sys
import joblib
import numpy as np
from flask import Flask, request, jsonify
from flask_cors import CORS

# Allow imports from the parent/model directories
sys.path.insert(0, os.path.dirname(__file__))

from model.feature_extractor import extract_features, features_to_vector
from explainer import generate_explanation
from chatbot import get_chatbot_response

# ─────────────────────────────────────────────────────────────────
# Flask app setup
# ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)  # Allow frontend (different port) to call the API

# ─────────────────────────────────────────────────────────────────
# Load trained model
# ─────────────────────────────────────────────────────────────────
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model", "phishing_model.pkl")

def load_model():
    if not os.path.exists(MODEL_PATH):
        print("=" * 60)
        print("  ERROR: Model not found!")
        print(f"  Expected: {MODEL_PATH}")
        print("  Please run: python model/train_model.py")
        print("=" * 60)
        return None
    print(f"[INFO] Loading model from {MODEL_PATH}")
    model = joblib.load(MODEL_PATH)
    print("[INFO] Model loaded successfully.")
    return model


model = load_model()
print("=" * 60)
print("DEBUG MODEL =", model)
print("=" * 60)


# ─────────────────────────────────────────────────────────────────
# In-memory session context (for chatbot follow-up)
# In production, use Redis or a database.
# ─────────────────────────────────────────────────────────────────
session_context = {}


# ─────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────

@app.route("/api/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return jsonify({
        "status": "ok",
        "model_loaded": model is not None,
        "version": "1.0.0"
    })


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    Analyze a URL.

    Request body (JSON):
        { "url": "http://example.com" }

    Response (JSON):
        {
            "url": "...",
            "is_phishing": true/false,
            "confidence": 0.95,
            "verdict": "Phishing" / "Safe",
            "risk_level": "High" / "Medium" / "Low" / "Safe",
            "features": { ... },
            "explanation": {
                "summary": "...",
                "danger_signals": [...],
                "safe_signals": [...],
                "recommendations": [...]
            }
        }
    """
    if model is None:
        return jsonify({"error": "Model not loaded. Please train the model first."}), 503

    data = request.get_json(silent=True)
    if not data or "url" not in data:
        return jsonify({"error": "Please provide a 'url' field in the request body."}), 400

    url = data["url"].strip()
    if not url:
        return jsonify({"error": "URL cannot be empty."}), 400

    # Remove any surrounding quotes the user might have typed
    url = url.strip('"').strip("'")

    try:
        # 1. Extract features — works for ANY URL
        features = extract_features(url)
        vector   = features_to_vector(features)
        X        = np.array([vector])

        # 2. Predict
        prediction   = int(model.predict(X)[0])       # 0=safe, 1=phishing
        probabilities = model.predict_proba(X)[0]       # [P(safe), P(phishing)]
        confidence   = float(probabilities[prediction])
        phishing_prob = float(probabilities[1])

        is_phishing = prediction == 1

        # 3. Risk level
        if is_phishing:
            if phishing_prob >= 0.80:
                risk_level = "High"
            elif phishing_prob >= 0.60:
                risk_level = "Medium"
            else:
                risk_level = "Low"
        else:
            risk_level = "Safe"

        # 4. Generate explanation
        explanation = generate_explanation(features, url, is_phishing, confidence)

        # 5. Store context for chatbot
        ctx_key = url
        session_context[ctx_key] = {
            "url":            url,
            "is_phishing":    is_phishing,
            "confidence":     confidence,
            "phishing_prob":  phishing_prob,
            "features":       features,
            "danger_signals": explanation["danger_signals"],
            "safe_signals":   explanation["safe_signals"],
        }

        # 6. Build response
        response = {
            "url":         url,
            "is_phishing": is_phishing,
            "confidence":  round(confidence, 4),
            "phishing_probability": round(phishing_prob, 4),
            "verdict":     "Phishing" if is_phishing else "Safe",
            "risk_level":  risk_level,
            "features":    features,
            "explanation": explanation,
        }

        return jsonify(response), 200

    except Exception as e:
        return jsonify({"error": f"Analysis failed: {str(e)}"}), 500


@app.route("/api/chat", methods=["POST"])
def chat():
    """
    Answer a follow-up question about a previously analyzed URL.

    Request body (JSON):
        {
            "url": "http://example.com",   (the URL that was analyzed)
            "message": "Why is it phishing?"
        }

    Response (JSON):
        { "reply": "Here's why..." }
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid request body."}), 400

    url     = data.get("url", "").strip().strip('"').strip("'")
    message = data.get("message", "").strip()

    if not message:
        return jsonify({"error": "Please provide a 'message' field."}), 400

    # Get context for this URL (if it was analyzed before)
    context = session_context.get(url, {
        "url":         url,
        "is_phishing": None,
        "confidence":  0.5,
        "features":    {},
        "danger_signals": [],
    })

    # Get chatbot response
    reply = get_chatbot_response(message, context)

    return jsonify({"reply": reply}), 200


# ─────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  Phishing URL Detector — Flask Backend")
    print("  Running on: http://localhost:5000")
    print("  API endpoints:")
    print("    GET  /api/health")
    print("    POST /api/analyze")
    print("    POST /api/chat")
    print("=" * 60 + "\n")
    app.run(debug=True, host="0.0.0.0", port=5000)
