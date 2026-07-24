from flask import Flask, request, jsonify
import pickle
import pandas as pd
import os
import sys
from flask_cors import CORS
import ssl
import socket
from urllib.parse import urlparse
import traceback

# Add the parent directory to sys.path to import from model.py
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from model import extract_features  # Import the function to extract features

app = Flask(__name__)
CORS(app)
# Define paths with proper directory handling
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
MODEL_PATH = os.path.join(parent_dir, "models", "phishing_model.pkl")
FEATURES_PATH = os.path.join(parent_dir, "models", "feature_names.pkl")

try:
    with open(MODEL_PATH, "rb") as f:
        model = pickle.load(f)
    
    with open(FEATURES_PATH, "rb") as f:
        feature_names = pickle.load(f)
    
    print(f"Successfully loaded model from {MODEL_PATH}")
except Exception as e:
    print(f"Error loading model: {e}")
    raise
#ssl check
def verify_ssl(url):

    if not url.startswith("https://"):
        return {
            "ssl_valid": False,
            "ssl_error": "Site does not use HTTPS"
        }

    try:

        parsed = urlparse(url)

        hostname = parsed.netloc.split(":")[0]

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as secure_sock:

                cert = secure_sock.getpeercert()

                return {
                    "ssl_valid": True,
                    "ssl_error": None,
                    "issuer": cert.get("issuer"),
                    "subject": cert.get("subject")
                }

    except Exception as e:

        return {
            "ssl_valid": False,
            "ssl_error": str(e)
        }

TRUSTED_DOMAINS = {
    "google.com", "youtube.com", "facebook.com", "twitter.com", "instagram.com",
    "linkedin.com", "apple.com", "microsoft.com", "wikipedia.org", "amazon.com",
    "github.com", "stackoverflow.com", "reddit.com", "netflix.com", "bing.com"
}

def is_trusted_domain(hostname):
    parts = hostname.split('.')
    if len(parts) >= 2:
        base_domain = f"{parts[-2]}.{parts[-1]}"
        return base_domain in TRUSTED_DOMAINS
    return False

@app.route('/predict', methods=['POST'])
def predict():
    try:
        # Parse request data
        data = request.get_json()
        if not data or 'url' not in data:
            return jsonify({"error": "Invalid request"}), 400
        
        url = data['url']
        ssl_result = verify_ssl(url)
        
        parsed = urlparse(url)
        hostname = parsed.netloc.split(":")[0]
        
        if is_trusted_domain(hostname) and ssl_result["ssl_valid"]:
            return jsonify({
                "url": url,
                "prediction": "Safe",
                "safe": True,
                "ssl_valid": True,
                "ssl_error": None,
                "confidence": 100.0,
                "message": "This site is a verified trusted domain."
            })

        # Extract features from URL
        features_dict = extract_features(url)
        
        # Ensure features are in the correct order
        features_df = pd.DataFrame([{name: features_dict.get(name, 0) for name in feature_names}])
        
        # Make prediction
        prediction = int(model.predict(features_df)[0])
        proba = model.predict_proba(features_df)[0]  # Get probability
        proba_legit = proba[0]
        proba_phish = proba[1]

        # Adjust probabilities based on SSL validity
        if not ssl_result["ssl_valid"]:
            # Invalid SSL heavily increases phishing probability
            proba_phish = min(1.0, proba_phish + 0.5)
            proba_legit = max(0.0, 1.0 - proba_phish)
        else:
            # Valid SSL gives a slight boost to legitimacy
            proba_legit = min(1.0, proba_legit + 0.1)
            proba_phish = max(0.0, 1.0 - proba_legit)

        # Determine message based on adjusted probabilities
        is_safe = bool(proba_legit > proba_phish)
        result = "Safe" if is_safe else "Phishing"
        confidence = float(round(max(proba_legit, proba_phish) * 100, 2))

        security_message = (
            "This site is secure"
            if is_safe
            else "This site is a phishing attempt!"
        )

        return jsonify({
            "url": url,
            "prediction": result,
            "safe": is_safe,
            "ssl_valid": ssl_result["ssl_valid"],
            "ssl_error": ssl_result["ssl_error"],
            "confidence": confidence,
            "message": security_message
        })
    
    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500

# Add a GET endpoint for easier testing in browsers
@app.route('/check', methods=['GET'])
def check():
    try:
        url = request.args.get('url')
        if not url:
            return jsonify({"error": "No URL provided"}), 400

        ssl_result = verify_ssl(url)
        parsed = urlparse(url)
        hostname = parsed.netloc.split(":")[0]

        if is_trusted_domain(hostname) and ssl_result["ssl_valid"]:
            return jsonify({
                "url": url,
                "prediction": "Safe",
                "safe": True,
                "ssl_valid": True,
                "ssl_error": None,
                "confidence": 100.0,
                "message": "This site is a verified trusted domain."
            })

        # Extract features from URL
        features_dict = extract_features(url)

        # Ensure features are in correct order
        features_df = pd.DataFrame([
            {
                name: features_dict.get(name, 0)
                for name in feature_names
            }
        ])

        # Make prediction
        prediction = int(model.predict(features_df)[0])
        proba = model.predict_proba(features_df)[0]
        
        proba_legit = proba[0]
        proba_phish = proba[1]

        # Adjust probabilities based on SSL validity
        if not ssl_result["ssl_valid"]:
            # Invalid SSL heavily increases phishing probability
            proba_phish = min(1.0, proba_phish + 0.5)
            proba_legit = max(0.0, 1.0 - proba_phish)
        else:
            # Valid SSL gives a slight boost to legitimacy
            proba_legit = min(1.0, proba_legit + 0.1)
            proba_phish = max(0.0, 1.0 - proba_legit)

        is_safe = bool(proba_legit > proba_phish)
        result = "Safe" if is_safe else "Phishing"
        confidence = float(round(max(proba_legit, proba_phish) * 100, 2))

        security_message = (
            "This site is secure"
            if is_safe
            else "This site is a phishing attempt!"
        )

        return jsonify({
            "url": url,
            "prediction": result,
            "safe": is_safe,
            "ssl_valid": ssl_result["ssl_valid"],
            "ssl_error": ssl_result["ssl_error"],
            "confidence": confidence,
            "message": security_message
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({
            "error": str(e)
        }), 500

if __name__ == '__main__':
    app.run(debug=True, port=5001)
