# ✅ predict_lexical.py - AMÉLIORÉ
import os
import sys
import argparse
import joblib
from typing import Dict, Any, Optional
from urllib.parse import urlparse

from src.lexical.features import extract_features
from src.lexical.whitelist import is_trusted


def predict(url: str, model_path: str = "models/lexical_model.pkl") -> Optional[Dict[str, Any]]:
    """
    Predict if URL is phishing using lexical ML model.
    
    Args:
        url: URL to predict
        model_path: Path to ML model file
        
    Returns:
        Dictionary with prediction or None if error
    """
    try:
        # Check whitelist first (fast path)
        if is_trusted(url):
            return {
                "prediction": "SAFE",
                "score": 0.0,
                "reason": "Trusted domain (whitelist)"
            }
        
        # Extract features
        features = extract_features(url)
        
        if features is None:
            return {
                "prediction": "ERROR",
                "score": None,
                "reason": "Invalid URL"
            }
        
        # Load model
        if not os.path.exists(model_path):
            return {
                "prediction": "ERROR",
                "score": None,
                "reason": f"Model not found: {model_path}"
            }
        
        model = joblib.load(model_path)
        
        # Prepare feature vector (assume features ordered)
        saved_columns = joblib.load(
            "models/feature_columns.pkl"
        )

        feature_vector = [
            features.get(col, 0)
            for col in saved_columns
        ]
        
        # Predict
        score = model.predict_proba([feature_vector])[0][1]  # Phishing probability
        prediction = "MALICIOUS" if score > 0.5 else "SAFE"
        
        return {
            "prediction": prediction,
            "score": float(score),
            "reason": f"Lexical score: {score:.4f}"
        }
        
    except Exception as e:
        return {
            "prediction": "ERROR",
            "score": None,
            "reason": str(e)
        }


def main():
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="Predict phishing URL using lexical ML")
    parser.add_argument("--url", type=str, required=True, help="URL to predict")
    parser.add_argument("--model", type=str, default="models/lexical_model.pkl", help="Model path")
    
    args = parser.parse_args()
    
    result = predict(args.url, args.model)
    
    if result:
        print(f"Prediction: {result['prediction']}")
        print(f"Score: {result['score']}")
        print(f"Reason: {result['reason']}")


if __name__ == "__main__":
    main()