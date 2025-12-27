"""ML Classifier for phishing email detection"""
import pickle
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler


class PhishingClassifier:
    """
    Lightweight ML classifier for phishing detection.

    Supports Logistic Regression (default) and Random Forest.
    """

    def __init__(self, model_type='logistic'):
        """
        Initialize classifier.

        Args:
            model_type: 'logistic' or 'random_forest'
        """
        self.model_type = model_type
        self.model = None
        self.scaler = StandardScaler()
        self.feature_names = None

        if model_type == 'logistic':
            self.model = LogisticRegression(
                max_iter=1000,
                random_state=42,
                class_weight='balanced'  # Handle class imbalance
            )
        elif model_type == 'random_forest':
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                random_state=42,
                class_weight='balanced',
                n_jobs=-1
            )
        else:
            raise ValueError(f"Unknown model type: {model_type}")

    def train(self, X, y, feature_names=None):
        """
        Train the classifier.

        Args:
            X: Feature matrix (n_samples, n_features)
            y: Labels (n_samples,) - binary or multi-class
            feature_names: List of feature names (optional)
        """
        # Store feature names
        if feature_names is not None:
            self.feature_names = feature_names
        else:
            self.feature_names = [f"feature_{i}" for i in range(X.shape[1])]

        # Scale features
        X_scaled = self.scaler.fit_transform(X)

        # Train model
        print(f"Training {self.model_type} classifier...")
        self.model.fit(X_scaled, y)
        print(f"Training complete. Model accuracy on training set: {self.model.score(X_scaled, y):.3f}")

        return self

    def predict(self, X):
        """
        Predict classifications.

        Args:
            X: Feature matrix (n_samples, n_features)

        Returns:
            Array of predictions
        """
        if self.model is None:
            raise RuntimeError("Model not trained. Call train() first or load_model().")

        X_scaled = self.scaler.transform(X)
        return self.model.predict(X_scaled)

    def predict_proba(self, X):
        """
        Predict class probabilities.

        Args:
            X: Feature matrix (n_samples, n_features)

        Returns:
            Array of probabilities (n_samples, n_classes)
        """
        if self.model is None:
            raise RuntimeError("Model not trained. Call train() first or load_model().")

        X_scaled = self.scaler.transform(X)
        return self.model.predict_proba(X_scaled)

    def calculate_risk_score(self, X):
        """
        Calculate risk score (0-100) from probabilities.

        For binary classification (0=safe, 1=phishing):
        - Risk score = probability of phishing class * 100

        Args:
            X: Feature matrix (n_samples, n_features)

        Returns:
            Array of risk scores (0-100)
        """
        probas = self.predict_proba(X)

        # If binary classification, use probability of class 1 (phishing)
        if probas.shape[1] == 2:
            risk_scores = probas[:, 1] * 100  # Probability of phishing class
        else:
            # For multi-class, use max probability
            risk_scores = np.max(probas, axis=1) * 100

        return risk_scores

    def classify_from_risk_score(self, risk_score):
        """
        Convert risk score to classification label.

        Args:
            risk_score: Risk score (0-100)

        Returns:
            "Safe", "Suspicious", or "Phishing"
        """
        if risk_score <= 44:
            return "Safe"
        elif risk_score <= 70:
            return "Suspicious"
        else:
            return "Phishing"

    def get_feature_importances(self):
        """
        Get feature importances from trained model.

        Returns:
            Dict of {feature_name: importance}
        """
        if self.model is None:
            raise RuntimeError("Model not trained.")

        if hasattr(self.model, 'feature_importances_'):
            # Random Forest
            importances = self.model.feature_importances_
        elif hasattr(self.model, 'coef_'):
            # Logistic Regression - use absolute coefficients
            importances = np.abs(self.model.coef_[0])
        else:
            raise ValueError("Model doesn't support feature importances")

        # Normalize importances to sum to 1
        importances = importances / np.sum(importances)

        # Create dict of feature_name -> importance
        feature_importance_dict = {
            name: float(importance)
            for name, importance in zip(self.feature_names, importances)
        }

        return feature_importance_dict

    def get_top_features(self, n=5):
        """
        Get top N most important features.

        Args:
            n: Number of top features to return

        Returns:
            List of (feature_name, importance) tuples, sorted by importance desc
        """
        importances = self.get_feature_importances()
        sorted_features = sorted(importances.items(), key=lambda x: x[1], reverse=True)
        return sorted_features[:n]

    def save_model(self, filepath):
        """Save trained model and scaler to file."""
        if self.model is None:
            raise RuntimeError("No model to save. Train a model first.")

        with open(filepath, 'wb') as f:
            pickle.dump({
                'model': self.model,
                'scaler': self.scaler,
                'feature_names': self.feature_names,
                'model_type': self.model_type
            }, f)

        print(f"Model saved to {filepath}")

    def load_model(self, filepath):
        """Load trained model and scaler from file."""
        with open(filepath, 'rb') as f:
            data = pickle.load(f)

        self.model = data['model']
        self.scaler = data['scaler']
        self.feature_names = data['feature_names']
        self.model_type = data['model_type']

        print(f"Model loaded from {filepath}")
        return self


if __name__ == "__main__":
    # Quick test
    import pandas as pd
    from sklearn.datasets import make_classification

    # Generate synthetic data for testing
    X, y = make_classification(
        n_samples=1000,
        n_features=40,
        n_informative=30,
        n_redundant=5,
        n_classes=2,
        random_state=42
    )

    feature_names = [f"feature_{i}" for i in range(40)]

    # Train classifier
    clf = PhishingClassifier(model_type='logistic')
    clf.train(X[:800], y[:800], feature_names=feature_names)

    # Test prediction
    risk_scores = clf.calculate_risk_score(X[800:810])
    print(f"\nTest risk scores: {risk_scores}")

    for score in risk_scores:
        classification = clf.classify_from_risk_score(score)
        print(f"  Risk score: {score:.1f}% → Classification: {classification}")

    # Top features
    print(f"\nTop 5 features:")
    for feat, importance in clf.get_top_features(5):
        print(f"  {feat}: {importance:.4f}")
