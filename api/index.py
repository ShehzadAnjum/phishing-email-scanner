"""Vercel serverless function wrapper for Flask app"""
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, render_template, request, jsonify, send_from_directory
from phishing_scanner.feature_extractor import FeatureExtractor
from phishing_scanner.classifier import PhishingClassifier
from phishing_scanner.explainer import Explainer
from phishing_scanner.llm_escalator import should_escalate_to_llm
from phishing_scanner.llm_explainer import generate_llm_explanation
from phishing_scanner.models import (
    create_email, create_risk_assessment, create_feature_analysis,
    create_user_guidance, create_llm_review, create_classification_result
)
import time

# Initialize Flask with correct template/static paths
template_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend', 'templates')
static_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend', 'static')

app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)

# Initialize components
feature_extractor = FeatureExtractor()
classifier = None
explainer = Explainer()


def load_classifier_model():
    """Load trained classifier model"""
    global classifier
    if classifier is not None:
        return classifier

    model_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'models', 'phishing_classifier.pkl')

    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model not found at {model_path}")

    classifier = PhishingClassifier()
    classifier.load_model(model_path)
    return classifier


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/test-samples')
def get_test_samples():
    samples = [
        {'id': 1, 'name': 'Phishing: PayPal Suspended', 'sender': 'security@paypa1-alert.tk', 'subject': 'URGENT: Account Suspended', 'body': 'URGENT SECURITY ALERT! Your PayPal account has been suspended. You MUST verify within 24 hours or it will be closed. Click here to update your banking information.', 'expected_label': 'Phishing'},
        {'id': 2, 'name': 'Safe: Team Meeting', 'sender': 'sarah.johnson@company.com', 'subject': 'Team Meeting Tomorrow at 2pm', 'body': 'Hi team, Just a reminder that we have our weekly sync tomorrow at 2pm in Conference Room B. Please come prepared with your project updates. Thanks, Sarah', 'expected_label': 'Safe'},
        {'id': 3, 'name': 'Phishing: Wire Transfer', 'sender': 'ceo@company-finance.net', 'subject': 'Urgent Wire Transfer Request', 'body': 'Hi, I need you to process an urgent wire transfer of $50,000 to the account below. This is confidential. Account: 123456789. Thanks, CEO', 'expected_label': 'Phishing'},
        {'id': 4, 'name': 'Safe: Project Update', 'sender': 'mike.chen@techcorp.com', 'subject': 'Q4 Project Status Update', 'body': 'Hello everyone, Attached is the Q4 project status update. Phase 1 completed on schedule. Let me know if you have questions. Best, Mike', 'expected_label': 'Safe'},
        {'id': 5, 'name': 'Phishing: Microsoft 365', 'sender': 'admin@microsoft-support.tk', 'subject': 'Your subscription expires today!', 'body': 'Dear User, Your Microsoft 365 subscription expires TODAY! Click the link to renew. Failure to act will result in account deletion. Microsoft Support', 'expected_label': 'Phishing'},
        {'id': 6, 'name': 'Safe: Lunch Plans', 'sender': 'colleague@work.com', 'subject': 'Lunch today?', 'body': 'Hey, want to grab lunch today? I was thinking of trying that new Thai place. Let me know if 12:30 works. - John', 'expected_label': 'Safe'},
    ]
    return jsonify(samples)


@app.route('/analyze', methods=['POST'])
def analyze_email():
    start_time = time.time()
    try:
        data = request.get_json()
        sender = data.get('sender', '')
        subject = data.get('subject', '')
        body = data.get('body', '')

        if not sender or not subject or not body:
            return jsonify({'error': 'Missing required fields'}), 400

        email = create_email(email_id="web", sender=sender, subject=subject, body=body, links=[], attachments=[])
        features = feature_extractor.extract_features(email)

        import pandas as pd
        features_df = pd.DataFrame([features])
        clf = load_classifier_model()

        raw_risk_score = clf.calculate_risk_score(features_df.values)[0]
        probabilities = clf.predict_proba(features_df.values)[0]

        # Safety heuristics
        safety_adjustment = 0
        has_suspicious_tld = features.get('suspicious_tld', 0) == 1
        has_urgency = features.get('urgency_word_count', 0) >= 2
        has_threats = features.get('threat_word_count', 0) >= 1
        has_domain_mismatch = features.get('domain_mismatch', 0) == 1
        has_generic_greeting = features.get('generic_greeting', 0) == 1

        red_flags = has_suspicious_tld or has_urgency or has_threats or has_domain_mismatch or has_generic_greeting

        if not red_flags:
            safe_count = sum([
                features.get('urgency_word_count', 0) == 0,
                features.get('threat_word_count', 0) == 0,
                features.get('financial_keyword_count', 0) == 0,
                features.get('suspicious_tld', 0) == 0,
                features.get('domain_mismatch', 0) == 0,
                features.get('is_high_impact', 0) == 0
            ])
            if safe_count == 6:
                safety_adjustment = -40
            elif safe_count >= 5:
                safety_adjustment = -30
            elif safe_count >= 4:
                safety_adjustment = -20

        risk_score = max(0, min(100, raw_risk_score + safety_adjustment))
        classification = clf.classify_from_risk_score(risk_score)

        top_features = clf.get_top_features(n=5)
        human_readable = feature_extractor.get_human_readable_features(features, top_features)
        is_high_impact = bool(features.get('is_high_impact', 0))

        feature_analysis = create_feature_analysis(top_features=top_features, human_readable_features=human_readable, is_high_impact=is_high_impact, high_impact_categories=feature_extractor.detect_high_impact_categories(features))
        risk_assessment = create_risk_assessment(risk_score=risk_score, classification=classification, confidence=float(max(probabilities)))
        user_guidance = explainer.generate_user_guidance(classification)

        should_escalate, escalation_reason = should_escalate_to_llm(risk_score, is_high_impact)
        llm_review = None

        processing_time = time.time() - start_time
        classification_result = create_classification_result(email_id="web", risk_assessment=risk_assessment, feature_analysis=feature_analysis, user_guidance=user_guidance, llm_review=llm_review, processing_time=processing_time)

        # Additional info
        additional_info = {
            'feature_categories': {
                'linguistic': {k: v for k, v in features.items() if k in ['urgency_word_count', 'financial_keyword_count', 'threat_word_count', 'exclamation_count', 'generic_greeting', 'urgency_score']},
                'structural': {k: v for k, v in features.items() if k in ['link_count', 'email_length_chars', 'email_length_words', 'short_email']},
                'metadata': {k: v for k, v in features.items() if k in ['domain_mismatch', 'suspicious_tld', 'sender_name_mismatch']},
                'high_impact': {k: v for k, v in features.items() if k in ['has_finance_keywords', 'has_security_keywords', 'is_high_impact']}
            },
            'top_features_detailed': [{'name': n, 'importance': round(i*100, 2), 'value': features.get(n, 0)} for n, i in clf.get_top_features(n=10)],
            'risk_breakdown': {'score': round(risk_score, 1), 'probability_safe': round(probabilities[0]*100, 1), 'probability_phishing': round(probabilities[1]*100, 1)},
            'escalation_info': {'should_escalate': should_escalate, 'reason': escalation_reason},
            'email_stats': {'total_chars': len(body), 'total_words': len(body.split())},
            'model_info': {'type': clf.model_type, 'confidence': round(max(probabilities)*100, 1), 'total_features_used': len(features)}
        }

        return jsonify({'success': True, 'result': classification_result, 'formatted_output': explainer.format_full_output(classification_result), 'processing_time': processing_time, 'additional_info': additional_info})

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


# Vercel handler
app = app
