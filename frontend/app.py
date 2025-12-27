"""Simple Flask web frontend for phishing email scanner"""
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from flask import Flask, render_template, request, jsonify
from phishing_scanner.feature_extractor import FeatureExtractor
from phishing_scanner.classifier import PhishingClassifier
from phishing_scanner.explainer import Explainer
from phishing_scanner.llm_escalator import should_escalate_to_llm
from phishing_scanner.llm_explainer import generate_llm_explanation
from phishing_scanner.models import (
    create_email, create_risk_assessment, create_feature_analysis,
    create_user_guidance, create_llm_review, create_classification_result
)
from dotenv import load_dotenv
import time

# Load environment variables
load_dotenv()

app = Flask(__name__)

# Initialize components
feature_extractor = FeatureExtractor()
classifier = None  # Will be loaded on first request
explainer = Explainer()


def load_classifier_model():
    """Load trained classifier model"""
    global classifier

    if classifier is not None:
        return classifier

    model_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'models', 'phishing_classifier.pkl')

    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"Trained model not found at {model_path}. "
            "Please train the model first by running notebooks/02_model_training.ipynb"
        )

    classifier = PhishingClassifier()
    classifier.load_model(model_path)
    print(f"Classifier loaded successfully from {model_path}")

    return classifier


@app.route('/')
def index():
    """Home page with email input form"""
    return render_template('index.html')


@app.route('/test-samples')
def get_test_samples():
    """Return curated test samples from Kaggle dataset"""
    samples = [
        {
            'id': 1,
            'name': 'Phishing: PayPal Suspended',
            'sender': 'security@paypa1-alert.tk',
            'subject': 'URGENT: Account Suspended - Immediate Action Required',
            'body': 'URGENT SECURITY ALERT! Your PayPal account has been suspended due to suspicious activity. You MUST verify your account within 24 hours or it will be permanently closed. Click here immediately to restore access and update your banking information, credit card details, and social security number. This is your final warning!',
            'expected_label': 'Phishing'
        },
        {
            'id': 2,
            'name': 'Safe: Team Meeting',
            'sender': 'sarah.johnson@company.com',
            'subject': 'Team Meeting Tomorrow at 2pm',
            'body': 'Hi team, Just a reminder that we have our weekly sync tomorrow at 2pm in Conference Room B. Please come prepared with your project updates. Let me know if you have any conflicts. Thanks, Sarah',
            'expected_label': 'Safe'
        },
        {
            'id': 3,
            'name': 'Phishing: Wire Transfer',
            'sender': 'ceo@company-finance.net',
            'subject': 'Urgent Wire Transfer Request',
            'body': 'Hi, I need you to process an urgent wire transfer of $50,000 to the account below. This is confidential and time-sensitive. Please confirm when done. Account: 123456789, Routing: 987654321. Thanks, CEO',
            'expected_label': 'Phishing'
        },
        {
            'id': 4,
            'name': 'Phishing: Microsoft 365',
            'sender': 'admin@microsoft-support.tk',
            'subject': 'Your Microsoft 365 subscription expires today!',
            'body': 'Dear User, Your Microsoft 365 subscription expires TODAY! To avoid losing access to your files and email, click the link below immediately to renew. CLICK HERE to verify your payment method. Failure to act will result in permanent account deletion. Microsoft Support Team',
            'expected_label': 'Phishing'
        },
        {
            'id': 5,
            'name': 'Safe: Project Update',
            'sender': 'mike.chen@techcorp.com',
            'subject': 'Q4 Project Status Update',
            'body': 'Hello everyone, Attached is the Q4 project status update. Key highlights: Phase 1 completed on schedule, Phase 2 is 60% complete. Next milestone is Dec 15th. Let me know if you have questions during tomorrow\'s standup. Best, Mike',
            'expected_label': 'Safe'
        },
        {
            'id': 6,
            'name': 'Phishing: IT Password Reset',
            'sender': 'helpdesk@it-support.ml',
            'subject': 'IT-Service Help Desk: Password Expiry',
            'body': 'Password will expire in 3 days. Click Here To Validate E-mail immediately or your account will be locked. Thank you, IT-Service Help Desk',
            'expected_label': 'Phishing'
        },
        {
            'id': 7,
            'name': 'Safe: Enron Business Email',
            'sender': 'internal@enron.com',
            'subject': 'HPL Nom for May 25, 2001',
            'body': '( see attached file : hplno 525 . xls ) Please review the nomination volumes for May 25th and confirm the allocations are correct. Let me know if you need any adjustments. - hplno 525 . xls',
            'expected_label': 'Safe'
        },
        {
            'id': 8,
            'name': 'Phishing: Amazon Account',
            'sender': 'amazon@croydonpodiatrygroup.com.au',
            'subject': 'Important Security Update',
            'body': 'Dear Customer, You have received this email because we believe that your amazon account has been recently compromised. Click Here to update your account. Returns are easy. Visit our Online Return Center. We hope to see you again soon! Amazon.com',
            'expected_label': 'Phishing'
        },
        {
            'id': 9,
            'name': 'Safe: Weekly Newsletter',
            'sender': 'newsletter@company.com',
            'subject': 'Weekly Company Newsletter - Dec 2025',
            'body': 'Welcome to this week\'s newsletter! Here are the highlights: 1. New employee orientation next Monday. 2. Holiday party on Dec 20th. 3. Q4 results looking strong. 4. Remember to submit timesheets by Friday. Have a great week!',
            'expected_label': 'Safe'
        },
        {
            'id': 10,
            'name': 'Phishing: Bank of America',
            'sender': 'security@boa-alerts.tk',
            'subject': 'Bank of America Alert: Online Account Locked',
            'body': 'ALERT: Your Bank of America online account has been temporarily locked due to failed login attempts. To unlock your account and prevent fraudulent activity, click the secure link below immediately. You must verify your identity within 24 hours. Bank of America Security Team',
            'expected_label': 'Phishing'
        },
        {
            'id': 11,
            'name': 'Safe: Lunch Plans',
            'sender': 'colleague@work.com',
            'subject': 'Lunch today?',
            'body': 'Hey, want to grab lunch today? I was thinking of trying that new Thai place on Main Street. Let me know if 12:30 works for you. - John',
            'expected_label': 'Safe'
        },
        {
            'id': 12,
            'name': 'Phishing: Apple ID Verification',
            'sender': 'support@apple-verify.ga',
            'subject': 'Validate Your Apple ID Account Information Now',
            'body': 'Dear iTunes Customer, This is an automatic message sent by our security system to let you know that you have 48 hours to confirm your account information. Your iTunes account has been frozen because we are unable to validate your account information. Click Here To Validate Your Account. Apple Security Department',
            'expected_label': 'Phishing'
        }
    ]
    return jsonify(samples)


@app.route('/analyze', methods=['POST'])
def analyze_email():
    """Analyze email and return classification result with detailed metrics"""
    start_time = time.time()

    try:
        # Get email data from request
        data = request.get_json()

        sender = data.get('sender', '')
        subject = data.get('subject', '')
        body = data.get('body', '')

        # Validate input
        if not sender or not subject or not body:
            return jsonify({'error': 'Missing required fields (sender, subject, body)'}), 400

        # Create email dict
        email = create_email(
            email_id="web_input",
            sender=sender,
            subject=subject,
            body=body,
            links=[],  # TODO: Extract links from body
            attachments=[]
        )

        # Extract features
        features = feature_extractor.extract_features(email)

        # Convert features to array for classifier
        import pandas as pd
        features_df = pd.DataFrame([features])

        # Load classifier
        clf = load_classifier_model()

        # Get predictions and probabilities
        raw_risk_score = clf.calculate_risk_score(features_df.values)[0]
        probabilities = clf.predict_proba(features_df.values)[0]

        # === SAFETY HEURISTICS: Adjust score for obviously safe emails ===
        # This prevents false positives on legitimate short business emails
        safety_adjustment = 0

        # RED FLAGS - if ANY of these are present, do NOT apply safety adjustment
        has_suspicious_tld = features.get('suspicious_tld', 0) == 1
        has_urgency = features.get('urgency_word_count', 0) >= 2
        has_threats = features.get('threat_word_count', 0) >= 1
        has_domain_mismatch = features.get('domain_mismatch', 0) == 1
        has_generic_greeting = features.get('generic_greeting', 0) == 1

        red_flags_present = has_suspicious_tld or has_urgency or has_threats or has_domain_mismatch or has_generic_greeting

        # Only apply safety adjustment if NO red flags
        if not red_flags_present:
            # Check for safe indicators (legitimate business email patterns)
            has_no_urgency = features.get('urgency_word_count', 0) == 0
            has_no_threats = features.get('threat_word_count', 0) == 0
            has_no_financial = features.get('financial_keyword_count', 0) == 0
            has_legitimate_domain = features.get('suspicious_tld', 0) == 0
            has_no_domain_mismatch = features.get('domain_mismatch', 0) == 0
            is_not_high_impact = features.get('is_high_impact', 0) == 0

            # Count safe indicators
            safe_indicators = sum([
                has_no_urgency,
                has_no_threats,
                has_no_financial,
                has_legitimate_domain,
                has_no_domain_mismatch,
                is_not_high_impact
            ])

            # If email has many safe indicators, reduce risk score
            if safe_indicators == 6:
                safety_adjustment = -40
            elif safe_indicators >= 5:
                safety_adjustment = -30
            elif safe_indicators >= 4:
                safety_adjustment = -20

        # Apply adjustment (capped at 0-100)
        risk_score = max(0, min(100, raw_risk_score + safety_adjustment))
        classification = clf.classify_from_risk_score(risk_score)

        # Get top features for explainability
        top_features = clf.get_top_features(n=5)
        all_feature_importances = clf.get_feature_importances()
        human_readable_features = feature_extractor.get_human_readable_features(features, top_features)

        # Create feature analysis
        is_high_impact = bool(features.get('is_high_impact', 0))
        high_impact_categories = feature_extractor.detect_high_impact_categories(features)

        feature_analysis = create_feature_analysis(
            top_features=top_features,
            human_readable_features=human_readable_features,
            is_high_impact=is_high_impact,
            high_impact_categories=high_impact_categories
        )

        # Create risk assessment with confidence
        confidence = float(max(probabilities))
        risk_assessment = create_risk_assessment(
            risk_score=risk_score,
            classification=classification,
            confidence=confidence
        )

        # Generate user guidance
        user_guidance = explainer.generate_user_guidance(classification)

        # Check if LLM escalation needed
        should_escalate, escalation_reason = should_escalate_to_llm(risk_score, is_high_impact)

        llm_review = None
        if should_escalate:
            try:
                # Generate LLM explanation
                llm_result = generate_llm_explanation(
                    email=email,
                    risk_score=risk_score,
                    classification=classification,
                    top_features_readable=human_readable_features
                )

                if llm_result:
                    llm_review = create_llm_review(
                        explanation_text=llm_result['explanation_text'],
                        escalation_reason=escalation_reason,
                        llm_provider=llm_result['llm_provider']
                    )
            except Exception as e:
                print(f"LLM escalation failed: {e}")
                # Graceful degradation - continue without LLM review

        # Create final classification result
        processing_time = time.time() - start_time

        classification_result = create_classification_result(
            email_id="web_input",
            risk_assessment=risk_assessment,
            feature_analysis=feature_analysis,
            user_guidance=user_guidance,
            llm_review=llm_review,
            processing_time=processing_time
        )

        # Format output
        formatted_output = explainer.format_full_output(classification_result)

        # === ADDITIONAL INFO: Detailed metrics for enhanced output ===

        # Categorize features by type
        linguistic_features = {k: v for k, v in features.items() if k in [
            'urgency_word_count', 'financial_keyword_count', 'threat_word_count',
            'exclamation_count', 'question_mark_count', 'all_caps_count',
            'generic_greeting', 'currency_symbol_count', 'percentage_sign_count',
            'urgency_score', 'subject_length', 'contains_re'
        ]}

        structural_features = {k: v for k, v in features.items() if k in [
            'link_count', 'external_link_count', 'link_to_text_ratio',
            'html_present', 'attachment_count', 'suspicious_attachment',
            'email_length_chars', 'email_length_words', 'short_email', 'very_long_email'
        ]}

        metadata_features = {k: v for k, v in features.items() if k in [
            'domain_mismatch', 'email_in_body', 'reply_to_mismatch',
            'suspicious_tld', 'free_email_provider', 'sender_name_mismatch',
            'has_unsubscribe_link', 'spf_fail'
        ]}

        high_impact_features = {k: v for k, v in features.items() if k in [
            'has_finance_keywords', 'has_hr_keywords', 'has_executive_keywords',
            'has_security_keywords', 'is_high_impact'
        ]}

        # Get top 10 features with their importance and values
        top_10_features = clf.get_top_features(n=10)
        top_features_detailed = [
            {
                'name': name,
                'importance': round(importance * 100, 2),
                'value': features.get(name, 0),
                'description': feature_extractor.get_human_readable_features(
                    {name: features.get(name, 0)}, [(name, importance)]
                )[0] if features.get(name, 0) > 0 else f"{name.replace('_', ' ').title()} (inactive)"
            }
            for name, importance in top_10_features
        ]

        # Risk score breakdown
        risk_breakdown = {
            'score': round(risk_score, 1),
            'safe_threshold': 44,
            'suspicious_threshold': 70,
            'phishing_threshold': 100,
            'distance_to_next_category': round(
                (44 - risk_score) if risk_score <= 44 else
                (70 - risk_score) if risk_score <= 70 else
                (100 - risk_score), 1
            ),
            'probability_safe': round(probabilities[0] * 100, 1) if len(probabilities) > 1 else round((100 - risk_score), 1),
            'probability_phishing': round(probabilities[1] * 100, 1) if len(probabilities) > 1 else round(risk_score, 1)
        }

        # Escalation analysis
        escalation_info = {
            'should_escalate': should_escalate,
            'reason': escalation_reason,
            'reason_description': {
                'borderline_score': 'Risk score is in borderline range (45-70)',
                'high_impact_context': 'Email contains high-impact keywords (finance, HR, executive, security)',
                None: 'No escalation needed'
            }.get(escalation_reason, 'Unknown'),
            'llm_available': llm_review is not None
        }

        # Email statistics
        email_stats = {
            'total_chars': len(body),
            'total_words': len(body.split()),
            'total_sentences': body.count('.') + body.count('!') + body.count('?'),
            'avg_word_length': round(sum(len(w) for w in body.split()) / max(len(body.split()), 1), 1),
            'uppercase_ratio': round(sum(1 for c in body if c.isupper()) / max(len(body), 1) * 100, 1)
        }

        additional_info = {
            'feature_categories': {
                'linguistic': linguistic_features,
                'structural': structural_features,
                'metadata': metadata_features,
                'high_impact': high_impact_features
            },
            'top_features_detailed': top_features_detailed,
            'risk_breakdown': risk_breakdown,
            'escalation_info': escalation_info,
            'email_stats': email_stats,
            'model_info': {
                'type': clf.model_type,
                'confidence': round(confidence * 100, 1),
                'total_features_used': len(features)
            }
        }

        # Return JSON response with additional info
        return jsonify({
            'success': True,
            'result': classification_result,
            'formatted_output': formatted_output,
            'processing_time': processing_time,
            'additional_info': additional_info
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    print("\n" + "="*60)
    print("🔍 Phishing Email Scanner - Web Interface")
    print("="*60)
    print("\nStarting Flask application...")
    print("Access the web interface at: http://localhost:5000")
    print("\nPress CTRL+C to stop the server\n")

    app.run(debug=True, host='0.0.0.0', port=5000)
