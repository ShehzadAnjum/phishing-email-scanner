"""Explainability and user guidance generation"""


# User guidance templates per classification
GUIDANCE_TEMPLATES = {
    'Phishing': {
        'severity': 'danger',
        'actions': [
            "Do not click any links or download attachments",
            "Do not provide any personal or financial information",
            "Report this email to IT/security team",
            "Delete this email immediately"
        ]
    },
    'Suspicious': {
        'severity': 'caution',
        'actions': [
            "Verify the sender through an alternative channel (phone, official website)",
            "Avoid clicking links until sender is confirmed",
            "Check if you were expecting this email",
            "Contact IT/security if unsure"
        ]
    },
    'Safe': {
        'severity': 'safe',
        'actions': [
            "This email appears legitimate based on analysis",
            "Exercise standard caution with any links or attachments",
            "Verify sender if email requests sensitive information"
        ]
    }
}


class Explainer:
    """Generate plain-English explanations and user guidance"""

    def __init__(self):
        pass

    def generate_ml_explanation(self, top_features, human_readable_features):
        """
        Generate ML Analysis section for output.

        Args:
            top_features: List of (feature_name, importance) tuples
            human_readable_features: List of plain-English feature descriptions

        Returns:
            List of explanation strings (one per feature)
        """
        return human_readable_features

    def generate_user_guidance(self, classification):
        """
        Generate user guidance based on classification.

        Args:
            classification: "Safe", "Suspicious", or "Phishing"

        Returns:
            Dict with keys 'actions' (list) and 'severity_level' (string)
        """
        if classification not in GUIDANCE_TEMPLATES:
            # Fallback for unknown classification
            return {
                'actions': ["Unable to determine guidance for this classification"],
                'severity_level': 'unknown'
            }

        template = GUIDANCE_TEMPLATES[classification]

        return {
            'actions': template['actions'],
            'severity_level': template['severity']
        }

    def format_full_output(self, classification_result):
        """
        Format complete classification result to match required output format.

        Args:
            classification_result: Dict containing risk_assessment, feature_analysis,
                                 llm_review (optional), user_guidance

        Returns:
            Formatted string matching original requirements
        """
        result = classification_result
        risk = result['risk_assessment']
        features = result['feature_analysis']
        guidance = result['user_guidance']
        llm = result.get('llm_review')

        output = []

        # Final Verdict and Risk Score
        output.append(f"Final Verdict: {risk['classification']}")
        output.append(f"Risk Score: {int(risk['risk_score'])}%")
        output.append("")

        # ML Analysis
        output.append("ML Analysis:")
        for feature_desc in features['human_readable_features']:
            output.append(f"• {feature_desc}")
        output.append("")

        # LLM Review (optional - only if present)
        if llm:
            output.append("LLM Review:")
            output.append(llm['explanation_text'])
            output.append("")

        # User Guidance
        output.append("User Guidance:")
        for action in guidance['actions']:
            output.append(action)

        return "\n".join(output)


if __name__ == "__main__":
    # Test explainer
    from phishing_scanner.models import create_risk_assessment, create_feature_analysis, create_user_guidance, create_classification_result

    explainer = Explainer()

    # Test case: Phishing email
    risk_assessment = create_risk_assessment(
        risk_score=76.0,
        classification="Phishing",
        confidence=0.92
    )

    feature_analysis = create_feature_analysis(
        top_features=[
            ("urgency_word_count", 0.25),
            ("external_link_count", 0.20),
            ("domain_mismatch", 0.18)
        ],
        human_readable_features=[
            "Urgent language detected",
            "Multiple links to external websites",
            "Sender domain doesn't match claimed organization"
        ],
        is_high_impact=False
    )

    user_guidance = explainer.generate_user_guidance("Phishing")

    classification_result = create_classification_result(
        email_id="test001",
        risk_assessment=risk_assessment,
        feature_analysis=feature_analysis,
        user_guidance=user_guidance,
        llm_review=None
    )

    print("=== FORMATTED OUTPUT ===\n")
    print(explainer.format_full_output(classification_result))

    print("\n\n=== TEST ALL CLASSIFICATIONS ===\n")
    for classification in ['Safe', 'Suspicious', 'Phishing']:
        guidance = explainer.generate_user_guidance(classification)
        print(f"{classification}:")
        print(f"  Severity: {guidance['severity_level']}")
        print(f"  Actions: {guidance['actions'][:2]}")  # Show first 2 actions
        print()
