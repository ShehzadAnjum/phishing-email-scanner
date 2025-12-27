"""Simple dict-based data structures for phishing scanner"""


def create_email(email_id, sender, subject, body, links=None, attachments=None):
    """Create email dict structure."""
    return {
        'email_id': email_id,
        'sender': sender,
        'subject': subject,
        'body': body,
        'links': links or [],
        'attachments': attachments or []
    }


def create_risk_assessment(risk_score, classification, confidence=None):
    """
    Create risk assessment dict.

    Args:
        risk_score: Risk score 0-100
        classification: "Safe", "Suspicious", or "Phishing"
        confidence: Optional classifier confidence 0-1
    """
    return {
        'risk_score': risk_score,
        'classification': classification,
        'confidence': confidence
    }


def create_feature_analysis(top_features, human_readable_features, is_high_impact=False, high_impact_categories=None):
    """
    Create feature analysis dict.

    Args:
        top_features: List of (feature_name, importance_score) tuples
        human_readable_features: List of plain-English feature descriptions
        is_high_impact: Whether high-impact keywords detected
        high_impact_categories: List of matched categories (e.g., ["finance", "HR"])
    """
    return {
        'top_features': top_features,
        'human_readable_features': human_readable_features,
        'is_high_impact': is_high_impact,
        'high_impact_categories': high_impact_categories or []
    }


def create_llm_review(explanation_text, escalation_reason, llm_provider='anthropic'):
    """
    Create LLM review dict.

    Args:
        explanation_text: Plain-English summary from LLM
        escalation_reason: "borderline_score" or "high_impact_context"
        llm_provider: "openai" or "anthropic"
    """
    return {
        'explanation_text': explanation_text,
        'escalation_reason': escalation_reason,
        'llm_provider': llm_provider
    }


def create_user_guidance(actions, severity_level):
    """
    Create user guidance dict.

    Args:
        actions: List of actionable recommendations
        severity_level: "safe", "caution", or "danger"
    """
    return {
        'actions': actions,
        'severity_level': severity_level
    }


def create_classification_result(email_id, risk_assessment, feature_analysis, user_guidance, llm_review=None, processing_time=None):
    """
    Create complete classification result dict.

    Args:
        email_id: Reference to analyzed email
        risk_assessment: Risk assessment dict
        feature_analysis: Feature analysis dict
        user_guidance: User guidance dict
        llm_review: Optional LLM review dict
        processing_time: Optional processing time in seconds
    """
    return {
        'email_id': email_id,
        'risk_assessment': risk_assessment,
        'feature_analysis': feature_analysis,
        'llm_review': llm_review,
        'user_guidance': user_guidance,
        'processing_time_seconds': processing_time
    }


def format_output(classification_result):
    """
    Format classification result to match required output format.

    Returns:
        Formatted string matching original requirements sample output
    """
    result = classification_result
    risk = result['risk_assessment']
    features = result['feature_analysis']
    guidance = result['user_guidance']
    llm = result.get('llm_review')

    output = []
    output.append(f"Final Verdict: {risk['classification']}")
    output.append(f"Risk Score: {risk['risk_score']:.0f}%")
    output.append("")

    output.append("ML Analysis:")
    for feature_desc in features['human_readable_features']:
        output.append(f"• {feature_desc}")
    output.append("")

    if llm:
        output.append("LLM Review:")
        output.append(llm['explanation_text'])
        output.append("")

    output.append("User Guidance:")
    for action in guidance['actions']:
        output.append(action)

    return "\n".join(output)
