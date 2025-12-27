"""LLM escalation decision logic"""


def should_escalate_to_llm(risk_score, is_high_impact):
    """
    Determine if email requires LLM-enhanced explanation.

    Escalation conditions (from requirements):
    1. Risk score is borderline (45-70), OR
    2. Email is high-impact (finance, HR, executives)

    Args:
        risk_score: Risk score (0-100)
        is_high_impact: Boolean indicating high-impact context

    Returns:
        Tuple of (should_escalate: bool, reason: str)
    """
    # Check borderline score
    if 45 <= risk_score <= 70:
        return (True, "borderline_score")

    # Check high-impact
    if is_high_impact:
        return (True, "high_impact_context")

    # No escalation needed
    return (False, None)


def track_escalation_rate(escalation_count, total_count):
    """
    Track and report LLM escalation rate.

    Target: <30% escalation rate per requirements.

    Args:
        escalation_count: Number of emails escalated to LLM
        total_count: Total number of emails processed

    Returns:
        Dict with escalation_rate and meets_target
    """
    if total_count == 0:
        return {'escalation_rate': 0.0, 'meets_target': True}

    escalation_rate = (escalation_count / total_count) * 100

    return {
        'escalation_rate': escalation_rate,
        'meets_target': escalation_rate < 30.0,
        'escalation_count': escalation_count,
        'total_count': total_count
    }


if __name__ == "__main__":
    # Test escalation logic
    test_cases = [
        (30, False, "Should NOT escalate (low score, not high-impact)"),
        (50, False, "Should escalate (borderline score)"),
        (60, False, "Should escalate (borderline score)"),
        (75, False, "Should NOT escalate (high score, not borderline)"),
        (30, True, "Should escalate (high-impact)"),
        (75, True, "Should escalate (high-impact)"),
    ]

    print("=== ESCALATION LOGIC TESTS ===\n")
    for risk_score, is_high_impact, description in test_cases:
        should_escalate, reason = should_escalate_to_llm(risk_score, is_high_impact)
        status = "✓ ESCALATE" if should_escalate else "✗ SKIP"
        print(f"{status} - Risk: {risk_score}, High-Impact: {is_high_impact}, Reason: {reason}")
        print(f"  → {description}\n")

    # Test escalation rate tracking
    print("\n=== ESCALATION RATE TRACKING ===\n")
    stats = track_escalation_rate(250, 1000)
    print(f"Escalated: {stats['escalation_count']} / {stats['total_count']}")
    print(f"Escalation rate: {stats['escalation_rate']:.1f}%")
    print(f"Meets target (<30%): {stats['meets_target']}")
