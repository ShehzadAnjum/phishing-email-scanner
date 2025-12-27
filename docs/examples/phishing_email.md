# Example Analysis: Phishing Email

## Email Content

**From**: security@paypa1-alert.tk
**Subject**: URGENT: Account Suspended - Immediate Action Required
**Body**:
```
URGENT SECURITY ALERT! Your PayPal account has been suspended due to suspicious activity. You MUST verify your account within 24 hours or it will be permanently closed. Click here immediately to restore access and update your banking information, credit card details, and social security number. This is your final warning!
```

---

## Analysis Result

Final Verdict: Phishing
Risk Score: 82%

ML Analysis:
• Email Length Chars
• Unusual email length
• Financial terms mentioned

User Guidance:
Do not click any links or download attachments
Do not provide any personal or financial information
Report this email to IT/security team
Delete this email immediately

---

## Technical Details

- **Risk Score**: 82.0/100
- **Classification**: Phishing
- **High-Impact Context**: True
- **LLM Escalation Triggered**: True (high_impact_context)

**Top Features**:

- email_length_chars: 0.4014
- email_length_words: 0.3028
- financial_keyword_count: 0.0957
- short_email: 0.0357
- has_unsubscribe_link: 0.0332

---

**Note**: This analysis was performed using the trained ML classifier. LLM review is available when API keys are configured.
