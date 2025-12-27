# Example Analysis: Suspicious Email

## Email Content

**From**: support@amaz0n-services.com
**Subject**: Your order requires verification
**Body**:
```
Dear Customer, Your recent Amazon order #A12345 requires payment verification. Please review your order details and update your payment method to avoid cancellation. Visit your account to complete this process.
```

---

## Analysis Result

Final Verdict: Phishing
Risk Score: 96%

ML Analysis:
• Email Length Chars
• Unusual email length
• Very short email

User Guidance:
Do not click any links or download attachments
Do not provide any personal or financial information
Report this email to IT/security team
Delete this email immediately

---

## Technical Details

- **Risk Score**: 96.0/100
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
