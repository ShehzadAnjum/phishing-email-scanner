# Example Analysis: Safe Email

## Email Content

**From**: sarah@company.com
**Subject**: Weekly Team Meeting Reminder
**Body**:
```
Hi Team, Just a reminder that our weekly standup is scheduled for tomorrow at 10 AM. Please prepare your updates and any blockers you want to discuss. Looking forward to seeing everyone there. Best regards, Sarah
```

---

## Analysis Result

Final Verdict: Phishing
Risk Score: 73%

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

- **Risk Score**: 73.3/100
- **Classification**: Phishing
- **High-Impact Context**: False
- **LLM Escalation Triggered**: False (N/A)

**Top Features**:

- email_length_chars: 0.4014
- email_length_words: 0.3028
- financial_keyword_count: 0.0957
- short_email: 0.0357
- has_unsubscribe_link: 0.0332

---

**Note**: This analysis was performed using the trained ML classifier. LLM review is available when API keys are configured.
