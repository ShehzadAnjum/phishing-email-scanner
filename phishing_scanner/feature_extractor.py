"""Feature extraction for phishing email detection (30-50 features)"""
import re
from collections import Counter


# High-impact keyword lists for escalation detection
HIGH_IMPACT_KEYWORDS = {
    'finance': [
        'payroll', 'salary', 'bonus', '401k', 'benefits', 'direct deposit',
        'wire transfer', 'payment', 'invoice', 'reimbursement', 'expense',
        'tax', 'w-2', 'w-4', 'w2', 'w4', 'banking', 'account number', 'routing'
    ],
    'hr': [
        'employee', 'onboarding', 'offboarding', 'termination', 'pto',
        'vacation', 'sick leave', 'hr', 'human resources', 'personnel',
        'background check', 'employment verification'
    ],
    'executive': [
        'ceo', 'cfo', 'coo', 'cto', 'president', 'executive', 'board',
        'director', 'vp', 'vice president', 'c-level', 'senior management'
    ],
    'security': [
        'password', 'reset', 'verify account', 'security alert', 'suspended account',
        'two-factor', '2fa', 'authentication', 'credentials', 'unlock'
    ]
}

# Urgency/threat keywords
URGENCY_WORDS = [
    'urgent', 'immediate', 'act now', 'verify', 'suspended', 'expires',
    'within 24 hours', 'confirm', 'update required', 'action required',
    'click here', 'verify now', 'update now', 'respond immediately'
]

FINANCIAL_KEYWORDS = [
    'refund', 'money', 'prize', 'lottery', 'cryptocurrency', 'bitcoin',
    'investment', 'profit', 'cashback', 'credit card', 'bank account'
]

THREAT_WORDS = [
    'legal action', 'account closure', 'expired', 'unauthorized',
    'fraudulent', 'suspend', 'terminate', 'deactivate', 'locked'
]

# Suspicious TLDs
SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.cn', '.ru']

# Free email providers
FREE_EMAIL_PROVIDERS = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com']


class FeatureExtractor:
    """Extract features from email for ML classification"""

    def extract_features(self, email):
        """
        Extract all features from an email dict.

        Args:
            email: Dict with keys: sender, subject, body, links, attachments

        Returns:
            Dict of feature_name -> feature_value
        """
        features = {}

        text = f"{email.get('subject', '')} {email.get('body', '')}".lower()
        subject = email.get('subject', '').lower()
        body = email.get('body', '').lower()
        sender = email.get('sender', '').lower()
        links = email.get('links', [])

        # === LINGUISTIC FEATURES (12) ===

        features['urgency_word_count'] = self._count_keywords(text, URGENCY_WORDS)
        features['financial_keyword_count'] = self._count_keywords(text, FINANCIAL_KEYWORDS)
        features['threat_word_count'] = self._count_keywords(text, THREAT_WORDS)

        features['exclamation_count'] = text.count('!')
        features['question_mark_count'] = text.count('?')
        features['all_caps_count'] = sum(1 for word in text.split() if word.isupper() and len(word) > 2)

        features['generic_greeting'] = int(any(phrase in text for phrase in ['dear customer', 'dear user', 'dear member', 'valued customer']))

        features['currency_symbol_count'] = text.count('$') + text.count('€') + text.count('£')
        features['percentage_sign_count'] = text.count('%')

        # Urgency score (composite)
        urgency_indicators = features['urgency_word_count'] + features['exclamation_count'] + features['all_caps_count']
        features['urgency_score'] = min(urgency_indicators / 10.0, 1.0)  # Normalize to 0-1

        features['subject_length'] = len(subject)
        features['contains_re'] = int('re:' in subject or 'fwd:' in subject)

        # === STRUCTURAL FEATURES (10) ===

        features['link_count'] = len(links)

        # External links (different domain from sender)
        sender_domain = sender.split('@')[-1] if '@' in sender else ''
        external_links = sum(1 for link in links if sender_domain not in link)
        features['external_link_count'] = external_links

        # Link-to-text ratio
        total_chars = len(body)
        link_chars = sum(len(link) for link in links)
        features['link_to_text_ratio'] = link_chars / total_chars if total_chars > 0 else 0

        features['html_present'] = int('<html' in body.lower() or '<script' in body.lower())

        attachments = email.get('attachments', [])
        features['attachment_count'] = len(attachments)

        # Suspicious attachment extensions
        suspicious_exts = ['.exe', '.zip', '.scr', '.bat', '.cmd', '.vbs']
        features['suspicious_attachment'] = int(any(
            any(att.get('filename', '').lower().endswith(ext) for ext in suspicious_exts)
            for att in attachments
        ))

        # Length features - use log scale to reduce dominance
        import math
        word_count = len(body.split())
        char_count = len(body)

        # Log-normalized to reduce impact while preserving some signal
        features['email_length_chars'] = min(math.log(char_count + 1) / 10, 1.0)
        features['email_length_words'] = min(math.log(word_count + 1) / 7, 1.0)

        features['short_email'] = int(word_count < 30)
        features['very_long_email'] = int(word_count > 500)

        # === METADATA FEATURES (8) ===

        features['domain_mismatch'] = self._detect_domain_mismatch(sender, body)
        features['email_in_body'] = int(bool(re.search(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body)))

        # Reply-to mismatch (if available in email headers)
        reply_to = email.get('headers', {}).get('Reply-To', sender)
        features['reply_to_mismatch'] = int(reply_to.lower() != sender.lower())

        features['suspicious_tld'] = int(any(tld in sender for tld in SUSPICIOUS_TLDS))

        features['free_email_provider'] = int(any(provider in sender for provider in FREE_EMAIL_PROVIDERS))

        # Sender name mismatch (simplified - just check if sender has name part)
        features['sender_name_mismatch'] = int('@' in sender and not sender.startswith('<'))

        features['has_unsubscribe_link'] = int('unsubscribe' in body.lower())

        # SPF/DKIM (placeholder - would need actual email headers)
        features['spf_fail'] = 0  # Placeholder

        # === HIGH-IMPACT KEYWORDS (5 + 1 composite) ===

        features['has_finance_keywords'] = int(self._count_keywords(text, HIGH_IMPACT_KEYWORDS['finance']) > 0)
        features['has_hr_keywords'] = int(self._count_keywords(text, HIGH_IMPACT_KEYWORDS['hr']) > 0)
        features['has_executive_keywords'] = int(self._count_keywords(text, HIGH_IMPACT_KEYWORDS['executive']) > 0)
        features['has_security_keywords'] = int(self._count_keywords(text, HIGH_IMPACT_KEYWORDS['security']) > 0)

        # Composite high-impact flag
        features['is_high_impact'] = int(
            features['has_finance_keywords'] or
            features['has_hr_keywords'] or
            features['has_executive_keywords'] or
            features['has_security_keywords']
        )

        return features

    def _count_keywords(self, text, keywords):
        """Count occurrences of keywords in text."""
        count = 0
        for keyword in keywords:
            count += text.count(keyword)
        return count

    def _detect_domain_mismatch(self, sender, body):
        """Detect if sender domain doesn't match claimed organization in body."""
        # Extract domain from sender
        if '@' not in sender:
            return 0

        sender_domain = sender.split('@')[-1]

        # Check for common organization claims
        common_orgs = ['amazon', 'paypal', 'ebay', 'microsoft', 'apple', 'google', 'facebook', 'bank']

        for org in common_orgs:
            if org in body.lower() and org not in sender_domain:
                return 1  # Claimed to be from org but domain doesn't match

        return 0

    def get_human_readable_features(self, feature_dict, top_features):
        """
        Convert feature names to human-readable descriptions.

        Args:
            feature_dict: Dict of all features
            top_features: List of (feature_name, importance) tuples

        Returns:
            List of human-readable feature descriptions
        """
        # Mapping of feature names to plain English
        FEATURE_DESCRIPTIONS = {
            'urgency_word_count': 'Urgent language detected',
            'financial_keyword_count': 'Financial terms mentioned',
            'threat_word_count': 'Threatening language used',
            'exclamation_count': 'Multiple exclamation marks',
            'all_caps_count': 'Excessive use of capital letters',
            'generic_greeting': 'Generic greeting (Dear Customer/User)',
            'link_count': 'Multiple links present',
            'external_link_count': 'Links to external websites',
            'link_to_text_ratio': 'High proportion of links to text',
            'html_present': 'HTML or scripts in email body',
            'attachment_count': 'Attachments included',
            'suspicious_attachment': 'Suspicious file attachments (.exe, .zip)',
            'email_length_words': 'Unusual email length',
            'short_email': 'Very short email',
            'very_long_email': 'Very long email',
            'domain_mismatch': 'Sender domain doesn\'t match claimed organization',
            'email_in_body': 'Email address in body text',
            'reply_to_mismatch': 'Reply-To address different from sender',
            'suspicious_tld': 'Suspicious top-level domain (.tk, .ml, .ga)',
            'free_email_provider': 'Sent from free email service',
            'sender_name_mismatch': 'Sender name doesn\'t match email address',
            'has_unsubscribe_link': 'Contains unsubscribe link',
            'has_finance_keywords': 'Finance/payroll related content',
            'has_hr_keywords': 'HR/employment related content',
            'has_executive_keywords': 'Executive/C-level references',
            'has_security_keywords': 'Security/password reset related',
            'is_high_impact': 'High-impact context detected',
            'urgency_score': 'High urgency indicators',
            'currency_symbol_count': 'Multiple currency symbols',
        }

        readable = []
        for feature_name, importance in top_features:
            if feature_name in FEATURE_DESCRIPTIONS:
                # Only include if feature is active (non-zero)
                if feature_dict.get(feature_name, 0) > 0:
                    readable.append(FEATURE_DESCRIPTIONS[feature_name])
            else:
                # Fallback: use feature name with underscores replaced
                if feature_dict.get(feature_name, 0) > 0:
                    readable.append(feature_name.replace('_', ' ').title())

        return readable[:5]  # Return top 5

    def detect_high_impact_categories(self, features):
        """
        Determine which high-impact categories were matched.

        Returns:
            List of category names (e.g., ["finance", "HR"])
        """
        categories = []

        if features.get('has_finance_keywords', 0):
            categories.append('finance')
        if features.get('has_hr_keywords', 0):
            categories.append('HR')
        if features.get('has_executive_keywords', 0):
            categories.append('executive')
        if features.get('has_security_keywords', 0):
            categories.append('security')

        return categories


if __name__ == "__main__":
    # Test feature extraction
    extractor = FeatureExtractor()

    test_email = {
        'sender': 'urgent@suspicious-bank.tk',
        'subject': 'URGENT: Verify Your Account Now!',
        'body': 'Dear Customer, Your account will be suspended in 24 hours unless you verify your information immediately. Click here to update your password and banking details.',
        'links': ['http://suspicious-bank.tk/verify', 'http://phishing.com/login'],
        'attachments': []
    }

    features = extractor.extract_features(test_email)

    print("Extracted Features:")
    for name, value in sorted(features.items()):
        if value > 0:  # Only show non-zero features
            print(f"  {name}: {value}")

    print(f"\nTotal features: {len(features)}")
    print(f"High-impact detected: {features['is_high_impact']}")
    print(f"High-impact categories: {extractor.detect_high_impact_categories(features)}")
