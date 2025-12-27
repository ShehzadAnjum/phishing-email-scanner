"""LLM-based explanation generation with provider abstraction"""
import os
from abc import ABC, abstractmethod


class LLMProvider(ABC):
    """Abstract base class for LLM providers"""

    @abstractmethod
    def generate_explanation(self, prompt):
        """Generate explanation from LLM"""
        pass


class AnthropicProvider(LLMProvider):
    """Anthropic Claude API provider"""

    def __init__(self, api_key=None, model="claude-3-5-sonnet-20241022"):
        try:
            import anthropic
        except ImportError:
            raise ImportError("anthropic package not installed. Run: pip install anthropic")

        self.api_key = api_key or os.getenv('ANTHROPIC_API_KEY')
        if not self.api_key:
            raise ValueError("ANTHROPIC_API_KEY not found in environment")

        self.client = anthropic.Anthropic(api_key=self.api_key)
        self.model = model

    def generate_explanation(self, prompt):
        """Generate explanation using Anthropic API"""
        try:
            response = self.client.messages.create(
                model=self.model,
                system="You are explaining an email security analysis to a non-technical user. Your goal is to help them understand why an automated system flagged this email. Use simple, clear language. Avoid technical jargon.",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=200,
                temperature=0.3
            )
            return response.content[0].text
        except Exception as e:
            raise Exception(f"Anthropic API error: {str(e)}")


class OpenAIProvider(LLMProvider):
    """OpenAI GPT API provider"""

    def __init__(self, api_key=None, model="gpt-4"):
        try:
            import openai
        except ImportError:
            raise ImportError("openai package not installed. Run: pip install openai")

        self.api_key = api_key or os.getenv('OPENAI_API_KEY')
        if not self.api_key:
            raise ValueError("OPENAI_API_KEY not found in environment")

        self.client = openai.OpenAI(api_key=self.api_key)
        self.model = model

    def generate_explanation(self, prompt):
        """Generate explanation using OpenAI API"""
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are explaining an email security analysis to a non-technical user. Your goal is to help them understand why an automated system flagged this email. Use simple, clear language. Avoid technical jargon."},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=200,
                temperature=0.3
            )
            return response.choices[0].message.content
        except Exception as e:
            raise Exception(f"OpenAI API error: {str(e)}")


def get_llm_provider(provider_name=None):
    """
    Get LLM provider instance.

    Args:
        provider_name: "anthropic" or "openai" (defaults to env variable LLM_PROVIDER)

    Returns:
        LLMProvider instance
    """
    provider_name = provider_name or os.getenv('LLM_PROVIDER', 'anthropic')

    if provider_name.lower() == 'anthropic':
        return AnthropicProvider()
    elif provider_name.lower() == 'openai':
        return OpenAIProvider()
    else:
        raise ValueError(f"Unknown LLM provider: {provider_name}. Use 'anthropic' or 'openai'")


def generate_llm_explanation(email, risk_score, classification, top_features_readable, provider=None):
    """
    Generate plain-English explanation using LLM.

    Args:
        email: Email dict with subject, sender, body
        risk_score: Risk score (0-100)
        classification: "Safe", "Suspicious", or "Phishing"
        top_features_readable: List of human-readable feature descriptions
        provider: LLM provider name (optional, defaults to env variable)

    Returns:
        Dict with keys: explanation_text, escalation_reason, llm_provider
    """
    # Build prompt
    formatted_features = "\n".join(f"  • {feat}" for feat in top_features_readable)

    prompt = f"""Email Content:
Subject: {email.get('subject', 'N/A')}
From: {email.get('sender', 'N/A')}
Body: {email.get('body', '')[:500]}...

Automated Analysis Result:
- Risk Score: {risk_score:.0f}/100
- Classification: {classification}
- Top Risk Signals Detected:
{formatted_features}

Your task:
1. Summarize in 2-4 sentences why this email received this risk score
2. Use plain English - explain technical concepts simply (e.g., instead of "domain spoofing", say "sender address doesn't match the company name")
3. Focus on what the user should understand, not technical details
4. Do NOT change or question the risk score - your role is to explain it

Response format:
[Your 2-4 sentence explanation here]"""

    try:
        # Get LLM provider
        llm = get_llm_provider(provider)
        provider_name = provider or os.getenv('LLM_PROVIDER', 'anthropic')

        # Generate explanation
        explanation_text = llm.generate_explanation(prompt)

        return {
            'explanation_text': explanation_text.strip(),
            'llm_provider': provider_name
        }

    except Exception as e:
        # Graceful degradation: return None if LLM fails
        print(f"LLM API error: {e}")
        return None


if __name__ == "__main__":
    # Test LLM explanation generation
    test_email = {
        'sender': 'urgent@suspicious-bank.tk',
        'subject': 'URGENT: Verify Your Account Now!',
        'body': 'Dear Customer, Your account will be suspended in 24 hours unless you verify your information immediately. Click here to update your password and banking details.'
    }

    test_features = [
        "Urgent language detected",
        "Sender domain doesn't match claimed organization",
        "Multiple external links"
    ]

    print("=== LLM EXPLANATION TEST ===\n")
    print("Testing LLM provider abstraction...")
    print("Note: This requires API keys in .env file\n")

    # Test with environment variable (will fail gracefully if no API key)
    try:
        result = generate_llm_explanation(
            email=test_email,
            risk_score=76,
            classification="Phishing",
            top_features_readable=test_features
        )

        if result:
            print(f"LLM Provider: {result['llm_provider']}")
            print(f"\nExplanation:\n{result['explanation_text']}")
        else:
            print("LLM explanation failed (API key not configured or API error)")

    except Exception as e:
        print(f"Error: {e}")
        print("\nTo test LLM functionality, set up .env file with:")
        print("  LLM_PROVIDER=anthropic  # or 'openai'")
        print("  ANTHROPIC_API_KEY=your-key-here")
        print("  OPENAI_API_KEY=your-key-here")
