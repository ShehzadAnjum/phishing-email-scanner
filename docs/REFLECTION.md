# Design Reflection: Explainable Phishing Email Scanner

## Approach Justification

### Why ML-First with Selective LLM Escalation?

**Decision**: Use lightweight ML (Random Forest) as the primary classifier, escalating to LLM only for borderline cases (45-70 risk score) or high-impact contexts.

**Rationale**:
1. **Cost Efficiency**: LLM API calls are expensive. Processing 70%+ of emails with ML keeps costs low.
2. **Latency**: ML inference is <100ms vs 2-5s for LLM. Most emails get instant classification.
3. **Consistency**: Template-based explanations from ML features are more predictable than LLM outputs.
4. **Scalability**: ML can handle high volume without API rate limits.

### Why 35 Hand-Crafted Features?

**Decision**: Extract domain-specific features rather than using raw text embeddings.

**Rationale**:
1. **Interpretability**: Each feature maps to a human-understandable concept (e.g., "suspicious_tld" = sender uses .tk/.ml domain).
2. **Explainability**: Feature importances directly answer "why was this flagged?"
3. **Efficiency**: Small feature vector (35 dims) vs large embeddings (768+ dims).
4. **Domain Knowledge**: Captures phishing-specific signals (urgency words, domain mismatch, financial keywords) that generic embeddings might miss.

### Why Random Forest over Deep Learning?

**Decision**: Random Forest classifier instead of neural networks.

**Rationale**:
1. **Sample Efficiency**: Works well with moderate dataset sizes (~10K emails).
2. **Feature Importances**: Built-in importance scores enable explainability.
3. **No GPU Required**: Runs on any hardware, including serverless functions.
4. **Robust**: Less prone to overfitting on small datasets.
5. **Fast Inference**: Single-digit millisecond predictions.

## Key Design Decisions

### 1. Risk Score (0-100) Instead of Binary Classification

**Why**: A binary "phishing/not phishing" loses nuance. The risk score:
- Enables threshold tuning without retraining
- Supports "suspicious" category for borderline cases
- Provides calibrated confidence to users

**Thresholds**:
- 0-44: Safe
- 45-70: Suspicious (triggers LLM review)
- 71-100: Phishing

### 2. Safety Heuristics to Reduce False Positives

**Problem**: Short, legitimate emails (e.g., "Lunch today?") were getting moderate risk scores.

**Solution**: Apply negative adjustment (-20 to -40) when:
- No urgency words
- No threat words
- No financial keywords
- No suspicious TLD
- No domain mismatch
- Not high-impact context

**Constraint**: Only apply if NO red flags present (prevents false negatives on obvious phishing).

### 3. High-Impact Context Detection

**Why**: Some emails need extra scrutiny regardless of risk score:
- Finance: payroll, wire transfer, banking
- HR: employee data, onboarding, termination
- Executive: CEO/CFO impersonation
- Security: password reset, account verification

**Implementation**: Boolean features trigger LLM escalation even for low-risk scores.

### 4. Template-Based Explanations

**Why**: LLM-generated explanations are:
- Expensive (API cost per email)
- Variable (different wording each time)
- Slow (2-5s latency)

**Solution**: Map ML features to pre-written human-readable templates:
- `suspicious_tld=1` → "Suspicious top-level domain (.tk, .ml, .ga)"
- `urgency_word_count>2` → "Urgent language detected"

### 5. Graceful Degradation

**Why**: System should work without LLM API keys.

**Implementation**:
- LLM escalation is optional
- If API unavailable, return ML result with note "LLM review unavailable"
- Core classification always works

## Trade-offs Acknowledged

| Decision | Benefit | Cost |
|----------|---------|------|
| ML-first | Low cost, fast | May miss nuanced attacks |
| Hand-crafted features | Interpretable | Requires domain expertise to maintain |
| Random Forest | Simple, explainable | Less accurate than transformers on raw text |
| Template explanations | Consistent, fast | Less flexible than LLM |
| Safety heuristics | Fewer false positives | Added complexity |

## Performance Targets

| Metric | Target | Rationale |
|--------|--------|-----------|
| Accuracy | ≥85% | Industry standard for email classification |
| Precision (Phishing) | ≥90% | Minimize false alarms to maintain user trust |
| Recall (Phishing) | ≥85% | Catch most phishing attempts |
| Inference Time | <5s (ML) | User-acceptable wait time |
| LLM Escalation Rate | <30% | Cost control |

## Future Improvements

1. **Link Analysis**: Extract and analyze URLs in email body
2. **Attachment Scanning**: Hash-based or sandbox analysis
3. **Header Analysis**: Full SPF/DKIM/DMARC verification
4. **Feedback Loop**: User-reported false positives/negatives for model retraining
5. **Ensemble Methods**: Combine multiple classifiers for robustness

## Conclusion

This design prioritizes **explainability** and **cost-efficiency** over raw accuracy. The ML-first approach with selective LLM escalation provides a practical balance for real-world deployment, while hand-crafted features ensure every classification decision can be explained to non-technical users.
