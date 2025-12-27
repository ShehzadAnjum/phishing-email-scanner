# Explainable Phishing Email Scanner

**Minimal ML-based phishing detection with selective LLM escalation**

## Overview

This system assigns risk scores (0-100) to emails, classifies them as Safe/Suspicious/Phishing, and provides plain-English explanations suitable for non-technical users. It uses lightweight ML (Logistic Regression or Random Forest) as the primary classifier and escalates to LLM only for borderline cases (45-70) or high-impact emails (finance, HR, executives).

## Quick Start

### 1. Installation

```bash
# Create virtual environment (recommended)
python3.11 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Dataset Setup

Download the Kaggle Phishing Email Dataset:

1. Create Kaggle account: https://www.kaggle.com/
2. Get API token: Account → API → Create New API Token
3. Place `kaggle.json` in `~/.kaggle/` (Linux/Mac) or `C:\Users\<Username>\.kaggle\` (Windows)
4. Download dataset:

```bash
pip install kaggle
kaggle datasets download -d naserabdullahalam/phishing-email-dataset
unzip phishing-email-dataset.zip -d data/raw/
```

### 3. Configure LLM API (Optional)

Create `.env` file (copy from `.env.example`):

```bash
LLM_PROVIDER=anthropic  # or "openai"
ANTHROPIC_API_KEY=your-key-here
OPENAI_API_KEY=your-key-here
```

Note: System works without LLM keys (ML-only mode, no LLM escalation).

### 4. Train Model

Run Jupyter notebooks in sequence:

```bash
jupyter notebook

# Execute in order:
# 1. notebooks/01_data_exploration.ipynb - Explore dataset
# 2. notebooks/02_model_training.ipynb - Train classifier and save model
# 3. notebooks/03_evaluation.ipynb - Evaluate metrics
# 4. notebooks/04_example_analyses.ipynb - Generate 3 example analyses
```

### 5. Run Web Frontend

```bash
python frontend/app.py
```

Access at: http://localhost:5000

## System Architecture

### Core Components

**Feature Extractor** (`phishing_scanner/feature_extractor.py`):
- Extracts 30-50 features from emails (linguistic, structural, metadata, high-impact keywords)
- Detects high-impact contexts (finance, HR, executives, security)

**ML Classifier** (`phishing_scanner/classifier.py`):
- Lightweight scikit-learn classifier (Logistic Regression or Random Forest)
- Outputs risk score (0-100) and classification (Safe/Suspicious/Phishing)
- Provides feature importances for explainability

**LLM Escalator** (`phishing_scanner/llm_escalator.py`):
- Triggers LLM review when: risk score is 45-70 (borderline) OR email is high-impact
- Tracks escalation rate (target: <30%)

**LLM Explainer** (`phishing_scanner/llm_explainer.py`):
- Provider abstraction (supports Anthropic Claude and OpenAI GPT)
- Generates plain-English explanations for escalated cases
- Graceful degradation if API unavailable

**Explainer** (`phishing_scanner/explainer.py`):
- Converts ML features to human-readable descriptions
- Generates actionable user guidance per classification type

### Classification Thresholds

- **Safe**: Risk score 0-44
- **Suspicious**: Risk score 45-70 (triggers LLM escalation)
- **Phishing**: Risk score 71-100

### Output Format

```
Final Verdict: Phishing
Risk Score: 76%

ML Analysis:
• Urgent language detected
• Sender domain doesn't match claimed organization
• Multiple external links

LLM Review: [only for borderline/high-impact]
This email uses urgent language to pressure you into acting quickly...

User Guidance:
Do not click any links or download attachments
Report this email to IT/security team
```

## Key Design Decisions

1. **ML-Primary Approach**: Lightweight ML handles 70%+ of emails without LLM, reducing cost and latency
2. **Selective LLM Escalation**: LLM invoked only for borderline (45-70) or high-impact contexts
3. **Template-Based Explanations**: ML features mapped to plain-English templates for consistency
4. **Simple Data Structures**: Dict-based models instead of dataclasses for minimal complexity
5. **Graceful Degradation**: System works without LLM API keys (ML-only mode)

## Performance Targets

- **Accuracy**: ≥85% on test set
- **Precision (Phishing)**: ≥90%
- **Recall (Phishing)**: ≥85%
- **Inference Time**: <5s (ML only), <15s (with LLM)
- **LLM Escalation Rate**: <30%

## Project Structure

```
spam_email/
├── phishing_scanner/      # Core scanner modules
│   ├── feature_extractor.py
│   ├── classifier.py
│   ├── explainer.py
│   ├── llm_escalator.py
│   ├── llm_explainer.py
│   ├── models.py
│   └── dataset_loader.py
├── notebooks/             # Jupyter notebooks
│   ├── 01_data_exploration.ipynb
│   ├── 02_model_training.ipynb
│   ├── 03_evaluation.ipynb
│   └── 04_example_analyses.ipynb
├── frontend/              # Web interface
│   ├── app.py
│   ├── templates/index.html
│   └── static/style.css
├── data/                  # Datasets and models (gitignored)
│   ├── raw/              # Kaggle dataset
│   ├── processed/        # Train/val/test splits
│   └── models/           # Trained classifier
└── docs/                  # Documentation
    ├── README.md         # This file
    ├── REFLECTION.md     # Approach justification
    └── examples/         # 3 example analyses
```

## Troubleshooting

**Model not found error**: Train model first by running `notebooks/02_model_training.ipynb`

**Kaggle dataset download fails**: Manually download from https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset and extract to `data/raw/`

**LLM API errors**: Check `.env` file has correct API keys, or run without LLM (ML-only mode)

**Low accuracy (<85%)**: Try Random Forest instead of Logistic Regression in training notebook

**High LLM escalation rate (>30%)**: Adjust thresholds in `.env` (e.g., `ESCALATION_MIN_SCORE=50`, `ESCALATION_MAX_SCORE=65`)

## Dataset Citation

Phishing Email Dataset by Naser Abdullah Alam
https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset

---

*Minimal implementation focused on original requirements + simple web frontend for demo testing*
