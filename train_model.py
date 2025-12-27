"""Train the phishing classifier model"""
import sys
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report
import pickle
import os

# Add phishing_scanner to path
sys.path.insert(0, os.path.dirname(__file__))

from phishing_scanner.feature_extractor import FeatureExtractor
from phishing_scanner.classifier import PhishingClassifier
from phishing_scanner.models import create_email

print("="*60)
print("🚀 Training Phishing Email Classifier")
print("="*60)

# Load dataset - prefer real Kaggle dataset, fallback to sample
print("\n📂 Loading dataset...")

kaggle_dataset = 'data/raw/phishing_email.csv'
sample_dataset = 'data/raw/sample_phishing_emails.csv'

if os.path.exists(kaggle_dataset) and os.path.getsize(kaggle_dataset) > 1000:
    print(f"   Using REAL Kaggle dataset: {kaggle_dataset}")
    df = pd.read_csv(kaggle_dataset)
    text_col = 'text_combined'
    label_col = 'label'
elif os.path.exists(sample_dataset):
    print(f"   Using sample dataset: {sample_dataset}")
    df = pd.read_csv(sample_dataset)
    text_col = 'text'
    label_col = 'label'
else:
    raise FileNotFoundError("No dataset found. Run create_sample_dataset.py first.")

print(f"   Loaded {len(df)} emails")
print(f"   Phishing: {len(df[df[label_col]==1])} ({len(df[df[label_col]==1])/len(df)*100:.1f}%)")
print(f"   Safe: {len(df[df[label_col]==0])} ({len(df[df[label_col]==0])/len(df)*100:.1f}%)")

# For large datasets, use a sample for faster training
MAX_SAMPLES = 20000
if len(df) > MAX_SAMPLES:
    print(f"\n   ⚡ Using {MAX_SAMPLES} samples for faster training...")
    df = df.sample(n=MAX_SAMPLES, random_state=42, replace=False)
    print(f"   Sampled: {len(df)} emails")

# Split dataset
print("\n✂️  Splitting dataset (70% train, 15% val, 15% test)...")
train_df, test_df = train_test_split(df, test_size=0.15, random_state=42, stratify=df[label_col])
train_df, val_df = train_test_split(train_df, test_size=0.15/0.85, random_state=42, stratify=train_df[label_col])

print(f"   Train: {len(train_df)} emails")
print(f"   Val:   {len(val_df)} emails")
print(f"   Test:  {len(test_df)} emails")

# Save splits
os.makedirs('data/processed', exist_ok=True)
train_df.to_csv('data/processed/train.csv', index=False)
val_df.to_csv('data/processed/val.csv', index=False)
test_df.to_csv('data/processed/test.csv', index=False)
print("   ✅ Saved splits to data/processed/")

# Extract features
print("\n🔧 Extracting features...")
extractor = FeatureExtractor()

def extract_features_from_df(df, text_col):
    """Extract features from dataframe of emails"""
    features_list = []
    total = len(df)

    for i, (idx, row) in enumerate(df.iterrows()):
        if i % 1000 == 0:
            print(f"      Processing {i}/{total}...")

        # Create email dict
        email = create_email(
            email_id=str(idx),
            sender='unknown@example.com',  # Dataset doesn't include sender
            subject='',  # Text contains combined content
            body=str(row[text_col])[:5000],  # Limit text length
            links=[],
            attachments=[]
        )

        # Extract features
        features = extractor.extract_features(email)
        features_list.append(features)

    return pd.DataFrame(features_list)

print("   Extracting train features...")
X_train = extract_features_from_df(train_df, text_col)
y_train = train_df[label_col].values

print("   Extracting val features...")
X_val = extract_features_from_df(val_df, text_col)
y_val = val_df[label_col].values

print("   Extracting test features...")
X_test = extract_features_from_df(test_df, text_col)
y_test = test_df[label_col].values

print(f"   ✅ Extracted {X_train.shape[1]} features per email")

# Train classifier
print("\n🎯 Training Logistic Regression classifier...")
classifier = PhishingClassifier(model_type='logistic')
classifier.train(X_train.values, y_train, feature_names=X_train.columns.tolist())

# Evaluate on validation set
print("\n📊 Evaluating on validation set...")
val_predictions = classifier.predict(X_val.values)
val_risk_scores = classifier.calculate_risk_score(X_val.values)

val_accuracy = accuracy_score(y_val, val_predictions)
val_precision = precision_score(y_val, val_predictions)
val_recall = recall_score(y_val, val_predictions)
val_f1 = f1_score(y_val, val_predictions)

print(f"\n   Validation Metrics:")
print(f"   ├─ Accuracy:  {val_accuracy:.3f} ({val_accuracy*100:.1f}%)")
print(f"   ├─ Precision: {val_precision:.3f}")
print(f"   ├─ Recall:    {val_recall:.3f}")
print(f"   └─ F1-Score:  {val_f1:.3f}")

# Check if meets target (≥85% accuracy)
if val_accuracy >= 0.85:
    print(f"\n   ✅ Accuracy target met (≥85%)")
else:
    print(f"\n   ⚠️  Accuracy below target ({val_accuracy*100:.1f}% < 85%)")
    print(f"   Switching to Random Forest for better performance...")

    # Retrain with Random Forest
    classifier = PhishingClassifier(model_type='random_forest')
    classifier.train(X_train.values, y_train, feature_names=X_train.columns.tolist())

    val_predictions = classifier.predict(X_val.values)
    val_accuracy = accuracy_score(y_val, val_predictions)
    val_precision = precision_score(y_val, val_predictions)
    val_recall = recall_score(y_val, val_predictions)
    val_f1 = f1_score(y_val, val_predictions)

    print(f"\n   Random Forest Validation Metrics:")
    print(f"   ├─ Accuracy:  {val_accuracy:.3f} ({val_accuracy*100:.1f}%)")
    print(f"   ├─ Precision: {val_precision:.3f}")
    print(f"   ├─ Recall:    {val_recall:.3f}")
    print(f"   └─ F1-Score:  {val_f1:.3f}")

# Evaluate on test set
print("\n📊 Evaluating on test set...")
test_predictions = classifier.predict(X_test.values)
test_risk_scores = classifier.calculate_risk_score(X_test.values)

test_accuracy = accuracy_score(y_test, test_predictions)
test_precision = precision_score(y_test, test_predictions)
test_recall = recall_score(y_test, test_predictions)
test_f1 = f1_score(y_test, test_predictions)

print(f"\n   Test Metrics:")
print(f"   ├─ Accuracy:  {test_accuracy:.3f} ({test_accuracy*100:.1f}%)")
print(f"   ├─ Precision: {test_precision:.3f}")
print(f"   ├─ Recall:    {test_recall:.3f}")
print(f"   └─ F1-Score:  {test_f1:.3f}")

print(f"\n   Confusion Matrix:")
cm = confusion_matrix(y_test, test_predictions)
print(f"   [[TN={cm[0,0]}, FP={cm[0,1]}],")
print(f"    [FN={cm[1,0]}, TP={cm[1,1]}]]")

# Classification report
print(f"\n   Detailed Classification Report:")
print(classification_report(y_test, test_predictions, target_names=['Safe', 'Phishing']))

# Show top features
print(f"\n🔍 Top 10 Most Important Features:")
top_features = classifier.get_top_features(n=10)
for i, (feature_name, importance) in enumerate(top_features, 1):
    print(f"   {i:2d}. {feature_name:30s} {importance:.4f}")

# Check escalation rate
print(f"\n📈 LLM Escalation Rate Analysis:")
borderline_count = sum(45 <= score <= 70 for score in test_risk_scores)
high_impact_count = sum(X_test.iloc[i]['is_high_impact'] for i in range(len(X_test)))
escalation_count = sum((45 <= score <= 70) or X_test.iloc[i]['is_high_impact']
                       for i, score in enumerate(test_risk_scores))
escalation_rate = (escalation_count / len(test_risk_scores)) * 100

print(f"   Borderline (45-70): {borderline_count} emails")
print(f"   High-impact: {int(high_impact_count)} emails")
print(f"   Total requiring LLM: {escalation_count}/{len(test_risk_scores)} ({escalation_rate:.1f}%)")

if escalation_rate < 30:
    print(f"   ✅ Escalation rate target met (<30%)")
else:
    print(f"   ⚠️  Escalation rate above target ({escalation_rate:.1f}% > 30%)")

# Risk score distribution
print(f"\n📊 Risk Score Distribution:")
safe_count = sum(score < 45 for score in test_risk_scores)
suspicious_count = sum(45 <= score <= 70 for score in test_risk_scores)
phishing_count = sum(score > 70 for score in test_risk_scores)
print(f"   Safe (0-44):       {safe_count} ({safe_count/len(test_risk_scores)*100:.1f}%)")
print(f"   Suspicious (45-70): {suspicious_count} ({suspicious_count/len(test_risk_scores)*100:.1f}%)")
print(f"   Phishing (71-100):  {phishing_count} ({phishing_count/len(test_risk_scores)*100:.1f}%)")

# Save model
print(f"\n💾 Saving trained model...")
os.makedirs('data/models', exist_ok=True)
model_path = 'data/models/phishing_classifier.pkl'
classifier.save_model(model_path)
print(f"   ✅ Model saved to {model_path}")

# Summary
print("\n" + "="*60)
print("✅ TRAINING COMPLETE")
print("="*60)
print(f"\n📊 Final Test Results:")
print(f"   • Accuracy:  {test_accuracy*100:.1f}%")
print(f"   • Precision: {test_precision*100:.1f}%")
print(f"   • Recall:    {test_recall*100:.1f}%")
print(f"   • F1-Score:  {test_f1:.3f}")
print(f"   • LLM Escalation Rate: {escalation_rate:.1f}%")

# Check if all targets met
all_met = True
if test_accuracy < 0.85:
    print(f"\n   ⚠️  Accuracy below 85% target")
    all_met = False
if test_precision < 0.90:
    print(f"   ⚠️  Precision below 90% target")
    all_met = False
if test_recall < 0.85:
    print(f"   ⚠️  Recall below 85% target")
    all_met = False

if all_met:
    print(f"\n   ✅ All performance targets met!")

print(f"\n🚀 Ready to use!")
print(f"   Run: python frontend/app.py")
print(f"   Then visit: http://localhost:5000")
print("\n")
