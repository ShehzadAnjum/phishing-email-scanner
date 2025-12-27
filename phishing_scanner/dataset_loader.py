"""Dataset loader for Kaggle Phishing Email Dataset"""
import pandas as pd
import os
from sklearn.model_selection import train_test_split


def load_kaggle_dataset(data_path='data/raw/'):
    """
    Load the Kaggle Phishing Email Dataset.

    Args:
        data_path: Path to the raw data directory

    Returns:
        DataFrame with email data
    """
    # Find CSV files in the data directory
    csv_files = [f for f in os.listdir(data_path) if f.endswith('.csv')]

    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found in {data_path}. "
            "Please download the Kaggle Phishing Email Dataset first."
        )

    # Load the first CSV file (assuming it's the email dataset)
    dataset_file = os.path.join(data_path, csv_files[0])
    print(f"Loading dataset from: {dataset_file}")

    df = pd.read_csv(dataset_file)
    print(f"Loaded {len(df)} emails")
    print(f"Columns: {df.columns.tolist()}")

    return df


def split_dataset(df, test_size=0.15, val_size=0.15, random_state=42):
    """
    Split dataset into train/validation/test sets (70/15/15).

    Args:
        df: DataFrame with email data
        test_size: Proportion for test set
        val_size: Proportion for validation set (from remaining after test split)
        random_state: Random seed for reproducibility

    Returns:
        Tuple of (train_df, val_df, test_df)
    """
    # Identify label column (common names: 'label', 'class', 'target', 'is_phishing', etc.)
    label_col = None
    for col in df.columns:
        col_lower = col.lower()
        if col_lower in ['label', 'class', 'target', 'is_phishing', 'phishing', 'spam']:
            label_col = col
            break

    if label_col is None:
        # Try to find binary column (0/1 or similar)
        for col in df.columns:
            if df[col].dtype in ['int64', 'int32'] and df[col].nunique() <= 3:
                label_col = col
                break

    if label_col is None:
        raise ValueError("Could not identify label column. Please specify manually.")

    print(f"Using '{label_col}' as label column")
    print(f"Label distribution:\n{df[label_col].value_counts()}")

    # First split: separate test set
    train_val, test = train_test_split(
        df,
        test_size=test_size,
        random_state=random_state,
        stratify=df[label_col]
    )

    # Second split: separate validation from training
    val_size_adjusted = val_size / (1 - test_size)  # Adjust for already removed test set
    train, val = train_test_split(
        train_val,
        test_size=val_size_adjusted,
        random_state=random_state,
        stratify=train_val[label_col]
    )

    print(f"\nDataset split:")
    print(f"  Train: {len(train)} ({len(train)/len(df)*100:.1f}%)")
    print(f"  Val:   {len(val)} ({len(val)/len(df)*100:.1f}%)")
    print(f"  Test:  {len(test)} ({len(test)/len(df)*100:.1f}%)")

    return train, val, test


def save_split_datasets(train, val, test, output_dir='data/processed/'):
    """Save train/val/test datasets to CSV files."""
    os.makedirs(output_dir, exist_ok=True)

    train.to_csv(os.path.join(output_dir, 'train.csv'), index=False)
    val.to_csv(os.path.join(output_dir, 'val.csv'), index=False)
    test.to_csv(os.path.join(output_dir, 'test.csv'), index=False)

    print(f"\nSaved datasets to {output_dir}")
    print(f"  train.csv: {len(train)} rows")
    print(f"  val.csv:   {len(val)} rows")
    print(f"  test.csv:  {len(test)} rows")


if __name__ == "__main__":
    # Quick test: load and split dataset
    df = load_kaggle_dataset()
    train, val, test = split_dataset(df)
    save_split_datasets(train, val, test)
