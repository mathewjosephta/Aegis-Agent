
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
)

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[3]

DATASET_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "cicids2017_binary.csv"
)

MODEL_DIR = PROJECT_ROOT / "data" / "models"
MODEL_PATH = MODEL_DIR / "aegis_random_forest.joblib"

# Features must match the live flow aggregator.
FEATURE_COLUMNS = [
    "dst_port",
    "duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "flow_bytes_per_sec",
    "flow_packets_per_sec",
    "fwd_packet_length_mean",
    "bwd_packet_length_mean",
    "packet_length_mean",
    "packet_length_std",
    "syn_flag_count",
    "ack_flag_count",
]

TARGET_COLUMN = "label"

SAMPLE_SIZE = 300_000
RANDOM_STATE = 42


def train_model():
    print("Loading processed dataset...")

    df = pd.read_csv(DATASET_PATH)

    print(f"Total records: {len(df):,}")

    # Select a reproducible, stratified sample.
    if len(df) > SAMPLE_SIZE:
        df = (
            df.groupby(TARGET_COLUMN, group_keys=False)
            .sample(
                n=None,
                frac=SAMPLE_SIZE / len(df),
                random_state=RANDOM_STATE,
            )
        )

    df = df.sample(
        frac=1,
        random_state=RANDOM_STATE,
    ).reset_index(drop=True)

    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN]

    print(f"Training sample: {len(df):,}")
    print("\nClass distribution:")
    print(y.value_counts())

    # Split while preserving the class proportions.
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    print(f"\nTraining records: {len(X_train):,}")
    print(f"Testing records: {len(X_test):,}")

    print("\nTraining Random Forest...")

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    model.fit(X_train, y_train)

    print("\nEvaluating model...")

    predictions = model.predict(X_test)

    print("\nAccuracy:")
    print(f"{accuracy_score(y_test, predictions):.4f}")

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Benign", "Attack"],
            zero_division=0,
        )
    )

    print("Confusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    # Save trained model and feature order.
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        {
            "model": model,
            "features": FEATURE_COLUMNS,
        },
        MODEL_PATH,
    )

    print("\n" + "=" * 50)
    print("MODEL TRAINING COMPLETED")
    print("=" * 50)
    print(f"Saved model: {MODEL_PATH}")


if __name__ == "__main__":
    train_model()
