
from pathlib import Path

import numpy as np
import pandas as pd


# Locate the AEGIS-Agent project root.
PROJECT_ROOT = Path(__file__).resolve().parents[3]

RAW_DIR = PROJECT_ROOT / "data" / "raw" / "cicids2017"
PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"

OUTPUT_FILE = PROCESSED_DIR / "cicids2017_binary.csv"

CHUNK_SIZE = 100_000


# CIC-IDS2017 columns mapped to our live flow feature names.
FEATURE_MAP = {
    "Destination Port": "dst_port",
    "Flow Duration": "duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Total Length of Fwd Packets": "total_fwd_bytes",
    "Total Length of Bwd Packets": "total_bwd_bytes",
    "Flow Bytes/s": "flow_bytes_per_sec",
    "Flow Packets/s": "flow_packets_per_sec",
    "Fwd Packet Length Mean": "fwd_packet_length_mean",
    "Bwd Packet Length Mean": "bwd_packet_length_mean",
    "Packet Length Mean": "packet_length_mean",
    "Packet Length Std": "packet_length_std",
    "SYN Flag Count": "syn_flag_count",
    "ACK Flag Count": "ack_flag_count",
}

FEATURE_COLUMNS = list(FEATURE_MAP.values())


def preprocess_dataset():
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    csv_files = sorted(RAW_DIR.glob("*.csv"))

    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found in {RAW_DIR}"
        )

    # Start with a fresh output file.
    if OUTPUT_FILE.exists():
        OUTPUT_FILE.unlink()

    label_counts = {0: 0, 1: 0}
    total_rows = 0
    first_chunk = True

    for file in csv_files:
        print(f"\nProcessing: {file.name}")

        for chunk in pd.read_csv(
            file,
            encoding="latin1",
            chunksize=CHUNK_SIZE,
        ):
            # CIC-IDS2017 headers contain inconsistent whitespace.
            chunk.columns = chunk.columns.str.strip()

            required_columns = list(FEATURE_MAP.keys()) + ["Label"]

            missing = [
                column
                for column in required_columns
                if column not in chunk.columns
            ]

            if missing:
                raise ValueError(
                    f"Missing columns in {file.name}: {missing}"
                )

            # Select and rename our model features.
            features = chunk[
                list(FEATURE_MAP.keys())
            ].rename(columns=FEATURE_MAP)

            # Convert feature values into numeric values.
            features = features.apply(
                pd.to_numeric,
                errors="coerce",
            )

            # Remove infinite and invalid values.
            features = features.replace(
                [np.inf, -np.inf],
                np.nan,
            )

            labels = chunk["Label"].astype(str).str.strip()

            # Binary classification:
            # BENIGN = 0, everything else = 1.
            targets = (labels != "BENIGN").astype("int8")

            # Keep only rows with valid feature values.
            valid_rows = (
                features.notna().all(axis=1)
                & labels.ne("")
            )

            features = features.loc[valid_rows]
            targets = targets.loc[valid_rows]

            if features.empty:
                continue

            processed = features.copy()
            processed["label"] = targets

            processed.to_csv(
                OUTPUT_FILE,
                mode="w" if first_chunk else "a",
                header=first_chunk,
                index=False,
            )

            first_chunk = False

            counts = targets.value_counts()

            label_counts[0] += int(counts.get(0, 0))
            label_counts[1] += int(counts.get(1, 0))

            total_rows += len(processed)

    if first_chunk:
        raise ValueError("No valid dataset rows were produced.")

    print("\n" + "=" * 50)
    print("PREPROCESSING COMPLETED")
    print("=" * 50)
    print(f"Total valid records: {total_rows:,}")
    print(f"Benign records: {label_counts[0]:,}")
    print(f"Attack records: {label_counts[1]:,}")
    print(f"Output file: {OUTPUT_FILE}")
    print("=" * 50)


if __name__ == "__main__":
    preprocess_dataset()
