
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[3]

DATASET = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "cicids2017_binary.csv"
)

CHUNK_SIZE = 100_000

total_rows = 0
label_counts = {0: 0, 1: 0}
missing_values = 0
infinite_values = 0

expected_features = [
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

for chunk in pd.read_csv(DATASET, chunksize=CHUNK_SIZE):
    total_rows += len(chunk)

    missing_values += int(chunk.isna().sum().sum())

    features = chunk[expected_features].to_numpy(dtype=float)
    infinite_values += int(np.isinf(features).sum())

    counts = chunk["label"].value_counts()

    label_counts[0] += int(counts.get(0, 0))
    label_counts[1] += int(counts.get(1, 0))

    if not set(chunk["label"].unique()).issubset({0, 1}):
        raise ValueError("Unexpected target labels found.")

print("\nDATASET VALIDATION")
print("=" * 45)
print("Total records:", f"{total_rows:,}")
print("Total features:", len(expected_features))
print("Missing values:", missing_values)
print("Infinite feature values:", infinite_values)
print("Benign:", f"{label_counts[0]:,}")
print("Attack:", f"{label_counts[1]:,}")
print("Feature columns:", expected_features)

if missing_values == 0 and infinite_values == 0:
    print("\nVALIDATION PASSED")
else:
    print("\nVALIDATION FAILED")
