
from pathlib import Path

import joblib
import pandas as pd


# Locate the trained model.
PROJECT_ROOT = Path(__file__).resolve().parents[3]

MODEL_PATH = (
    PROJECT_ROOT
    / "data"
    / "models"
    / "aegis_random_forest.joblib"
)


class DetectionEngine:
    """
    Loads the trained ML model and classifies network flows.
    """

    def __init__(self):
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"Trained model not found: {MODEL_PATH}"
            )

        saved_data = joblib.load(MODEL_PATH)

        self.model = saved_data["model"]
        self.features = saved_data["features"]

        print("AEGIS Detection Engine initialized.")
        print(f"Model: {MODEL_PATH.name}")
        print(f"Features loaded: {len(self.features)}")

    def predict(self, flow: dict) -> dict:
        """
        Predict whether a network flow is benign or an attack.
        """

        # Extract features in the exact training order.
        input_data = {
            feature: flow[feature]
            for feature in self.features
        }

        # Convert the flow into a DataFrame.
        flow_df = pd.DataFrame(
            [input_data],
            columns=self.features,
        )

        # Get prediction and class probabilities.
        prediction = int(self.model.predict(flow_df)[0])

        probabilities = self.model.predict_proba(flow_df)[0]

        confidence = float(max(probabilities))

        result = {
            "prediction": prediction,
            "label": (
                "ATTACK" if prediction == 1 else "BENIGN"
            ),
            "confidence": round(confidence * 100, 2),
        }

        return result


if __name__ == "__main__":
    engine = DetectionEngine()

    # Example network flow for testing.
    sample_flow = {
        "dst_port": 443,
        "duration": 2000000,
        "total_fwd_packets": 10,
        "total_bwd_packets": 8,
        "total_fwd_bytes": 5000,
        "total_bwd_bytes": 4000,
        "flow_bytes_per_sec": 4500,
        "flow_packets_per_sec": 9,
        "fwd_packet_length_mean": 500,
        "bwd_packet_length_mean": 500,
        "packet_length_mean": 500,
        "packet_length_std": 100,
        "syn_flag_count": 1,
        "ack_flag_count": 8,
    }

    result = engine.predict(sample_flow)

    print("\nDETECTION RESULT")
    print("=" * 35)
    print(f"Prediction: {result['label']}")
    print(f"Confidence: {result['confidence']}%")
    print("=" * 35)
