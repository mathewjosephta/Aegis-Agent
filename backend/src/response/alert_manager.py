
from datetime import datetime, timezone
from uuid import uuid4


class AlertManager:
    """
    Creates and manages security alerts generated
    by the AEGIS machine learning detection engine.
    """

    def __init__(self):
        self.alerts = []

    def determine_severity(self, confidence: float) -> str:
        """Assign severity based on model confidence."""

        if confidence >= 90:
            return "HIGH"
        elif confidence >= 75:
            return "MEDIUM"
        else:
            return "LOW"

    def determine_status(self, confidence: float) -> str:
        """Determine whether an alert needs manual review."""

        if confidence < 75:
            return "NEEDS_REVIEW"

        return "NEW"

    def create_alert(self, flow: dict, result: dict):
        """Create an alert for traffic classified as an attack."""

        if result.get("label") != "ATTACK":
            return None

        confidence = float(result["confidence"])

        alert = {
            "alert_id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert_type": "Suspicious Network Traffic",
            "severity": self.determine_severity(confidence),
            "source_ip": flow.get("src_ip"),
            "destination_ip": flow.get("dst_ip"),
            "source_port": flow.get("src_port"),
            "destination_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"),
            "prediction": result["label"],
            "confidence": confidence,
            "status": self.determine_status(confidence),
        }

        self.alerts.append(alert)

        return alert

    def get_all_alerts(self):
        """Return all alerts generated during this session."""

        return self.alerts

    def get_alert_count(self):
        """Return the total number of generated alerts."""

        return len(self.alerts)
    