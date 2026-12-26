
from datetime import datetime, timezone, timedelta
from uuid import uuid4


class AlertManager:
    """
    Creates and manages security alerts generated
    by the AEGIS machine learning detection engine.
    """

    VALID_STATUSES = {
        "NEW",
        "NEEDS_REVIEW",
        "ACKNOWLEDGED",
        "RESOLVED",
        "FALSE_POSITIVE",
    }

    VALID_SEVERITIES = {"HIGH", "MEDIUM", "LOW"}

    DEDUPLICATION_WINDOW = timedelta(minutes=5)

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

    def find_duplicate_alert(self, flow: dict, now: datetime):
        """Find an active alert for the same bidirectional network flow."""

        for alert in reversed(self.alerts):

            if alert["status"] in {"RESOLVED", "FALSE_POSITIVE"}:
                continue

            same_direction = (
                alert["source_ip"] == flow.get("src_ip")
                and alert["destination_ip"] == flow.get("dst_ip")
                and alert["source_port"] == flow.get("src_port")
                and alert["destination_port"] == flow.get("dst_port")
            )

            reverse_direction = (
                alert["source_ip"] == flow.get("dst_ip")
                and alert["destination_ip"] == flow.get("src_ip")
                and alert["source_port"] == flow.get("dst_port")
                and alert["destination_port"] == flow.get("src_port")
            )

            same_protocol = alert["protocol"] == flow.get("protocol")

            if not (same_direction or reverse_direction) or not same_protocol:
                continue

            last_seen = datetime.fromisoformat(alert["last_seen"])

            if now - last_seen <= self.DEDUPLICATION_WINDOW:
                return alert

        return None

    def create_alert(self, flow: dict, result: dict):
        """Create a new alert or update an existing duplicate."""

        if result.get("label") != "ATTACK":
            return None

        confidence = float(result["confidence"])
        now = datetime.now(timezone.utc)
        timestamp = now.isoformat()

        # Check whether this flow already has an active alert.
        duplicate = self.find_duplicate_alert(flow, now)

        if duplicate:
            duplicate["occurrence_count"] += 1
            duplicate["last_seen"] = timestamp
            duplicate["updated_at"] = timestamp

            return duplicate

        initial_status = self.determine_status(confidence)

        alert = {
            "alert_id": str(uuid4()),
            "timestamp": timestamp,
            "updated_at": timestamp,
            "last_seen": timestamp,
            "occurrence_count": 1,
            "alert_type": "Suspicious Network Traffic",
            "severity": self.determine_severity(confidence),
            "source_ip": flow.get("src_ip"),
            "destination_ip": flow.get("dst_ip"),
            "source_port": flow.get("src_port"),
            "destination_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"),
            "prediction": result["label"],
            "confidence": confidence,
            "status": initial_status,
            "status_history": [
                {
                    "status": initial_status,
                    "changed_at": timestamp,
                }
            ],
        }

        self.alerts.append(alert)

        return alert

    def update_alert_status(self, alert_id: str, new_status: str):
        """Update alert status and record its history."""

        new_status = new_status.upper()

        if new_status not in self.VALID_STATUSES:
            raise ValueError(f"Invalid alert status: {new_status}")

        for alert in self.alerts:
            if alert["alert_id"] == alert_id:

                if alert["status"] == new_status:
                    return alert

                timestamp = datetime.now(timezone.utc).isoformat()

                alert["status"] = new_status
                alert["updated_at"] = timestamp

                alert["status_history"].append({
                    "status": new_status,
                    "changed_at": timestamp,
                })

                return alert

        return None

    def get_all_alerts(self):
        return self.alerts

    def get_alerts_by_severity(self, severity: str):
        severity = severity.upper()

        if severity not in self.VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {severity}")

        return [
            alert for alert in self.alerts
            if alert["severity"] == severity
        ]

    def get_alerts_by_status(self, status: str):
        status = status.upper()

        if status not in self.VALID_STATUSES:
            raise ValueError(f"Invalid status: {status}")

        return [
            alert for alert in self.alerts
            if alert["status"] == status
        ]

    def get_unresolved_alerts(self):
        return [
            alert for alert in self.alerts
            if alert["status"] not in {"RESOLVED", "FALSE_POSITIVE"}
        ]

    def get_alert_statistics(self):
        severity_counts = {
            severity: 0 for severity in self.VALID_SEVERITIES
        }

        status_counts = {
            status: 0 for status in self.VALID_STATUSES
        }

        for alert in self.alerts:
            severity_counts[alert["severity"]] += 1
            status_counts[alert["status"]] += 1

        return {
            "total_alerts": len(self.alerts),
            "by_severity": severity_counts,
            "by_status": status_counts,
            "unresolved_alerts": len(self.get_unresolved_alerts()),
        }

    def get_alert_count(self):
        return len(self.alerts)
