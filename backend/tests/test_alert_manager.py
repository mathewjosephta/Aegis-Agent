
from src.response.alert_manager import AlertManager


def test_attack_creates_alert():
    manager = AlertManager()

    flow = {
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "src_port": 54321,
        "dst_port": 443,
        "protocol": 6,
    }

    result = {
        "label": "ATTACK",
        "confidence": 98.75,
    }

    alert = manager.create_alert(flow, result)

    assert alert is not None
    assert alert["prediction"] == "ATTACK"
    assert alert["severity"] == "HIGH"
    assert alert["source_ip"] == "192.168.1.10"
    assert alert["destination_ip"] == "8.8.8.8"
    assert alert["status"] == "NEW"
    assert manager.get_alert_count() == 1


def test_benign_traffic_does_not_create_alert():
    manager = AlertManager()

    flow = {
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "src_port": 54321,
        "dst_port": 443,
        "protocol": 6,
    }

    result = {
        "label": "BENIGN",
        "confidence": 97.95,
    }

    alert = manager.create_alert(flow, result)

    assert alert is None
    assert manager.get_alert_count() == 0


def test_low_confidence_attack_needs_review():
    manager = AlertManager()

    flow = {
        "src_ip": "192.168.1.9",
        "dst_ip": "224.0.0.22",
        "src_port": 0,
        "dst_port": 0,
        "protocol": 2,
    }

    result = {
        "label": "ATTACK",
        "confidence": 52.44,
    }

    alert = manager.create_alert(flow, result)

    assert alert is not None
    assert alert["prediction"] == "ATTACK"
    assert alert["confidence"] == 52.44
    assert alert["severity"] == "LOW"
    assert alert["status"] == "NEEDS_REVIEW"
    assert manager.get_alert_count() == 1
