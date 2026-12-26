
from src.response.alert_manager import AlertManager


def create_test_alert(manager, confidence=98.75, src_port=54321):
    flow = {
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "src_port": src_port,
        "dst_port": 443,
        "protocol": 6,
    }

    result = {
        "label": "ATTACK",
        "confidence": confidence,
    }

    return manager.create_alert(flow, result)


def test_attack_creates_alert():
    manager = AlertManager()
    alert = create_test_alert(manager)

    assert alert is not None
    assert alert["prediction"] == "ATTACK"
    assert alert["severity"] == "HIGH"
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

    result = {"label": "BENIGN", "confidence": 97.95}

    alert = manager.create_alert(flow, result)

    assert alert is None
    assert manager.get_alert_count() == 0


def test_low_confidence_attack_needs_review():
    manager = AlertManager()
    alert = create_test_alert(manager, confidence=52.44)

    assert alert["severity"] == "LOW"
    assert alert["status"] == "NEEDS_REVIEW"


def test_update_alert_to_acknowledged():
    manager = AlertManager()
    alert = create_test_alert(manager)

    updated = manager.update_alert_status(
        alert["alert_id"], "ACKNOWLEDGED"
    )

    assert updated["status"] == "ACKNOWLEDGED"


def test_update_alert_to_resolved():
    manager = AlertManager()
    alert = create_test_alert(manager)

    updated = manager.update_alert_status(
        alert["alert_id"], "RESOLVED"
    )

    assert updated["status"] == "RESOLVED"


def test_update_alert_to_false_positive():
    manager = AlertManager()
    alert = create_test_alert(manager)

    updated = manager.update_alert_status(
        alert["alert_id"], "FALSE_POSITIVE"
    )

    assert updated["status"] == "FALSE_POSITIVE"


def test_invalid_alert_status_is_rejected():
    manager = AlertManager()
    alert = create_test_alert(manager)

    try:
        manager.update_alert_status(
            alert["alert_id"], "UNKNOWN"
        )
        assert False, "Invalid status should raise ValueError"
    except ValueError:
        pass


def test_nonexistent_alert_returns_none():
    manager = AlertManager()

    result = manager.update_alert_status(
        "nonexistent-alert-id", "RESOLVED"
    )

    assert result is None


def test_filter_alerts_by_severity():
    manager = AlertManager()

    create_test_alert(manager, 98.0, src_port=54321)
    create_test_alert(manager, 80.0, src_port=54322)
    create_test_alert(manager, 52.0, src_port=54323)

    assert len(manager.get_alerts_by_severity("HIGH")) == 1
    assert len(manager.get_alerts_by_severity("MEDIUM")) == 1
    assert len(manager.get_alerts_by_severity("LOW")) == 1


def test_filter_alerts_by_status():
    manager = AlertManager()

    alert = create_test_alert(manager, src_port=54321)
    create_test_alert(manager, 52.0, src_port=54322)

    manager.update_alert_status(
        alert["alert_id"], "ACKNOWLEDGED"
    )

    assert len(manager.get_alerts_by_status("ACKNOWLEDGED")) == 1
    assert len(manager.get_alerts_by_status("NEEDS_REVIEW")) == 1


def test_get_unresolved_alerts():
    manager = AlertManager()

    alert1 = create_test_alert(manager, src_port=54321)
    alert2 = create_test_alert(manager, src_port=54322)
    create_test_alert(manager, 52.0, src_port=54323)

    manager.update_alert_status(
        alert1["alert_id"], "RESOLVED"
    )
    manager.update_alert_status(
        alert2["alert_id"], "FALSE_POSITIVE"
    )

    unresolved = manager.get_unresolved_alerts()

    assert len(unresolved) == 1


def test_alert_statistics():
    manager = AlertManager()

    high_alert = create_test_alert(
        manager, 98.0, src_port=54321
    )
    create_test_alert(manager, 80.0, src_port=54322)
    create_test_alert(manager, 52.0, src_port=54323)

    manager.update_alert_status(
        high_alert["alert_id"], "ACKNOWLEDGED"
    )

    stats = manager.get_alert_statistics()

    assert stats["total_alerts"] == 3
    assert stats["by_severity"]["HIGH"] == 1
    assert stats["by_severity"]["MEDIUM"] == 1
    assert stats["by_severity"]["LOW"] == 1
    assert stats["by_status"]["ACKNOWLEDGED"] == 1
    assert stats["by_status"]["NEW"] == 1
    assert stats["by_status"]["NEEDS_REVIEW"] == 1
    assert stats["unresolved_alerts"] == 3


def test_invalid_severity_is_rejected():
    manager = AlertManager()

    try:
        manager.get_alerts_by_severity("CRITICAL")
        assert False, "Invalid severity should raise ValueError"
    except ValueError:
        pass


def test_invalid_filter_status_is_rejected():
    manager = AlertManager()

    try:
        manager.get_alerts_by_status("UNKNOWN")
        assert False, "Invalid status should raise ValueError"
    except ValueError:
        pass


def test_alert_has_initial_status_history():
    manager = AlertManager()
    alert = create_test_alert(manager)

    assert len(alert["status_history"]) == 1
    assert alert["status_history"][0]["status"] == "NEW"
    assert alert["status_history"][0]["changed_at"] == alert["timestamp"]
    assert alert["updated_at"] == alert["timestamp"]


def test_status_update_creates_history_entry():
    manager = AlertManager()
    alert = create_test_alert(manager)

    manager.update_alert_status(
        alert["alert_id"], "ACKNOWLEDGED"
    )

    assert alert["status"] == "ACKNOWLEDGED"
    assert len(alert["status_history"]) == 2
    assert alert["status_history"][1]["status"] == "ACKNOWLEDGED"
    assert alert["updated_at"] == alert["status_history"][1]["changed_at"]


def test_repeated_status_does_not_duplicate_history():
    manager = AlertManager()
    alert = create_test_alert(manager)

    manager.update_alert_status(
        alert["alert_id"], "ACKNOWLEDGED"
    )

    manager.update_alert_status(
        alert["alert_id"], "ACKNOWLEDGED"
    )

    assert len(alert["status_history"]) == 2


def test_duplicate_alert_increases_occurrence_count():
    manager = AlertManager()

    first_alert = create_test_alert(manager)
    second_alert = create_test_alert(manager)

    assert first_alert["alert_id"] == second_alert["alert_id"]
    assert second_alert["occurrence_count"] == 2
    assert manager.get_alert_count() == 1


def test_duplicate_alert_updates_last_seen():
    manager = AlertManager()

    first_alert = create_test_alert(manager)
    original_last_seen = first_alert["last_seen"]

    second_alert = create_test_alert(manager)

    assert second_alert["last_seen"] >= original_last_seen
    assert second_alert["updated_at"] == second_alert["last_seen"]


def test_resolved_alert_allows_new_alert():
    manager = AlertManager()

    first_alert = create_test_alert(manager)

    manager.update_alert_status(
        first_alert["alert_id"], "RESOLVED"
    )

    second_alert = create_test_alert(manager)

    assert first_alert["alert_id"] != second_alert["alert_id"]
    assert manager.get_alert_count() == 2


def test_false_positive_alert_allows_new_alert():
    manager = AlertManager()

    first_alert = create_test_alert(manager)

    manager.update_alert_status(
        first_alert["alert_id"], "FALSE_POSITIVE"
    )

    second_alert = create_test_alert(manager)

    assert first_alert["alert_id"] != second_alert["alert_id"]
    assert manager.get_alert_count() == 2

def test_reverse_direction_updates_existing_alert():
    manager = AlertManager()

    original_flow = {
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "src_port": 54321,
        "dst_port": 443,
        "protocol": 6,
    }

    reverse_flow = {
        "src_ip": "8.8.8.8",
        "dst_ip": "192.168.1.10",
        "src_port": 443,
        "dst_port": 54321,
        "protocol": 6,
    }

    result = {
        "label": "ATTACK",
        "confidence": 98.75,
    }

    first_alert = manager.create_alert(original_flow, result)
    second_alert = manager.create_alert(reverse_flow, result)

    assert first_alert["alert_id"] == second_alert["alert_id"]
    assert second_alert["occurrence_count"] == 2
    assert manager.get_alert_count() == 1

    # Original alert details must remain unchanged.
    assert second_alert["source_ip"] == "192.168.1.10"
    assert second_alert["destination_ip"] == "8.8.8.8"
