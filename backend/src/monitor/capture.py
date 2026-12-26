
from scapy.all import sniff

from src.monitor.flows import FlowAggregator
from src.detection.engine import DetectionEngine
from src.response.alert_manager import AlertManager


def display_alert(alert):
    """Display a generated security alert."""

    print("\n" + "=" * 55)
    print("             AEGIS SECURITY ALERT")
    print("=" * 55)

    print(f"Alert ID        : {alert['alert_id']}")
    print(f"Timestamp       : {alert['timestamp']}")
    print(f"Severity        : {alert['severity']}")
    print(f"Alert Type      : {alert['alert_type']}")
    print(f"Source IP       : {alert['source_ip']}")
    print(f"Destination IP  : {alert['destination_ip']}")
    print(f"Source Port     : {alert['source_port']}")
    print(f"Destination Port: {alert['destination_port']}")
    print(f"Protocol        : {alert['protocol']}")
    print(f"Prediction      : {alert['prediction']}")
    print(f"Confidence      : {alert['confidence']}%")
    print(f"Status          : {alert['status']}")
    print(f"Occurrences     : {alert['occurrence_count']}")

    print("=" * 55)


def display_detection(flow, engine, alert_manager):
    """Classify a completed network flow and generate alerts."""

    result = engine.predict(flow)

    print("\n" + "=" * 55)
    print("[NETWORK FLOW DETECTED]")
    print("=" * 55)

    print(f"Source IP       : {flow['src_ip']}")
    print(f"Destination IP  : {flow['dst_ip']}")
    print(f"Source Port     : {flow['src_port']}")
    print(f"Destination Port: {flow['dst_port']}")

    print(f"Protocol        : {flow['protocol']}")
    print(
        f"Packets         : "
        f"{flow['total_fwd_packets'] + flow['total_bwd_packets']}"
    )

    print("-" * 55)
    print(f"ML Prediction   : {result['label']}")
    print(f"Confidence      : {result['confidence']}%")
    print("=" * 55)

    # Generate an alert if the flow is classified as an attack.
    alert = alert_manager.create_alert(flow, result)

    if alert:
        display_alert(alert)


def start_monitoring(
    interface: str,
    packet_count: int = 0,
    timeout: int = 30,
):
    """Start network monitoring and threat detection."""

    print("=" * 55)
    print("          AEGIS NETWORK MONITORING")
    print("=" * 55)

    print(f"Interface       : {interface}")
    print(f"Packet limit    : {packet_count if packet_count else 'Unlimited'}")
    print(f"Timeout         : {timeout} seconds")
    print("=" * 55)

    # Initialize flow aggregation.
    aggregator = FlowAggregator(idle_timeout=30)

    # Load the trained ML detection model.
    engine = DetectionEngine()

    # Initialize the alert manager.
    alert_manager = AlertManager()

    def process_packet(packet):
        """Process captured packets and detect completed flows."""

        completed_flows = aggregator.add_packet(packet)

        for flow in completed_flows:
            display_detection(flow, engine, alert_manager)

    try:
        print("\nStarting packet capture...\n")

        sniff(
            iface=interface,
            prn=process_packet,
            store=False,
            count=packet_count,
            timeout=timeout,
        )

    except KeyboardInterrupt:
        print("\nMonitoring interrupted by user.")

    finally:
        # Process all remaining flows when capture stops.
        print("\nProcessing remaining network flows...")

        remaining_flows = aggregator.flush_all()

        for flow in remaining_flows:
            display_detection(flow, engine, alert_manager)

        # Display monitoring summary.
        stats = alert_manager.get_alert_statistics()

        print("\n" + "=" * 55)
        print("          AEGIS MONITORING SUMMARY")
        print("=" * 55)

        print(f"Total Alerts    : {stats['total_alerts']}")
        print(f"Unresolved      : {stats['unresolved_alerts']}")

        print("\nAlerts by Severity:")

        for severity, count in stats["by_severity"].items():
            print(f"{severity:<16}: {count}")

        print("\nAlerts by Status:")

        for status, count in stats["by_status"].items():
            print(f"{status:<16}: {count}")

        print("=" * 55)
        print("Monitoring stopped.")


if __name__ == "__main__":
    start_monitoring(
        interface="\\Device\\NPF_{5B99FF3B-9B2A-48FB-BF3C-3EFDB91CFB00}",
        packet_count=0,
        timeout=30,
    )
