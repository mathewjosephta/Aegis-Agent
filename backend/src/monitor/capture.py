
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
    print(f"Packets         : {flow['total_fwd_packets'] + flow['total_bwd_packets']}")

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
    print(f"Starting monitoring on: {interface}")

    # Initialize flow aggregation.
    aggregator = FlowAggregator(idle_timeout=30)

    # Load the trained ML detection model.
    engine = DetectionEngine()

    # Initialize the alert manager.
    alert_manager = AlertManager()

    def process_packet(packet):
        # Add captured packet to the flow aggregator.
        completed_flows = aggregator.add_packet(packet)

        # Classify completed flows and generate alerts.
        for flow in completed_flows:
            display_detection(flow, engine, alert_manager)

    try:
        sniff(
            iface=interface,
            prn=process_packet,
            store=False,
            count=packet_count,
            timeout=timeout,
        )

    finally:
        # Process all remaining flows when capture stops.
        remaining_flows = aggregator.flush_all()

        for flow in remaining_flows:
            display_detection(flow, engine, alert_manager)

        print("\nMonitoring stopped.")
        print(f"Total security alerts: {alert_manager.get_alert_count()}")


if __name__ == "__main__":
    start_monitoring(
        interface="\\Device\\NPF_{5B99FF3B-9B2A-48FB-BF3C-3EFDB91CFB00}",
        packet_count=0,
        timeout=30,
    )
