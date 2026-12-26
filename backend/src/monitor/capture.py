
from scapy.all import sniff

from src.monitor.flows import FlowAggregator
from src.detection.engine import DetectionEngine


def display_detection(flow, engine):
    """Classify and display a completed network flow."""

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

    def process_packet(packet):
        # Add captured packet to the flow aggregator.
        completed_flows = aggregator.add_packet(packet)

        # Classify every completed flow.
        for flow in completed_flows:
            display_detection(flow, engine)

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
            display_detection(flow, engine)

        print("\nMonitoring stopped.")


if __name__ == "__main__":
    start_monitoring(
        interface="\\Device\\NPF_{5B99FF3B-9B2A-48FB-BF3C-3EFDB91CFB00}",
        packet_count=0,
        timeout=30,
    )
