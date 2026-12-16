
from scapy.all import sniff

from src.monitor.flows import FlowAggregator


def start_monitoring(
    interface: str,
    packet_count: int = 0,
    timeout: int = 30,
):
    print(f"Starting monitoring on: {interface}")

    # Create a flow aggregator for this monitoring session.
    aggregator = FlowAggregator(idle_timeout=30)

    def process_packet(packet):
        # Add each captured packet to the appropriate flow.
        completed_flows = aggregator.add_packet(packet)

        # Display flows that have reached their idle timeout.
        for flow in completed_flows:
            print("\n[COMPLETED FLOW]")
            print(flow)

    try:
        sniff(
            iface=interface,
            prn=process_packet,
            store=False,
            count=packet_count,
            timeout=timeout,
        )

    finally:
        # Flush any remaining flows when capture stops.
        remaining_flows = aggregator.flush_all()

        for flow in remaining_flows:
            print("\n[COMPLETED FLOW]")
            print(flow)

        print("\nMonitoring stopped.")


if __name__ == "__main__":
    start_monitoring(
        interface="\\Device\\NPF_{5B99FF3B-9B2A-48FB-BF3C-3EFDB91CFB00}",
        packet_count=0,
        timeout=30,
    )
