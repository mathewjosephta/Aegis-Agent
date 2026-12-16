
from scapy.all import IP, TCP

from src.monitor.flows import FlowAggregator


def test_bidirectional_flow_aggregation():
    aggregator = FlowAggregator(idle_timeout=30)

    # First packet: forward direction
    packet1 = (
        IP(src="192.168.1.10", dst="8.8.8.8")
        / TCP(sport=12345, dport=443, flags="S")
    )
    packet1.time = 1000.0

    # Second packet: reverse direction
    packet2 = (
        IP(src="8.8.8.8", dst="192.168.1.10")
        / TCP(sport=443, dport=12345, flags="A")
    )
    packet2.time = 1002.0

    aggregator.add_packet(packet1)
    aggregator.add_packet(packet2)

    # Complete the flow and retrieve its features.
    completed_flows = aggregator.flush_all()

    assert len(completed_flows) == 1

    flow = completed_flows[0]

    assert flow["total_fwd_packets"] == 1
    assert flow["total_bwd_packets"] == 1

    assert flow["total_fwd_bytes"] == len(packet1)
    assert flow["total_bwd_bytes"] == len(packet2)

    assert flow["syn_flag_count"] == 1
    assert flow["ack_flag_count"] == 1

    assert flow["protocol"] == 6

    assert flow["duration"] == 2_000_000


def test_separate_flows():
    aggregator = FlowAggregator()

    packet1 = (
        IP(src="192.168.1.10", dst="8.8.8.8")
        / TCP(sport=12345, dport=443)
    )
    packet1.time = 1000.0

    packet2 = (
        IP(src="192.168.1.10", dst="1.1.1.1")
        / TCP(sport=12345, dport=443)
    )
    packet2.time = 1001.0

    aggregator.add_packet(packet1)
    aggregator.add_packet(packet2)

    completed_flows = aggregator.flush_all()

    assert len(completed_flows) == 2
