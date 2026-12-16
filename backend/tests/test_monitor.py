from scapy.all import IP, TCP, UDP

from src.monitor.features import extract_packet_features


def test_tcp_packet_features():
    packet = IP(
        src="192.168.1.10",
        dst="8.8.8.8"
    ) / TCP(
        sport=12345,
        dport=443,
        flags="S"
    )

    features = extract_packet_features(packet)

    assert features["src_ip"] == "192.168.1.10"
    assert features["dst_ip"] == "8.8.8.8"
    assert features["src_port"] == 12345
    assert features["dst_port"] == 443
    assert features["protocol"] == "TCP"
    assert features["packet_size"] > 0


def test_udp_packet_features():
    packet = IP(
        src="192.168.1.10",
        dst="8.8.8.8"
    ) / UDP(
        sport=5000,
        dport=53
    )

    features = extract_packet_features(packet)

    assert features["protocol"] == "UDP"
    assert features["src_port"] == 5000
    assert features["dst_port"] == 53