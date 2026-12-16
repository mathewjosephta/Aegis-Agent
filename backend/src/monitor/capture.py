from scapy.all import sniff

from src.monitor.features import extract_packet_features


def process_packet(packet):
    features = extract_packet_features(packet)

    if features:
        print(features)


def start_monitoring(
    interface: str,
    packet_count: int = 0,
    timeout: int = 30,
):
    print(f"Starting monitoring on: {interface}")

    sniff(
        iface=interface,
        prn=process_packet,
        store=False,
        count=packet_count,
        timeout=timeout,
    )

    print("Monitoring stopped.")


if __name__ == "__main__":
    start_monitoring(
        interface="\\Device\\NPF_{16388A96-E589-456C-97B7-D46E6659398F}",
        packet_count=0,
        timeout=30,
    )