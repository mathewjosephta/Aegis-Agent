from scapy.all import IP, IPv6, TCP, UDP, ICMP


def extract_packet_features(packet) -> dict | None:
    features = {
        "timestamp": float(packet.time),
        "packet_size": len(packet),
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "protocol": "OTHER",
        "ttl": None,
        "tcp_flags": None,
    }

    if packet.haslayer(IP):
        ip = packet[IP]
        features.update({
            "src_ip": ip.src,
            "dst_ip": ip.dst,
            "ttl": ip.ttl,
        })

    elif packet.haslayer(IPv6):
        ip = packet[IPv6]
        features.update({
            "src_ip": ip.src,
            "dst_ip": ip.dst,
            "ttl": ip.hlim,
        })

    else:
        return None

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        features.update({
            "protocol": "TCP",
            "src_port": tcp.sport,
            "dst_port": tcp.dport,
            "tcp_flags": str(tcp.flags),
        })

    elif packet.haslayer(UDP):
        udp = packet[UDP]
        features.update({
            "protocol": "UDP",
            "src_port": udp.sport,
            "dst_port": udp.dport,
        })

    elif packet.haslayer(ICMP):
        features["protocol"] = "ICMP"

    return features