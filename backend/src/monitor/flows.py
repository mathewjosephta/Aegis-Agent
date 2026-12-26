
from statistics import mean, pstdev

from scapy.all import IP, IPv6, TCP, UDP


class FlowAggregator:
    """
    Groups packets into bidirectional network flows
    and calculates flow-level statistics.
    """

    def __init__(self, idle_timeout: int = 30):
        self.idle_timeout = idle_timeout
        self.flows = {}

    def _get_packet_info(self, packet):
        if packet.haslayer(IP):
            ip = packet[IP]
            src_ip = ip.src
            dst_ip = ip.dst
            protocol = ip.proto
            packet_size = (
                int(ip.len)
                if ip.len is not None
                else len(ip)
            )       

        elif packet.haslayer(IPv6):
            ip = packet[IPv6]
            src_ip = ip.src
            dst_ip = ip.dst
            protocol = ip.nh

            packet_size = len(ip)

        else:
            return None

        src_port = 0
        dst_port = 0

        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport

        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "timestamp": float(packet.time),
            "packet_size": packet_size,
            "tcp_flags": int(packet[TCP].flags)
            if packet.haslayer(TCP) else 0,
        }

    def add_packet(self, packet):
        info = self._get_packet_info(packet)

        if info is None:
            return []

        # Finalize expired flows before processing this packet.
        completed = self.flush_expired(info["timestamp"])

        endpoint_a = (
            info["src_ip"],
            info["src_port"]
        )
        endpoint_b = (
            info["dst_ip"],
            info["dst_port"]
        )

        endpoints = tuple(sorted([endpoint_a, endpoint_b]))

        flow_key = (info["protocol"], endpoints)

        if flow_key not in self.flows:
            self.flows[flow_key] = {
                "start_time": info["timestamp"],
                "last_seen": info["timestamp"],
                "src_ip": info["src_ip"],
                "dst_ip": info["dst_ip"],
                "src_port": info["src_port"],
                "dst_port": info["dst_port"],
                "protocol": info["protocol"],
                "fwd_packets": [],
                "bwd_packets": [],
                "syn_count": 0,
                "ack_count": 0,
            }

        flow = self.flows[flow_key]

        is_forward = (
            info["src_ip"] == flow["src_ip"]
            and info["src_port"] == flow["src_port"]
        )

        if is_forward:
            flow["fwd_packets"].append(info)
        else:
            flow["bwd_packets"].append(info)

        flow["last_seen"] = info["timestamp"]

        flags = info["tcp_flags"]

        if flags & 0x02:
            flow["syn_count"] += 1

        if flags & 0x10:
            flow["ack_count"] += 1

        return completed

    def _build_flow_features(self, flow):
        fwd = flow["fwd_packets"]
        bwd = flow["bwd_packets"]

        all_packets = fwd + bwd

        duration = flow["last_seen"] - flow["start_time"]

        fwd_lengths = [p["packet_size"] for p in fwd]
        bwd_lengths = [p["packet_size"] for p in bwd]
        all_lengths = [p["packet_size"] for p in all_packets]

        total_bytes = sum(all_lengths)
        total_packets = len(all_packets)

        if duration > 0:
            flow_bytes_per_sec = total_bytes / duration
            flow_packets_per_sec = total_packets / duration
        else:
            flow_bytes_per_sec = 0.0
            flow_packets_per_sec = 0.0

        return {
            "duration": duration * 1_000_000,
            "total_fwd_packets": len(fwd),
            "total_bwd_packets": len(bwd),
            "total_fwd_bytes": sum(fwd_lengths),
            "total_bwd_bytes": sum(bwd_lengths),
            "flow_bytes_per_sec": flow_bytes_per_sec,
            "flow_packets_per_sec": flow_packets_per_sec,
            "fwd_packet_length_mean": mean(fwd_lengths) if fwd_lengths else 0,
            "bwd_packet_length_mean": mean(bwd_lengths) if bwd_lengths else 0,
            "packet_length_mean": mean(all_lengths) if all_lengths else 0,
            "packet_length_std": (
                pstdev(all_lengths) if len(all_lengths) > 1 else 0
            ),
            "syn_flag_count": flow["syn_count"],
            "ack_flag_count": flow["ack_count"],
            "protocol": flow["protocol"],
            "src_ip": flow["src_ip"],
            "dst_ip": flow["dst_ip"],
            "src_port": flow["src_port"],
            "dst_port": flow["dst_port"],
        }

    def flush_expired(self, current_time):
        completed = []

        expired_keys = [
            key
            for key, flow in self.flows.items()
            if current_time - flow["last_seen"] >= self.idle_timeout
        ]

        for key in expired_keys:
            flow = self.flows.pop(key)
            completed.append(self._build_flow_features(flow))

        return completed

    def flush_all(self):
        completed = [
            self._build_flow_features(flow)
            for flow in self.flows.values()
        ]

        self.flows.clear()

        return completed
