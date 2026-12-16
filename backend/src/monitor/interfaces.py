from scapy.all import get_if_list, get_if_addr


def get_network_interfaces() -> list[dict]:
    interfaces = []

    for interface in get_if_list():
        try:
            ip_address = get_if_addr(interface)

            interfaces.append({
                "name": interface,
                "ip_address": ip_address,
            })

        except Exception:
            interfaces.append({
                "name": interface,
                "ip_address": None,
            })

    return interfaces


if __name__ == "__main__":
    for interface in get_network_interfaces():
        print(interface)