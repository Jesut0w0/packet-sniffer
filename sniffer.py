from scapy.all import sniff, IP, TCP, UDP

def show(pkt):
    if IP not in pkt:
        return
    ip = pkt[IP]
    for proto in (TCP, UDP):
        if proto in pkt:
            l4 = pkt[proto]
            print(f"{proto.__name__} {ip.src}:{l4.sport} -> {ip.dst}:{l4.dport} ({len(pkt)} B)")
            return
    print(f"IP proto {ip.proto} {ip.src} -> {ip.dst}")

sniff(prn=show, store=False, count=100)