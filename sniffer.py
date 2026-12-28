import argparse
from datetime import datetime
from scapy.all import sniff, wrpcap, IP, TCP, UDP, DNS, DNSQR

def show(pkt):
    if DNS in pkt and DNSQR in pkt and pkt[DNS].qr == 0:  # 0 = query
        name = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
        line = f"{datetime.now():%H:%M:%S} DNS query: {name}"
        print(line)
        with open("dns.log", "a", encoding="utf-8") as log:
            log.write(line + "\n")
        return
    if IP not in pkt:
        return
    ip = pkt[IP]
    size = "SMALL" if len(pkt) < 150 else "MEDIUM" if len(pkt) < 1000 else "LARGE"
    for proto in (TCP, UDP):
        if proto in pkt:
            l4 = pkt[proto]
            print(f"{proto.__name__} {ip.src}:{l4.sport} -> {ip.dst}:{l4.dport} ({len(pkt)} B, {size})")
            return
    print(f"IP proto {ip.proto} {ip.src} -> {ip.dst}")

parser = argparse.ArgumentParser(description="Simple packet sniffer")
parser.add_argument("-c", "--count", type=int, default=100, help="packets to capture (0 = until Ctrl+C)")
parser.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 443"')
parser.add_argument("-w", "--write", help="save capture to a .pcap file")
args = parser.parse_args()

packets = sniff(prn=show, filter=args.filter, count=args.count, store=bool(args.write))
if args.write:
    wrpcap(args.write, packets)