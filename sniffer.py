import argparse
from scapy.all import sniff, wrpcap, IP, TCP, UDP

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



parser = argparse.ArgumentParser(description="Simple packet sniffer")
parser.add_argument("-c", "--count", type=int, default=100, help="packets to capture (0 = until Ctrl+C)")
parser.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 443"')
parser.add_argument("-w", "--write", help="save capture to a .pcap file")
args = parser.parse_args()

packets = sniff(prn=show, filter=args.filter, count=args.count, store=bool(args.write))
if args.write:
    wrpcap(args.write, packets)