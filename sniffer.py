from scapy.all import*
from datetime import datetime
import argparse



def process_packet(packet):
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst

        print(f"[IP] {src} --> {dst}")

        log = f"{datetime.now()} - {src} --> {dst}\n"
        
        with open("logs.txt", "a") as f:
            f.write(log)





        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            print(f"[DNS] Query: {packet[DNSQR].qname}")

        if packet.haslayer(TCP):
            if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                print("[HTTP] HTTP Traffic Detected")


        

sniff(prn=process_packet, store=False)


parser = argparse.ArgumentParser()
parser.add_argument("-i", "--interface", help="Network Interface")
args = parser.parse_args()

sniff(iface=args.interface, prn=process_packet, store=False)
