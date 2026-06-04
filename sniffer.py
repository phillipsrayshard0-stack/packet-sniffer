from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
from colorama import Fore, init
import sys 

init(autoreset=True)

packet_count = 0
tcp_count = 0
udp_count = 0
icmp_count = 0 

def process_packet(packet):
    global packet_count, tcp_count, udp_count, icmp_count
    
    if IP in packet:
        packet_count += 1
        src = packet[IP].src
        dst = packet[IP].dst
        size = len(packet)
        timestamp = datetime.now().strftime("%H:%M:%S")
        
    if TCP in packet:
        protocol = "TCP"
        color = Fore.GREEN
        tcp_count += 1
    elif UDP in packet:
        protocol = "UDP"
        color = Fore.CYAN
        udp_count += 1
    elif ICMP in packet:
        protocol = "ICMP"
        color = Fore.YELLOW
        icmp_count += 1
    else:
        protocol = "OTHER"
        color = Fore.WHITE
    
        line = f"[{timestamp}] #{packet_count} {protocol} | {src} --> {dst} | Size: {size} bytes"
        print(f"{color}{line}")
        sys.stdout.flush()
    
    #Save to log file  
    with open("packets.log", "a") as f:
        f.write(line + "\n")
    
    print(f"{Fore.CYAN}Packet Sniffer Started... Press CTRL+C to stop\n") 
    sys.stdout.flush()

    try:
        sniff(iface="en0", prn=process_packet, store=False, filter="ip")
