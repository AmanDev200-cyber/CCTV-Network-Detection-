# PHASE 1: Multi-Protocol Parser

from scapy.all import rdpcap
from scapy.layers.inet import IP, TCP
import json
from datetime import datetime
import os

# CONFIG
PCAP_FILE = "./PCAP files/final_attack.pcap"
OUTPUT_FILE = "./Json files/events.json"

# PROTOCOL MAPPING
PORT_MAP = {
    22: "SSH",
    2222: "SSH",
    23: "TELNET",
    80: "HTTP",
    8080: "HTTP",
    554: "RTSP"
}

def parse_pcap(pcap_path):
    print(f"[*] Parsing {pcap_path}...")
    
    if not os.path.exists(pcap_path):
        print(f"[!] Error: PCAP file {pcap_path} not found.")
        return []

    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        print(f"[!] Error reading PCAP: {e}")
        return []

    events = []

    for pkt in packets:
        # Only process IP packets with TCP
        if IP in pkt and TCP in pkt:
            dst_port = pkt[TCP].dport
            src_port = pkt[TCP].sport
            
            # Check if port is in our monitored list (Destination or Source)
            protocol = "UNKNOWN"
            if dst_port in PORT_MAP:
                protocol = PORT_MAP[dst_port]
            elif src_port in PORT_MAP:
                protocol = PORT_MAP[src_port]
            else:
                continue # Skip unmonitored traffic for now to keep JSON clean

            event = {
                "timestamp": datetime.fromtimestamp(float(pkt.time)).strftime('%Y-%m-%d %H:%M:%S'),
                "src_ip": pkt[IP].src,
                "dst_ip": pkt[IP].dst,
                "protocol": protocol,
                "src_port": src_port,
                "dst_port": dst_port,
                "tcp_flags": str(pkt[TCP].flags),
                "event_type": "network_flow"
            }
            events.append(event)

    return events

if __name__ == "__main__":
    extracted_events = parse_pcap(PCAP_FILE)
    
    # Save to JSON
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(extracted_events, f, indent=4)

    print(f"\n[+] Successfully extracted {len(extracted_events)} events.")
    print(f"[+] Saved to {OUTPUT_FILE}")
    
    if extracted_events:
        print("\n[*] Sample Event:")
        print(json.dumps(extracted_events[0], indent=2))
