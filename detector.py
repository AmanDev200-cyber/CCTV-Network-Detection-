# PHASE 2: Enhanced Detection Engine (Feature-Based)

import json
from datetime import datetime
from collections import defaultdict
import os

# ===============================
# CONFIG (Tuning Parameters)
# ===============================
MIN_ATTEMPTS = 10
SCAN_THRESHOLD = 0.7   # If 70% of traffic is SYN, it's a scan
BASELINE_RATE = 0.05   # Normal expected rate (events per second)
RATE_MULTIPLIER = 5    # Rate must be 5x baseline for alert

INPUT_FILE = "./Json files/events.json"
OUTPUT_FILE = "./Json files/alerts.json"

# ===============================
# UTILS
# ===============================
def load_events():
    if not os.path.exists(INPUT_FILE):
        print(f"[!] Error: {INPUT_FILE} not found. Run parser.py first.")
        return []
    with open(INPUT_FILE, "r") as f:
        events = json.load(f)
    for e in events:
        e["timestamp"] = datetime.strptime(e["timestamp"], "%Y-%m-%d %H:%M:%S")
    return events

# ===============================
# DETECTION LOGIC
# ===============================
def detect_alerts(events):
    # Group by (src_ip, protocol)
    ip_proto_groups = defaultdict(list)
    for e in events:
        ip_proto_groups[(e["src_ip"], e["protocol"])].append(e)

    alerts = []

    for (ip, protocol), evts in ip_proto_groups.items():
        evts.sort(key=lambda x: x["timestamp"])
        
        attempts = len(evts)
        if attempts < MIN_ATTEMPTS:
            continue

        # Feature 1: Time Duration & Rate
        duration = (evts[-1]["timestamp"] - evts[0]["timestamp"]).total_seconds()
        duration = max(duration, 1) # Avoid division by zero
        rate = attempts / duration

        # Feature 2: TCP Flags (SYN Analysis)
        syn_count = sum(1 for e in evts if "S" in e.get("tcp_flags", ""))
        syn_ratio = syn_count / attempts

        # Feature 3: Destination Diversification (How many unique ports?)
        unique_ports = len(set(e["dst_port"] for e in evts))

        # ===============================
        # CLASSIFICATION LOGIC
        # ===============================
        alert_type = None
        
        # Logic A: Brute Force (High rate, high attempts, targeted port)
        if rate > (BASELINE_RATE * RATE_MULTIPLIER) and unique_ports <= 2:
            alert_type = f"{protocol.lower()}_brute_force"
        
        # Logic B: Scanning (High SYN count, high diversification)
        elif syn_ratio > SCAN_THRESHOLD:
            alert_type = "network_syn_scan"

        if not alert_type:
            continue

        # ===============================
        # CONFIDENCE & SEVERITY SCORING
        # ===============================
        # Confidence logic: More attempts + higher rate + flag signature = higher confidence
        base_score = (attempts * 0.2) + (rate * 30) + (syn_ratio * 40)
        confidence = min(base_score / 100, 1.0)

        if confidence > 0.8:
            severity = "high"
        elif confidence > 0.5:
            severity = "medium"
        else:
            severity = "low"

        # Create Alert
        alert = {
            "src_ip": ip,
            "alert_type": alert_type,
            "protocol": protocol,
            "attempts": attempts,
            "duration_sec": round(duration, 2),
            "rate_per_sec": round(rate, 4),
            "syn_ratio": round(syn_ratio, 2),
            "unique_dst_ports": unique_ports,
            "confidence": round(confidence, 2),
            "severity": severity,
            "start_time": evts[0]["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": evts[-1]["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
            "tags": [protocol.lower(), alert_type.split("_")[-1], "network"]
        }
        alerts.append(alert)

    return alerts

if __name__ == "__main__":
    print("[*] Loading events...")
    data = load_events()
    
    print("[*] Running detection engine...")
    detected_alerts = detect_alerts(data)

    # Save alerts
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(detected_alerts, f, indent=4)

    print(f"\n[+] Detected {len(detected_alerts)} alerts.")
    print(f"[+] Saved to {OUTPUT_FILE}")
    
    if detected_alerts:
        print("\n[*] Sample Alert:")
        print(json.dumps(detected_alerts[0], indent=2))
