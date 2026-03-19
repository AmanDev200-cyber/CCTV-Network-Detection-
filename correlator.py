# PHASE 4: Advanced Multi-Stage Correlation Engine

import json
from datetime import datetime, timedelta
from collections import defaultdict
import os

# CONFIG
INPUT_FILE = "./Json files/behaviour_alerts.json"
OUTPUT_FILE = "./Json files/attack_chains.json"
TIME_WINDOW = timedelta(minutes=10) # Events within 10 minutes are correlated

def load_enriched_alerts():
    if not os.path.exists(INPUT_FILE):
        print(f"[!] Error: {INPUT_FILE} not found.")
        return []
    with open(INPUT_FILE, "r") as f:
        data = json.load(f)
    for a in data:
        a["start_dt"] = datetime.strptime(a["start_time"], "%Y-%m-%d %H:%M:%S")
    return data

def correlate_events(alerts):
    # Group by IP
    ip_groups = defaultdict(list)
    for a in alerts:
        ip_groups[a["src_ip"]].append(a)

    attack_chains = []

    for ip, events in ip_groups.items():
        # Sort by time
        events.sort(key=lambda x: x["start_dt"])

        # Window-based correlation
        current_chain = [events[0]]
        for i in range(1, len(events)):
            last_event_time = current_chain[-1]["start_dt"]
            current_event_time = events[i]["start_dt"]

            if current_event_time - last_event_time <= TIME_WINDOW:
                current_chain.append(events[i])
            else:
                attack_chains.append(current_chain)
                current_chain = [events[i]]
        
        if current_chain:
            attack_chains.append(current_chain)

    return attack_chains

def build_attack_narratives(chains):
    narratives = []

    for chain in chains:
        src_ip = chain[0]["src_ip"]
        protocols = sorted(list(set(c["protocol"] for c in chain)))
        mitre_ids = sorted(list(set(c["mitre_id"] for c in chain)))
        
        # Determine Attack Stage
        # Recon -> Access -> Action
        has_recon = any("scan" in c["alert_type"] for c in chain)
        has_access = any("brute_force" in c["alert_type"] for c in chain)
        
        attack_stage = "Unknown"
        if has_recon and has_access:
            attack_stage = "Multi-Stage Attack: Reconnaissance + Credential Access"
        elif has_recon:
            attack_stage = "Reconnaissance Phase"
        elif has_access:
            attack_stage = "Exploitation Phase: Credential Access"

        # Calculate Chain Confidence
        # Higher confidence if multi-stage or involving known malicious IPs
        base_conf = sum(c["confidence"] for c in chain) / len(chain)
        complexity_bonus = 0.2 if has_recon and has_access else 0.0
        malicious_bonus = 0.1 if any(c["cti_reputation"] == "malicious" for c in chain) else 0.0
        
        final_confidence = min(base_conf + complexity_bonus + malicious_bonus, 1.0)

        # Build Narrative Story
        steps = [f"{c['start_time']} - {c['attack_name']}" for c in chain]
        
        narrative = {
            "src_ip": src_ip,
            "attack_stage": attack_stage,
            "involved_protocols": protocols,
            "mitre_techniques": mitre_ids,
            "confidence": round(final_confidence, 2),
            "start_time": chain[0]["start_time"],
            "end_time": chain[-1]["end_time"],
            "event_count": len(chain),
            "attack_chain": steps,
            "reasoning_summary": f"Detected a sequence of {len(chain)} related events across {len(protocols)} protocols. {attack_stage} pattern identified."
        }
        narratives.append(narrative)

    return narratives

if __name__ == "__main__":
    print("[*] Loading enriched alerts...")
    enriched_data = load_enriched_alerts()
    
    if not enriched_data:
        print("[!] No alerts found to correlate.")
        exit(0)

    print("[*] Running Correlation Engine...")
    chains = correlate_events(enriched_data)
    
    print("[*] Constructing Attack Narratives...")
    narratives = build_attack_narratives(chains)

    # Save
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(narratives, f, indent=4)

    print(f"\n[+] Successfully correlated {len(narratives)} attack stories.")
    print(f"[+] Saved to {OUTPUT_FILE}")

    if narratives:
        print("\n[*] Sample Attack Story:")
        story = narratives[0]
        print(f"IP: {story['src_ip']}")
        print(f"Stage: {story['attack_stage']}")
        print(f"Confidence: {story['confidence']}")
        print("Sequence:")
        for step in story['attack_chain']:
            print(f"  -> {step}")
