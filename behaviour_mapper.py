# PHASE 3, 5, 6, & 7: Intelligence & Explainability Engine

import json
import os

# CONFIG
INPUT_FILE = "./Json files/alerts.json"
OUTPUT_FILE = "./Json files/behaviour_alerts.json"

# ===============================
# CTI KNOWLEDGE BASE (Phase 6: Simulated)
# ===============================
THREAT_INTEL = {
    "192.168.1.15": {"reputation": "malicious", "actor": "Botnet_Node_X", "last_seen": "2026-03-18"},
    "45.141.215.10": {"reputation": "malicious", "actor": "Mirai_Variant_04", "last_seen": "2026-03-19"},
    "185.156.177.21": {"reputation": "suspicious", "actor": "SSH_Scanner_Aggregated", "last_seen": "2026-03-15"}
}

# ===============================
# BEHAVIOUR & MITRE KNOWLEDGE BASE (Phase 3 & 5)
# ===============================
BEHAVIOUR_MAP = {
    "ssh_brute_force": {
        "attack_name": "Camera Credential Compromise Attempt (SSH)",
        "category": "Credential Access",
        "impact": "Possible device takeover; can lead to unauthorized camera control.",
        "recommended_action": "Block source IP; Enforce multi-factor authentication; Audit SSH keys.",
        "mitre_id": "T1110.001",
        "mitre_technique": "Brute Force: Password Guessing"
    },
    "telnet_brute_force": {
        "attack_name": "Legacy Device Compromise Attempt (Telnet)",
        "category": "Credential Access",
        "impact": "Critical risk; Telnet is unencrypted. Attacker can capture plaintext credentials.",
        "recommended_action": "Disable Telnet; Force transition to SSH/HTTPS.",
        "mitre_id": "T1110",
        "mitre_technique": "Brute Force"
    },
    "http_brute_force": {
        "attack_name": "Camera Web Portal Brute Force",
        "category": "Credential Access",
        "impact": "Unauthorized access to live camera feed and administrative settings.",
        "recommended_action": "Implement IP rate limiting; Enable CAPTCHA; Review web access logs.",
        "mitre_id": "T1110",
        "mitre_technique": "Brute Force"
    },
    "network_syn_scan": {
        "attack_name": "CCTV Infrastructure Reconnaissance",
        "category": "Discovery",
        "impact": "Attacker is mapping open ports and identifying camera models for exploitation.",
        "recommended_action": "Monitor for subsequent exploit attempts; Implement port knocking or IP whitelisting.",
        "mitre_id": "T1595.001",
        "mitre_technique": "Active Scanning: IP Addresses"
    }
}

def enrich_alerts(alerts):
    enriched = []

    for alert in alerts:
        alert_type = alert["alert_type"]
        src_ip = alert["src_ip"]
        
        # Get Intelligence Context (Phase 3 & 5)
        intel = BEHAVIOUR_MAP.get(alert_type, {
            "attack_name": "Unknown Security Incident",
            "category": "Uncategorized",
            "impact": "Unknown impact.",
            "recommended_action": "Analyze raw logs for details.",
            "mitre_id": "Unknown",
            "mitre_technique": "Unknown"
        })

        # CTI Check (Phase 6)
        cti_data = THREAT_INTEL.get(src_ip, {"reputation": "clean", "actor": "none"})
        
        # Merge Information
        a = alert.copy()
        a.update(intel)
        a["cti_reputation"] = cti_data["reputation"]
        a["cti_actor"] = cti_data["actor"]

        # Adjust Severity based on CTI
        if cti_data["reputation"] == "malicious":
            a["severity"] = "critical"
            a["confidence"] = min(a["confidence"] + 0.2, 1.0)
        
        # Explainability Engine (Phase 7)
        # We generate a structured reason that explains the "What", "How", and "Why"
        reason = (
            f"The system detected {alert['attempts']} requests from {src_ip} in {alert['duration_sec']}s. "
            f"The high frequency ({alert['rate_per_sec']} req/sec) and TCP signature (SYN ratio: {alert['syn_ratio']}) "
            f"align with the '{intel['mitre_technique']}' technique ({intel['mitre_id']}). "
        )
        
        if cti_data["reputation"] != "clean":
            reason += f"CRITICAL: This IP is a known '{cti_data['actor']}' with a reputation of '{cti_data['reputation']}'."
        else:
            reason += "This is a new source IP with no previous threat reputation."

        a["reasoning"] = reason
        enriched.append(a)

    return enriched

if __name__ == "__main__":
    if not os.path.exists(INPUT_FILE):
        print(f"[!] Error: {INPUT_FILE} not found.")
        exit(1)

    with open(INPUT_FILE, "r") as f:
        raw_alerts = json.load(f)

    print("[*] Enriching alerts with Intelligence & MITRE Mapping...")
    final_alerts = enrich_alerts(raw_alerts)

    # Save
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(final_alerts, f, indent=4)

    print(f"\n[+] Successfully mapped {len(final_alerts)} enriched alerts.")
    print(f"[+] Saved to {OUTPUT_FILE}")

    if final_alerts:
        print("\n[*] Intelligence Example (Explainability):")
        print(f"Attack: {final_alerts[0]['attack_name']}")
        print(f"MITRE: {final_alerts[0]['mitre_id']} - {final_alerts[0]['mitre_technique']}")
        print(f"Reasoning: {final_alerts[0]['reasoning']}")
