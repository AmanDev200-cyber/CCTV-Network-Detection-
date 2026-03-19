# Explainable Multi-Protocol Security Incident Correlation and Early Warning System for Smart Surveillance Infrastructure using MITRE ATT&CK and Cyber Threat Intelligence

## 🧠 PROJECT OVERVIEW
This project builds an advanced cybersecurity system for detecting, analyzing, and explaining attacks on CCTV and smart surveillance infrastructure. It aims to provide complete attack understanding through detection, behavior analysis, correlation, and explainability.

## 🎯 PROJECT VISION
**Detects → Understands → Correlates → Explains**
Transforms security monitoring into a forensic intelligence system rather than a simple alert generator.

## 🟪 SYSTEM ARCHITECTURE
1. **Layer 1 — Data Collection**: Real attack simulation (Kali, Hydra, Cowrie, tcpdump).
2. **Layer 2 — Parsing**: PCAP to structured JSON events.
3. **Layer 3 — Detection Engine**: Feature-based analysis (Attempt count, rate, duration, inter-arrival time, TCP flags).
4. **Layer 4 — Behaviour Intelligence**: Mapping technical alerts to CCTV-specific attack descriptions.
5. **Layer 5 — Correlation Engine**: Session-based grouping to construct attack chains.

## 🚀 FUTURE WORK (OUR FOCUS)
- **Phase 5 — MITRE ATT&CK Mapping**: Map attacks to standard techniques (e.g., T1110).
- **Phase 6 — CTI Integration**: Enrich data with threat intelligence.
- **Phase 7 — Explainability Engine**: Detailed reasoning for each detection.
- **Phase 8 — Dashboard**: Visualize attack timeline and heatmaps.
- **Multi-Protocol Expansion**: Add Telnet, HTTP, RTSP, and SYN scanning support.
