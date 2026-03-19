# Minor Project: Network Attack Detection and Correlation

This project is a multi-phase network security analysis tool designed to detect, enrich, and correlate network-based attacks (specifically focusing on SSH brute force and camera compromises) from PCAP traffic captures.

## Project Overview

The project processes raw network traffic (`.pcap`) files through a pipeline that extracts events, detects suspicious behavior, enriches alerts with behavioral intelligence, and finally correlates related events into "attack chains."

### Main Technologies
- **Python 3.13**: Core programming language.
- **Scapy**: Used for parsing and analyzing PCAP files.
- **JSON**: Used for data interchange between different phases of the pipeline.

## Project Structure

- **`Parsing/parser.py` (Phase 1)**: Extracts TCP/IP events from PCAP files.
- **`detector.py` (Phase 2)**: Analyzes events to detect brute-force and scanning patterns.
- **`behaviour_mapper.py` (Phase 3)**: Enriches alerts with high-level behavioral context (e.g., "Camera Credential Compromise").
- **`correlator.py`**: Correlates enriched alerts into time-windowed attack chains for an IP.
- **`Json files/`**: Contains the intermediate and final JSON outputs from each phase.
- **`PCAP files/`**: Source network traffic captures.
- **`minorProjectenv/`**: Python virtual environment with necessary dependencies (Scapy).

## Pipeline Workflow

1.  **Phase 1: Parsing**
    - Script: `Parsing/parser.py`
    - Input: `PCAP files/final_attack.pcap`
    - Output: `Json files/events.json`
    - *Purpose*: Extracts source/destination IPs, ports, timestamps, and TCP flags from raw traffic.

2.  **Phase 2: Detection**
    - Script: `detector.py`
    - Input: `Json files/events.json`
    - Output: `Json files/alerts.json`
    - *Purpose*: Uses rate-based and flag-based logic to identify suspicious activity (e.g., SSH brute-force if rate > baseline).

3.  **Phase 3: Behaviour Mapping**
    - Script: `behaviour_mapper.py`
    - Input: `Json files/alerts.json`
    - Output: `Json files/behaviour_alerts.json`
    - *Purpose*: Maps technical alerts to high-level attack names (e.g., "Camera Credential Compromise Attempt") and assigns recommended actions.

4.  **Phase 4: Advanced Correlation**
    - Script: `correlator.py`
    - Input: `Json files/behaviour_alerts.json`
    - Output: `Json files/attack_chains.json`
    - *Purpose*: Groups alerts by source IP and time window (5 minutes) to create a cohesive attack story.

## Building and Running

### Prerequisites
- Python 3.x
- Scapy (`pip install scapy`)

### Running the Pipeline
To execute the full analysis, run the scripts in sequence:

```bash
# Activate virtual environment (if needed)
source minorProjectenv/bin/activate

# Phase 1: Parse PCAP
python Parsing/parser.py

# Phase 2: Detect Alerts
python detector.py

# Phase 3: Enrich Alerts
python behaviour_mapper.py

# Phase 4: Correlate Attacks
python correlator.py
```

## Development Conventions

- **Data-Driven**: Each phase relies on the JSON output of the previous phase.
- **Configurable Thresholds**: `detector.py` and `correlator.py` contain tunable parameters like `MIN_ATTEMPTS`, `BASELINE_RATE`, and `TIME_WINDOW`.
- **Modular Design**: Each script is a self-contained unit for a specific step in the SOC analysis pipeline.
