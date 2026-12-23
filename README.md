# Intrusion Detection System (NIDS)

A Python-based network intrusion detection system that combines rule-based detection with unsupervised machine learning. The project explores how network traffic and authentication logs can be used to identify suspicious activity, and how anomaly detection thresholds can be tuned to reduce false alerts.

**Status:** In active development. Individual detection, data collection and model evaluation components have been developed and tested. End-to-end integration and validation on larger real-world datasets are ongoing.

## Features

- Network packet capture and parsing using PyShark and TShark.
- Traffic aggregation and extraction of features from five-second observation windows.
- Rule-based detectors for port scans, unusual traffic spikes and repeated failed login attempts.
- Monitoring of Linux authentication events.
- Unsupervised anomaly detection using Scikit-learn's Isolation Forest.
- Synthetic training data generation and CSV export.
- Collection of real network traffic for future model training and validation.
- Model persistence, evaluation and threshold calibration.

## Architecture

The following diagram illustrates the intended detection workflow and the relationship between the project's components. Integration of the complete workflow is still in progress.

```mermaid
flowchart TD
    A[Network packets] --> B[Packet capture and parsing]
    C[Linux authentication logs] --> D[Authentication log monitoring]
    B --> E[Traffic statistics and feature extraction]
    D --> E
    B --> F[Rule-based detectors]
    D --> F
    E --> G[Isolation Forest]
    F --> H[Detection results]
    G --> H
    E --> I[CSV data collection]
    I --> J[Model training and evaluation]
    J --> G
```

## Feature extraction

The machine learning component uses ten features extracted from network traffic and authentication events.

| Feature | Description |
| --- | --- |
| `packets_per_second` | Packet rate |
| `bytes_per_second` | Traffic volume per second |
| `tcp_count` | Number of TCP packets |
| `udp_count` | Number of UDP packets |
| `syn_count` | Number of TCP SYN packets |
| `unique_source_ips` | Number of distinct source IP addresses |
| `unique_destination_ips` | Number of distinct destination IP addresses |
| `unique_destination_ports` | Number of distinct destination ports |
| `average_packet_size` | Average packet size in bytes |
| `failed_logins` | Number of failed authentication events |

Each sample also contains the start and end timestamps of its observation window.

## Machine learning and evaluation

The initial Isolation Forest model was trained using 300 synthetic samples and 100 estimators. Training, prediction, model persistence and evaluation were tested separately.

Threshold calibration was performed to explore the trade-off between false positives and anomaly detection sensitivity. The table below summarizes an evaluation on a synthetic test dataset containing 300 normal and 150 anomalous samples.

| Metric | Baseline | Calibrated threshold |
| --- | ---: | ---: |
| True negatives | 213 | 288 |
| False positives | 87 | 12 |
| False negatives | 35 | 71 |
| True positives | 115 | 79 |
| False positive rate | 29% | 4% |
| Anomaly recall | 76.7% | 52.7% |

The calibrated threshold reduced the false positive rate from 29% to 4%, but also reduced anomaly recall. This demonstrates why threshold selection requires balancing alert volume against missed incidents, rather than optimizing a single metric in isolation.

Detection results by anomaly type:

| Synthetic anomaly | Baseline | Calibrated |
| --- | ---: | ---: |
| Traffic spike | 50/50 | 50/50 |
| Failed logins | 50/50 | 22/50 |
| Unusual destination ports | 15/50 | 7/50 |

These figures are experimental results obtained on synthetic data. They are **not production detection rates** and should not be interpreted as evidence that the IDS can reliably detect real-world attacks. Validation on independent real traffic is a work in progress.

## Real traffic collection

The data collection pipeline was smoke-tested on Fedora using Wi-Fi interfaces on separate Linux systems. One desktop test produced 75 five-second feature samples (approximately 6 minutes and 15 seconds of observations), including 86 TCP SYN packets in total. The observed traffic varied between 0 and 179.4 packets per second, and no failed logins were recorded during that test.

These smoke tests confirm that real traffic can be captured and represented as feature samples. They do not establish model accuracy or the quality of a long-term baseline.

## Repository structure

```text
IntrusionDetectionSystem/
├── authenticationlogmonitor/   # Linux authentication log monitoring
├── capture/                    # Packet capture and parsing
├── detectors/                  # Rule-based detection components
├── engine/                     # Detection orchestration components
├── alerts/                     # Alert-related components
├── ml/                         # Feature extraction, training and ML model
│   ├── artifacts/              # Trained model artifacts
│   └── data/                   # Training and collected feature data
├── models/                     # Network events, alerts and sample models
├── stats/                      # Traffic statistics and observation windows
├── testingDetectors/           # Detection and anomaly evaluation scripts
└── collect_training_data.py    # Real traffic collection entry point
```

## Getting started

The project is being developed and tested on Linux (Fedora).

### Requirements

- Python 3 and a virtual environment.
- PyShark and TShark for packet capture.
- NumPy and Scikit-learn for the machine learning components.
- Joblib for model persistence.
- Permission to capture packets on a selected network interface.

The dependency list above describes the main technologies used. A pinned dependency specification and a full reproducible installation guide are planned.

### Collecting traffic samples

Identify your network interface:

```bash
ip -br link
```

With the project's Python environment activated, use the data collection script. Replace the interface name with one available on your system:

```bash
python3 collect_training_data.py --interface=wlp0s20f3
```

On Linux, packet capture may require appropriate capture permissions. Run the collector only on networks and systems you are authorized to monitor.

The integrated runtime and complete training workflow are still under development. The current repository includes component-level evaluation and data collection tools.

## Roadmap

- [x] Packet capture and parsing.
- [x] Rule-based network and authentication detectors.
- [x] Feature extraction and synthetic training data generation.
- [x] Isolation Forest model training, persistence and evaluation.
- [x] Initial threshold calibration.
- [x] Real traffic collection smoke tests.
- [ ] Collect a larger and more representative normal-traffic dataset.
- [ ] Separate training, validation and test datasets and evaluate on unseen traffic.
- [ ] Improve detection of port-scan-like anomalies and failed login patterns.
- [ ] Complete end-to-end integration and alert output.
- [ ] Document reproducible installation and evaluation commands.

## Project goals

This is a personal cybersecurity and software engineering project focused on defensive security, network monitoring, log analysis, detection engineering and practical machine learning. Its purpose is educational and experimental; it is not intended to replace a production IDS.

## Author

**Kacper Kolodziejek** — Cryptology and Cybersecurity student at the Military University of Technology (WAT), Warsaw.

[GitHub](https://github.com/Kaperf) · [LinkedIn](https://www.linkedin.com/in/kacper-kolodziejek-067558456)
