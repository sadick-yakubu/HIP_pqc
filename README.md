# Hybrid Integrity Protocol (HIP) for Post-Quantum Secure Healthcare IoT

This repository contains the source code, simulation engine, formal verification models, and dataset assets for the **Hybrid Integrity Protocol (HIP)**. HIP is designed to provide post-quantum secure, resource-efficient data integrity and non-repudiation for Remote Patient Monitoring (RPM) applications using resource-constrained wearable sensors.

HIP is modelled on the Nordic **nRF52840** micro-controller platform (ARM Cortex-M4, 64 MHz, 3.0V supply, 12 mA active current, 2,160 J battery capacity).

---

## 1. Protocol Overview

HIP resolves the fundamental trade-off between post-quantum security requirements and wearable battery limitations in smart health systems. It implements a **two-tier cryptographic architecture**:

1. **Tier 1 (Per-Packet Hash Chain)**: An energy-efficient HMAC-SHA256 hash chain binds physiological packets continuously, providing packet integrity and order verification at negligible cost.
2. **Tier 2 (Periodic Post-Quantum Signatures)**: Periodic **ML-DSA-65** signature anchors sign the hash chain endpoint, providing quantum-resistant non-repudiation.
3. **CRD-Aware Scheduling**: Dynamically schedules ML-DSA anchors using Clinical Response Deadlines (CRD) to maximize batch sizes and battery savings without violating medical latency bounds.
4. **Packet Loss Recovery**: Utilizes a circular hash buffer ($B=50$) on the client to transmit recovery proofs, preventing full post-quantum signature resets on lossy BLE channels.

---

## 2. Directory Structure

```
├── code/
│   ├── hip_simulation.py      # Discrete-event simulation (SimPy) with Dual-Mode support
│   └── hip_proverif.pv        # Formal security verification model in ProVerif
├── data/
│   ├── energy_comparison.csv            # Legacy simulation energy outputs (matching thesis)
│   ├── energy_comparison_realistic.csv  # Corrected physical node energy outputs (client-only)
│   ├── monitoring_scenarios.csv         # Simulation results across clinical use cases (legacy)
│   ├── monitoring_scenarios_realistic.csv # Simulation results across clinical use cases (realistic)
│   ├── latency_crd.csv                  # Latency and CRD compliance benchmarks
│   └── signature_overhead.csv           # Computational overhead of signature schemes on Cortex-M4
├── graphs/
│   ├── generate_all_charts.py  # Python script to regenerate publication charts
│   └── *.png                   # 6 generated thesis figures (energy, compliance, recovery, sensitivity)
├── README.md
└── .gitignore
```

---

## 3. Installation & Prerequisites

To run the simulation and chart generator, you need Python 3.8+ with the following libraries:

```bash
pip install simpy numpy matplotlib
```

To run the formal verification model, you need **ProVerif** (v2.00+) installed and added to your system path. ProVerif can be downloaded from [Inria ProVerif](https://proverif.inria.fr/).

---

## 4. Running the Code

### 4.1 Running the Simulation (`code/hip_simulation.py`)
The simulation supports a **Dual-Mode System** to allow both exact thesis reproduction and realistic hardware testing.

* **Thesis Mode (Default)**:
  Runs the simulation using the legacy parameters and formulas that reproduce the tables and charts printed in the written thesis.
  ```bash
  python code/hip_simulation.py --mode thesis --trials 30 --duration 86400
  ```

* **Realistic Mode**:
  Runs the simulation with corrected nRF52840 clock-cycle energy (0.5625 nJ/cycle), client-only battery drain models, and accurate signature retransmissions.
  ```bash
  python code/hip_simulation.py --mode realistic --trials 30 --duration 86400
  ```

### 4.2 Regenerating the Charts (`graphs/generate_all_charts.py`)
To regenerate all 6 publication-ready figures representing energy comparisons, latency, recovery curves, and sensitivity analysis:
```bash
python graphs/generate_all_charts.py
```
This script runs in the Morandimuted academic color palette and calibrates battery impact against the actual 2,160 Joules wearable battery limit.

### 4.3 Running Formal Verification (`code/hip_proverif.pv`)
Validate session key secrecy, injective correspondence (non-repudiation), and packet integrity:
```bash
proverif code/hip_proverif.pv
```

---

## 5. Summary Evaluation Results

For a **250 Hz ECG monitoring session over 24 hours** (5% channel packet loss):

| Mode & Metric | Naive PQC (ML-DSA-65) | HIP (ML-DSA-65) | HIP (ML-DSA-44) | Classical ECDSA | LiteQSign |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Thesis Mode (Total Energy)** | **699.4 J** | **39.6 J** | 37.5 J | 35.9 J | 8.3 J |
| **Thesis Mode (Battery %)** | 32.4% | 1.8% | 1.7% | 1.7% | 0.4% |
| **Realistic Mode (Total Energy)** | **13,936.1 J** | **17.8 J** | 16.8 J | 16.3 J | 5.5 J |
| **Realistic Mode (Battery %)** | 645.2% (Depleted) | 0.8% | 0.8% | 0.8% | 0.3% |
| **Energy Reduction vs. Naive** | *Baseline* | **99.9%** | 99.9% | 99.9% | 100.0% |

---

## 6. License

This project is licensed under the MIT License.
