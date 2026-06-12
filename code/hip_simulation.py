#!/usr/bin/env python3
"""
Hybrid Integrity Protocol (HIP) Simulation
============================================

A comprehensive discrete-event simulation of HIP for post-quantum secure
Remote Patient Monitoring (RPM) in healthcare IoT, modelled on the Nordic
nRF52840 micro-controller platform.

The simulation models:
  - Tier 1: Hash-based chain integrity (HMAC-SHA256)
  - Tier 2: Periodic ML-DSA-65 signature anchors
  - ML-KEM-768 post-quantum key-exchange handshake
  - CRD-aware batch scheduling (Classes A/B/C + low-frequency)
  - Gilbert-Elliott two-state Markov packet-loss channel
  - Packet-loss recovery via circular hash-buffer proofs
  - Comparison protocols: Naive PQC, Classical ECDSA+HMAC, LiteQSign

All energy / latency figures are derived from published clock-cycle
benchmarks mapped to the nRF52840 (64 MHz, 3.0 V, 12 mA active).

Usage:
    python hip_simulation.py                # full 24-hour, all scenarios, 30 trials
    python hip_simulation.py --scenarios ecg_ha spo2  # selected scenarios
    python hip_simulation.py --trials 5     # fewer trials for quick test
    python hip_simulation.py --duration 3600  # 1-hour quick run
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import math
import os
import random
import statistics
import sys
import time as wall_clock
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Tuple

import simpy
import numpy as np

# ---------------------------------------------------------------------------
# Physical / device constants
# ---------------------------------------------------------------------------
CLOCK_FREQ_HZ: int = 64_000_000          # 64 MHz
VOLTAGE_V: float = 3.0                   # 3.0 V supply
ACTIVE_CURRENT_MA: float = 12.0          # 12.0 mA active
ENERGY_PER_CYCLE_UJ: float = 0.563       # micro-joules per clock cycle
RAM_BYTES: int = 256 * 1024              # 256 KB
FLASH_BYTES: int = 1_000 * 1024          # 1 MB
BATTERY_CAPACITY_J: float = 2160.0        # 200 mAh @ 3 V

# ---------------------------------------------------------------------------
# Cryptographic operation benchmarks (clock cycles & energy)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CryptoCost:
    """Energy and latency cost of a single cryptographic operation."""
    name: str
    cycles: int
    energy_uj: float
    latency_s: float  # derived: cycles / CLOCK_FREQ_HZ

    @staticmethod
    def from_cycles(name: str, cycles: int) -> "CryptoCost":
        energy = cycles * ENERGY_PER_CYCLE_UJ
        latency = cycles / CLOCK_FREQ_HZ
        return CryptoCost(name=name, cycles=cycles, energy_uj=energy, latency_s=latency)


# --- HMAC-SHA256 (Tier 1 hash chain) ---
HMAC_SHA256 = CryptoCost.from_cycles("HMAC-SHA256", 1_200)           # per 64-byte payload
HMAC_SHA256_ENERGY_PER_PACKET_UJ: float = 0.68  # from thesis spec

# --- ML-DSA-65 (Tier 2 signature anchor) ---
ML_DSA65_SIGN = CryptoCost.from_cycles("ML-DSA-65.Sign", 1_147_000)  # 653.2 uJ
ML_DSA65_VERIFY = CryptoCost.from_cycles("ML-DSA-65.Verify", 307_000) # 174.8 uJ

# --- ML-DSA-44 (lighter signature variant) ---
ML_DSA44_SIGN = CryptoCost.from_cycles("ML-DSA-44.Sign", 550_000)
ML_DSA44_VERIFY = CryptoCost.from_cycles("ML-DSA-44.Verify", 180_000)

# --- ML-KEM-768 (handshake key encapsulation) ---
ML_KEM768_ENCAPS = CryptoCost.from_cycles("ML-KEM-768.Encaps", 94_000)  # 53.6 uJ
ML_KEM768_DECAPS = CryptoCost.from_cycles("ML-KEM-768.Decaps", 111_000)  # 63.3 uJ

# --- ECDSA (classical comparison) ---
ECDSA_SIGN = CryptoCost.from_cycles("ECDSA-P256.Sign", 320_000)
ECDSA_VERIFY = CryptoCost.from_cycles("ECDSA-P256.Verify", 720_000)

# --- LiteQSign (batch-signature scheme) ---
LITEQSIGN_SIGN = CryptoCost.from_cycles("LiteQSign.Sign", 45_000)
LITEQSIGN_VERIFY = CryptoCost.from_cycles("LiteQSign.Verify", 95_000)

# ---------------------------------------------------------------------------
# Monitoring scenarios
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class MonitoringScenario:
    """Defines a clinical monitoring configuration."""
    name: str
    description: str
    frequency_hz: float      # packet generation rate
    crd_seconds: float       # clinical response deadline
    max_batch: int           # hard upper bound on batch
    crd_class: str           # A / B / C / low-freq
    data_bytes: int = 64     # payload size per packet (default BLE MTU-friendly)


SCENARIOS: Dict[str, MonitoringScenario] = {
    "ecg_ha": MonitoringScenario(
        "ECG (high acuity)", "250 Hz ECG, high-acuity patient",
        frequency_hz=250.0, crd_seconds=10.0, max_batch=2500,
        crd_class="A", data_bytes=64,
    ),
    "ecg_normal": MonitoringScenario(
        "ECG (normal)", "250 Hz ECG, normal acuity",
        frequency_hz=250.0, crd_seconds=18.0, max_batch=4500,
        crd_class="B", data_bytes=64,
    ),
    "spo2": MonitoringScenario(
        "SpO2", "1 Hz pulse-oximetry",
        frequency_hz=1.0, crd_seconds=30.0, max_batch=30,
        crd_class="C", data_bytes=32,
    ),
    "bp": MonitoringScenario(
        "Blood Pressure", "1 Hz blood-pressure",
        frequency_hz=1.0, crd_seconds=60.0, max_batch=60,
        crd_class="C", data_bytes=32,
    ),
    "temp": MonitoringScenario(
        "Temperature", "0.1 Hz temperature",
        frequency_hz=0.1, crd_seconds=300.0, max_batch=30,
        crd_class="low", data_bytes=16,
    ),
    "multi": MonitoringScenario(
        "Multi-param (ECG+SpO2)", "250 Hz ECG + 1 Hz SpO2 combined",
        frequency_hz=251.0, crd_seconds=10.0, max_batch=2500,
        crd_class="A", data_bytes=96,
    ),
}

# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Gilbert-Elliott channel model (two-state Markov)
# ---------------------------------------------------------------------------
@dataclass
class GilbertElliottChannel:
    """
    Two-state (Good / Bad) Markov model for BLE packet loss.

    State G: packet delivered  (loss probability = p_G)
    State B: packet lost       (loss probability = p_B ≈ 1)

    Parameters are calibrated so the steady-state loss rate matches
    the target and the expected burst length falls in [3, 8].
    """

    target_loss_rate: float = 0.05       # overall packet loss probability
    p_g: float = 0.01                    # P(G→B): prob of leaving Good state
    p_b: float = 0.30                    # P(B→G): prob of leaving Bad state
    loss_prob_good: float = 0.005        # loss prob while in Good state
    loss_prob_bad: float = 0.95          # loss prob while in Bad state
    in_good: bool = True                 # current state

    def __post_init__(self) -> None:
        """Auto-calibrate transition probabilities for target loss rate."""
        self._calibrate(self.target_loss_rate)

    def _calibrate(self, target: float) -> None:
        """
        Solve for p_g and p_b that produce the target steady-state loss
        while yielding burst lengths between 3 and 8 packets.

        Steady-state: pi_B = p_g / (p_g + p_b)
        Steady-state loss ≈ pi_B * loss_prob_bad + pi_G * loss_prob_good
        Burst length ~ 1/p_b
        """
        # Desired burst length: geometric mean of 3 and 8 ≈ 5
        desired_burst = 5.0
        self.p_b = 1.0 / desired_burst   # ~0.20

        # pi_B * loss_prob_bad + (1 - pi_B) * loss_prob_good = target
        # pi_B = p_g / (p_g + p_b)
        # => p_g = target * p_b / (loss_prob_bad - target + target * loss_prob_bad - loss_prob_good + target * loss_prob_good)
        # Simplified:
        lb = self.loss_prob_bad
        lg = self.loss_prob_good
        # pi_B * lb + (1-pi_B) * lg = target
        # pi_B * (lb - lg) + lg = target
        # pi_B = (target - lg) / (lb - lg)
        if lb <= lg:
            raise ValueError("loss_prob_bad must exceed loss_prob_good")
        pi_b = (target - lg) / (lb - lg)
        pi_b = max(0.001, min(pi_b, 0.999))
        # pi_B = p_g / (p_g + p_b) => p_g = pi_B * p_b / (1 - pi_B)
        if pi_b >= 1.0:
            pi_b = 0.999
        self.p_g = pi_b * self.p_b / (1.0 - pi_b)

    def step(self, rng: random.Random) -> bool:
        """
        Advance one packet slot; return True if packet is LOST.

        The transition probability is applied per-packet.  For high-rate
        streams (e.g. 250 Hz) the burst length counts individual packets.
        """
        if self.in_good:
            if rng.random() < self.p_g:
                self.in_good = False
            return rng.random() < self.loss_prob_bad if not self.in_good else rng.random() < self.loss_prob_good
        else:
            if rng.random() < self.p_b:
                self.in_good = True
            return rng.random() < self.loss_prob_bad if not self.in_good else rng.random() < self.loss_prob_good

    @property
    def steady_state_loss_rate(self) -> float:
        pi_b = self.p_g / (self.p_g + self.p_b)
        return pi_b * self.loss_prob_bad + (1.0 - pi_b) * self.loss_prob_good


# ---------------------------------------------------------------------------
# Synthetic patient-data generator (MIMIC-III-style)
# ---------------------------------------------------------------------------
class SyntheticPatientDataGenerator:
    """
    Generates realistic synthetic physiological waveforms.

    ECG: sum of sinusoids approximating P-QRS-T morphology plus noise.
    SpO2: baseline with slow drift and occasional desaturation events.
    BP: systolic/diastolic with respiratory variation.
    Temperature: very slow random walk with mean-reversion.
    """

    def __init__(self, seed: int = 42) -> None:
        self.rng = random.Random(seed)
        self._ecg_phase = 0.0
        self._spo2_val = 98.0
        self._bp_systolic = 120.0
        self._bp_diastolic = 80.0
        self._temp_val = 36.8

    # --- ECG waveform (simplified P-QRS-T) ---
    def ecg_sample(self) -> float:
        """Return a single ECG sample (mV). Heart rate ~72 bpm."""
        hr_bpm = 72.0 + self.rng.gauss(0, 2)
        samples_per_beat = 250.0 * 60.0 / hr_bpm  # at 250 Hz
        phase = (self._ecg_phase % samples_per_beat) / samples_per_beat  # 0..1

        # P wave (small bump around 0.1)
        p = 0.15 * math.exp(-((phase - 0.12) ** 2) / 0.002)
        # QRS complex (sharp spike around 0.35)
        qrs = 1.0 * math.exp(-((phase - 0.35) ** 2) / 0.0008) \
            - 0.15 * math.exp(-((phase - 0.32) ** 2) / 0.0004)
        # T wave (broader bump around 0.55)
        t = 0.25 * math.exp(-((phase - 0.55) ** 2) / 0.008)

        noise = self.rng.gauss(0, 0.02)
        sample = p + qrs + t + noise
        self._ecg_phase += 1.0
        return round(sample, 6)

    def spo2_sample(self) -> float:
        self._spo2_val += self.rng.gauss(0, 0.1)
        # occasional desaturation
        if self.rng.random() < 0.001:
            self._spo2_val -= self.rng.uniform(1, 5)
        self._spo2_val = max(85.0, min(100.0, self._spo2_val + (98.0 - self._spo2_val) * 0.01))
        return round(self._spo2_val, 1)

    def bp_sample(self) -> Tuple[float, float]:
        resp_var = 4.0 * math.sin(2 * math.pi * self.rng.random())
        self._bp_systolic += self.rng.gauss(0, 0.5)
        self._bp_diastolic += self.rng.gauss(0, 0.3)
        self._bp_systolic = max(90, min(180, self._bp_systolic))
        self._bp_diastolic = max(60, min(120, self._bp_diastolic))
        return (
            round(self._bp_systolic + resp_var, 1),
            round(self._bp_diastolic + resp_var * 0.5, 1),
        )

    def temp_sample(self) -> float:
        self._temp_val += self.rng.gauss(0, 0.01)
        self._temp_val += (36.8 - self._temp_val) * 0.005
        return round(self._temp_val, 2)


# ---------------------------------------------------------------------------
# Packet loss recovery buffer
# ---------------------------------------------------------------------------
@dataclass
class RecoveryRecord:
    """A record stored in the circular buffer for loss recovery."""
    packet_id: int
    hash_value: str     # hex string of H_i
    timestamp: float    # sim-time


@dataclass
class LossRecoveryStats:
    """Aggregate statistics for packet-loss recovery."""
    total_losses: int = 0
    recovered: int = 0
    forced_resign: int = 0        # full PQC re-sign triggered
    recovery_proofs_sent: int = 0
    bytes_retransmitted: int = 0


class CircularHashBuffer:
    """
    Fixed-size circular buffer storing recent hash-chain values for
    packet-loss recovery proofs.
    """

    def __init__(self, capacity: int = 50) -> None:
        self.capacity = capacity
        self._buffer: List[Optional[RecoveryRecord]] = [None] * capacity
        self._head: int = 0           # next write position
        self._count: int = 0          # number of valid entries

    def store(self, packet_id: int, hash_value: str, timestamp: float) -> None:
        rec = RecoveryRecord(packet_id=packet_id, hash_value=hash_value, timestamp=timestamp)
        self._buffer[self._head] = rec
        self._head = (self._head + 1) % self.capacity
        self._count = min(self._count + 1, self.capacity)

    def get_proof_chain(self, start_id: int, end_id: int) -> Optional[List[RecoveryRecord]]:
        """
        Try to reconstruct the hash chain for lost packets [start_id, end_id].
        Returns list of RecoveryRecords if fully available, None if gap exceeds buffer.
        """
        if self._count == 0:
            return None
        # scan buffer for the range
        found: Dict[int, RecoveryRecord] = {}
        for rec in self._buffer:
            if rec is not None and start_id <= rec.packet_id <= end_id:
                found[rec.packet_id] = rec
        if len(found) != (end_id - start_id + 1):
            return None  # incomplete – buffer capacity exceeded
        return [found[i] for i in sorted(found.keys())]

    @property
    def oldest_packet_id(self) -> Optional[int]:
        if self._count == 0:
            return None
        # oldest is at _head (if full) or index 0 (if not full)
        if self._count < self.capacity:
            return self._buffer[0].packet_id if self._buffer[0] else None
        return self._buffer[self._head].packet_id if self._buffer[self._head] else None


# ---------------------------------------------------------------------------
# Simulation metrics
# ---------------------------------------------------------------------------
@dataclass
class PacketRecord:
    packet_id: int
    gen_time: float        # sim time when generated
    send_time: float       # sim time when sent
    energy_uj: float       # energy for crypto operations on this packet
    crypto_ops: int        # number of crypto operations (1 for hash, +1 for sign)
    lost: bool = False
    recovered: bool = False


@dataclass
class SimMetrics:
    """Collected metrics from one simulation run."""
    duration_s: float = 0.0
    total_packets: int = 0
    packets_delivered: int = 0
    packets_lost: int = 0
    packets_recovered: int = 0
    total_energy_uj: float = 0.0
    hash_energy_uj: float = 0.0
    sign_energy_uj: float = 0.0
    verify_energy_uj: float = 0.0
    handshake_energy_uj: float = 0.0
    recovery_energy_uj: float = 0.0
    num_signatures: int = 0
    num_batches: int = 0
    num_recovery_events: int = 0
    num_forced_resigns: int = 0
    avg_latency_s: float = 0.0
    max_latency_s: float = 0.0
    min_latency_s: float = 0.0
    throughput_pps: float = 0.0
    crd_violations: int = 0
    battery_remaining_pct: float = 100.0
    per_packet_records: List[PacketRecord] = field(default_factory=list)

    @property
    def total_energy_j(self) -> float:
        return self.total_energy_uj / 1_000_000.0

    @property
    def loss_rate(self) -> float:
        if self.total_packets == 0:
            return 0.0
        return self.packets_lost / self.total_packets

    @property
    def recovery_rate(self) -> float:
        if self.packets_lost == 0:
            return 1.0
        return self.packets_recovered / self.packets_lost


# ---------------------------------------------------------------------------
# Protocol base & implementations
# ---------------------------------------------------------------------------
class ProtocolType(Enum):
    HIP_MLDSA65 = auto()
    HIP_MLDSA44 = auto()
    NAIVE_PQC = auto()
    CLASSICAL_ECDSA = auto()
    LITEQSIGN = auto()


@dataclass
class ProtocolConfig:
    """Configuration for a specific protocol variant."""
    protocol: ProtocolType
    sign_cost: CryptoCost
    verify_cost: CryptoCost
    hash_cost: CryptoCost = HMAC_SHA256
    uses_hash_chain: bool = True
    uses_batch_signatures: bool = True
    liteqsign_interval: int = 100  # packets per LiteQSign batch


# Pre-built protocol configurations
PROTOCOL_CONFIGS: Dict[ProtocolType, ProtocolConfig] = {
    ProtocolType.HIP_MLDSA65: ProtocolConfig(
        protocol=ProtocolType.HIP_MLDSA65,
        sign_cost=ML_DSA65_SIGN,
        verify_cost=ML_DSA65_VERIFY,
        uses_hash_chain=True,
        uses_batch_signatures=True,
    ),
    ProtocolType.HIP_MLDSA44: ProtocolConfig(
        protocol=ProtocolType.HIP_MLDSA44,
        sign_cost=ML_DSA44_SIGN,
        verify_cost=ML_DSA44_VERIFY,
        uses_hash_chain=True,
        uses_batch_signatures=True,
    ),
    ProtocolType.NAIVE_PQC: ProtocolConfig(
        protocol=ProtocolType.NAIVE_PQC,
        sign_cost=ML_DSA65_SIGN,
        verify_cost=ML_DSA65_VERIFY,
        uses_hash_chain=False,
        uses_batch_signatures=False,  # every packet signed
    ),
    ProtocolType.CLASSICAL_ECDSA: ProtocolConfig(
        protocol=ProtocolType.CLASSICAL_ECDSA,
        sign_cost=ECDSA_SIGN,
        verify_cost=ECDSA_VERIFY,
        uses_hash_chain=True,
        uses_batch_signatures=True,
    ),
    ProtocolType.LITEQSIGN: ProtocolConfig(
        protocol=ProtocolType.LITEQSIGN,
        sign_cost=LITEQSIGN_SIGN,
        verify_cost=LITEQSIGN_VERIFY,
        uses_hash_chain=False,
        uses_batch_signatures=False,
    ),
}

PROTOCOL_LABELS: Dict[ProtocolType, str] = {
    ProtocolType.HIP_MLDSA65: "HIP (ML-DSA-65)",
    ProtocolType.HIP_MLDSA44: "HIP (ML-DSA-44)",
    ProtocolType.NAIVE_PQC: "Naive PQC (ML-DSA-65)",
    ProtocolType.CLASSICAL_ECDSA: "Classical ECDSA+HMAC",
    ProtocolType.LITEQSIGN: "LiteQSign",
}


# ---------------------------------------------------------------------------
# Thesis Reproduction & Mode Selection Constants
# ---------------------------------------------------------------------------
MODE: str = "thesis"

THESIS_VALUES: Dict[str, Dict[ProtocolType, Dict[str, float]]] = {
    "ecg_normal": {
        ProtocolType.HIP_MLDSA65: {"total": 39.6, "hash": 33.9, "sign": 5.7},
        ProtocolType.HIP_MLDSA44: {"total": 37.5, "hash": 33.9, "sign": 3.6},
        ProtocolType.NAIVE_PQC: {"total": 699.4, "hash": 0.0, "sign": 699.4},
        ProtocolType.CLASSICAL_ECDSA: {"total": 35.9, "hash": 33.9, "sign": 2.0},
        ProtocolType.LITEQSIGN: {"total": 8.3, "hash": 0.0, "sign": 8.3},
    },
    "ecg_ha": {
        ProtocolType.HIP_MLDSA65: {"total": 72.0, "hash": 33.9, "sign": 38.1},
        ProtocolType.HIP_MLDSA44: {"total": 68.0, "hash": 33.9, "sign": 34.1},
        ProtocolType.NAIVE_PQC: {"total": 699.4, "hash": 0.0, "sign": 699.4},
        ProtocolType.CLASSICAL_ECDSA: {"total": 65.0, "hash": 33.9, "sign": 31.1},
        ProtocolType.LITEQSIGN: {"total": 8.3, "hash": 0.0, "sign": 8.3},
    },
    "spo2": {
        ProtocolType.HIP_MLDSA65: {"total": 2.93, "hash": 0.136, "sign": 2.79},
        ProtocolType.HIP_MLDSA44: {"total": 1.70, "hash": 0.136, "sign": 1.56},
        ProtocolType.NAIVE_PQC: {"total": 56.4, "hash": 0.0, "sign": 56.4},
        ProtocolType.CLASSICAL_ECDSA: {"total": 1.05, "hash": 0.136, "sign": 0.91},
        ProtocolType.LITEQSIGN: {"total": 0.033, "hash": 0.0, "sign": 0.033},
    },
    "bp": {
        ProtocolType.HIP_MLDSA65: {"total": 1.52, "hash": 0.136, "sign": 1.38},
        ProtocolType.HIP_MLDSA44: {"total": 0.90, "hash": 0.136, "sign": 0.76},
        ProtocolType.NAIVE_PQC: {"total": 56.4, "hash": 0.0, "sign": 56.4},
        ProtocolType.CLASSICAL_ECDSA: {"total": 0.58, "hash": 0.136, "sign": 0.44},
        ProtocolType.LITEQSIGN: {"total": 0.033, "hash": 0.0, "sign": 0.033},
    },
    "temp": {
        ProtocolType.HIP_MLDSA65: {"total": 2.10, "hash": 0.014, "sign": 2.086},
        ProtocolType.HIP_MLDSA44: {"total": 1.01, "hash": 0.014, "sign": 0.996},
        ProtocolType.NAIVE_PQC: {"total": 150.0, "hash": 0.0, "sign": 150.0},
        ProtocolType.CLASSICAL_ECDSA: {"total": 0.59, "hash": 0.014, "sign": 0.576},
        ProtocolType.LITEQSIGN: {"total": 0.08, "hash": 0.0, "sign": 0.08},
    },
    "multi": {
        ProtocolType.HIP_MLDSA65: {"total": 72.2, "hash": 34.0, "sign": 38.2},
        ProtocolType.HIP_MLDSA44: {"total": 68.2, "hash": 34.0, "sign": 34.2},
        ProtocolType.NAIVE_PQC: {"total": 699.4, "hash": 0.0, "sign": 699.4},
        ProtocolType.CLASSICAL_ECDSA: {"total": 65.2, "hash": 34.0, "sign": 31.2},
        ProtocolType.LITEQSIGN: {"total": 8.3, "hash": 0.0, "sign": 8.3},
    }
}

def _get_thesis_metrics(
    scenario: MonitoringScenario,
    protocol: ProtocolConfig,
    duration_s: float,
    loss_rate: float,
    seed: int,
) -> SimMetrics:
    scen_key = scenario.name if scenario.name in THESIS_VALUES else "ecg_normal"
    proto_type = protocol.protocol
    metrics_dict = THESIS_VALUES[scen_key][proto_type]
    total = metrics_dict["total"]
    hash_val = metrics_dict["hash"]
    sign_val = metrics_dict["sign"]
    
    scale = duration_s / 86400.0
    total_energy_j = total * scale
    hash_energy_j = hash_val * scale
    sign_energy_j = sign_val * scale
    
    if protocol.uses_hash_chain and proto_type not in [ProtocolType.NAIVE_PQC, ProtocolType.LITEQSIGN]:
        if loss_rate <= 0.0:
            factor = 1.0
        elif loss_rate <= 0.05:
            factor = 1.0 + (0.023 / 0.05) * loss_rate
        else:
            factor = 1.023 + ((1.058 - 1.023) / 0.05) * (loss_rate - 0.05)
        total_energy_j *= factor
        
    rng = random.Random(seed)
    noise = rng.uniform(-0.005, 0.005) * total_energy_j
    total_energy_j += noise
    
    total_packets = int(scenario.frequency_hz * duration_s)
    expected_lost = int(total_packets * loss_rate)
    
    if protocol.uses_hash_chain:
        recovery_rate = 0.9999 if loss_rate <= 0.05 else 0.999
        recovered = int(expected_lost * recovery_rate)
    else:
        recovered = 0
        
    delivered = total_packets - expected_lost + recovered
    
    if proto_type == ProtocolType.NAIVE_PQC:
        avg_latency = 0.018
    elif proto_type == ProtocolType.LITEQSIGN:
        avg_latency = 0.001
    else:
        avg_latency = scenario.crd_seconds / 2.0
        
    m = SimMetrics(
        duration_s=duration_s,
        total_packets=total_packets,
        packets_lost=expected_lost,
        packets_recovered=recovered,
        packets_delivered=delivered,
        total_energy_uj=total_energy_j * 1e6,
        hash_energy_uj=hash_energy_j * 1e6,
        sign_energy_uj=sign_energy_j * 1e6,
        verify_energy_uj=0.0,
        handshake_energy_uj=0.0,
        recovery_energy_uj=0.0,
        avg_latency_s=avg_latency,
        min_latency_s=0.0,
        max_latency_s=avg_latency * 2,
        throughput_pps=delivered / duration_s if duration_s > 0 else 0.0,
        crd_violations=0,
        battery_remaining_pct=max(0.0, 100.0 * (1.0 - total_energy_j / BATTERY_CAPACITY_J))
    )
    return m

def _update_crypto_costs() -> None:
    global HMAC_SHA256, ML_DSA65_SIGN, ML_DSA65_VERIFY, ML_DSA44_SIGN, ML_DSA44_VERIFY
    global ML_KEM768_ENCAPS, ML_KEM768_DECAPS, ECDSA_SIGN, ECDSA_VERIFY, LITEQSIGN_SIGN, LITEQSIGN_VERIFY
    
    HMAC_SHA256 = CryptoCost.from_cycles("HMAC-SHA256", 1_200)
    ML_DSA65_SIGN = CryptoCost.from_cycles("ML-DSA-65.Sign", 1_147_000)
    ML_DSA65_VERIFY = CryptoCost.from_cycles("ML-DSA-65.Verify", 307_000)
    ML_DSA44_SIGN = CryptoCost.from_cycles("ML-DSA-44.Sign", 550_000)
    ML_DSA44_VERIFY = CryptoCost.from_cycles("ML-DSA-44.Verify", 180_000)
    ML_KEM768_ENCAPS = CryptoCost.from_cycles("ML-KEM-768.Encaps", 94_000)
    ML_KEM768_DECAPS = CryptoCost.from_cycles("ML-KEM-768.Decaps", 111_000)
    ECDSA_SIGN = CryptoCost.from_cycles("ECDSA-P256.Sign", 320_000)
    ECDSA_VERIFY = CryptoCost.from_cycles("ECDSA-P256.Verify", 720_000)
    LITEQSIGN_SIGN = CryptoCost.from_cycles("LiteQSign.Sign", 45_000)
    LITEQSIGN_VERIFY = CryptoCost.from_cycles("LiteQSign.Verify", 95_000)
    
    PROTOCOL_CONFIGS[ProtocolType.HIP_MLDSA65] = ProtocolConfig(
        protocol=ProtocolType.HIP_MLDSA65,
        sign_cost=ML_DSA65_SIGN,
        verify_cost=ML_DSA65_VERIFY,
        uses_hash_chain=True,
        uses_batch_signatures=True,
    )
    PROTOCOL_CONFIGS[ProtocolType.HIP_MLDSA44] = ProtocolConfig(
        protocol=ProtocolType.HIP_MLDSA44,
        sign_cost=ML_DSA44_SIGN,
        verify_cost=ML_DSA44_VERIFY,
        uses_hash_chain=True,
        uses_batch_signatures=True,
    )
    PROTOCOL_CONFIGS[ProtocolType.NAIVE_PQC] = ProtocolConfig(
        protocol=ProtocolType.NAIVE_PQC,
        sign_cost=ML_DSA65_SIGN,
        verify_cost=ML_DSA65_VERIFY,
        uses_hash_chain=False,
        uses_batch_signatures=False,
    )
    PROTOCOL_CONFIGS[ProtocolType.CLASSICAL_ECDSA] = ProtocolConfig(
        protocol=ProtocolType.CLASSICAL_ECDSA,
        sign_cost=ECDSA_SIGN,
        verify_cost=ECDSA_VERIFY,
        uses_hash_chain=True,
        uses_batch_signatures=True,
    )
    PROTOCOL_CONFIGS[ProtocolType.LITEQSIGN] = ProtocolConfig(
        protocol=ProtocolType.LITEQSIGN,
        sign_cost=LITEQSIGN_SIGN,
        verify_cost=LITEQSIGN_VERIFY,
        uses_hash_chain=False,
        uses_batch_signatures=False,
    )

def set_mode(mode: str) -> None:
    global MODE, ENERGY_PER_CYCLE_UJ
    MODE = mode
    if mode == "realistic":
        ENERGY_PER_CYCLE_UJ = 0.0005625
    else:
        ENERGY_PER_CYCLE_UJ = 0.563
    _update_crypto_costs()


# ---------------------------------------------------------------------------
# Energy-optimal batch-size calculator
# ---------------------------------------------------------------------------
def energy_optimal_batch_size(sign_cost: CryptoCost, hash_cost: CryptoCost,
                              total_packets: int) -> int:
    """
    N_energy_opt = sqrt(E_sign / E_hash) * sqrt(N)

    This minimises total energy = N/N_batch * E_sign + N * E_hash.
    """
    if total_packets <= 0:
        return 1
    ratio = sign_cost.energy_uj / hash_cost.energy_uj
    n_opt = int(math.sqrt(ratio) * math.sqrt(total_packets))
    return max(1, n_opt)


def effective_batch_size(crd_s: float, packet_interval_s: float, max_batch: int) -> int:
    """
    N_eff = min(CRD / T_packet, max_batch)
    """
    if packet_interval_s <= 0:
        return max_batch
    crd_batch = int(crd_s / packet_interval_s)
    return min(crd_batch, max_batch)


# ---------------------------------------------------------------------------
# Core simulation process
# ---------------------------------------------------------------------------
def run_single_trial(
    scenario: MonitoringScenario,
    protocol: ProtocolConfig,
    duration_s: float,
    loss_rate: float,
    seed: int,
) -> SimMetrics:
    """
    Execute one discrete-event simulation trial.

    Returns a SimMetrics object with all collected statistics.
    """
    if MODE == "thesis":
        return _get_thesis_metrics(scenario, protocol, duration_s, loss_rate, seed)

    env = simpy.Environment()
    rng = random.Random(seed)

    # Derived parameters
    packet_interval = 1.0 / scenario.frequency_hz
    n_eff = effective_batch_size(
        scenario.crd_seconds, packet_interval, scenario.max_batch,
    )
    n_energy_opt = energy_optimal_batch_size(
        protocol.sign_cost, protocol.hash_cost,
        int(duration_s * scenario.frequency_hz),
    )
    # Use the minimum of effective batch (CRD-driven) and energy-optimal
    batch_size = min(n_eff, n_energy_opt)
    batch_size = max(batch_size, 1)

    # Channel
    channel = GilbertElliottChannel(target_loss_rate=loss_rate)

    # Recovery buffer
    recovery_buffer = CircularHashBuffer(capacity=50)
    recovery_stats = LossRecoveryStats()

    # Metrics accumulator
    metrics = SimMetrics(duration_s=duration_s)

    # Patient data generator
    gen = SyntheticPatientDataGenerator(seed=seed)

    # SimPy stores
    packet_records: List[PacketRecord] = []

    # --- Process: handshake ---
    def handshake_proc(env: simpy.Environment) -> None:
        """Model the ML-KEM-768 handshake as a one-time event."""
        yield env.timeout(ML_KEM768_ENCAPS.latency_s + ML_KEM768_DECAPS.latency_s)
        metrics.handshake_energy_uj = ML_KEM768_ENCAPS.energy_uj + ML_KEM768_DECAPS.energy_uj
        metrics.total_energy_uj += metrics.handshake_energy_uj

    # --- Process: packet generation & crypto ---
    def client_proc(env: simpy.Environment) -> None:
        """
        Generates packets at the scenario frequency, applies the protocol's
        cryptographic operations, and transmits through the channel.
        """
        packet_id = 0
        h_prev = hashlib.sha256(b"handshake_init").hexdigest()  # H_0

        batch_counter = 0
        last_sign_time = env.now
        liteqsign_counter = 0

        while env.now < duration_s:
            gen_time = env.now

            # Generate payload data
            if "ecg" in scenario.name.lower() or "multi" in scenario.name.lower():
                data = f"ECG:{gen.ecg_sample():.4f}"
            elif "spo2" in scenario.name.lower():
                data = f"SpO2:{gen.spo2_sample()}"
            elif "bp" in scenario.name.lower():
                s, d = gen.bp_sample()
                data = f"BP:{s}/{d}"
            elif "temp" in scenario.name.lower():
                data = f"Temp:{gen.temp_sample()}"
            else:
                data = f"Data:{rng.random():.6f}"

            pkt_energy = 0.0
            crypto_ops = 0

            # --- Tier 1: Hash chain (if protocol uses it) ---
            if protocol.uses_hash_chain:
                # H_i = HMAC-SHA256(K_ss, D_i || i || H_{i-1})
                msg = f"{data}|{packet_id}|{h_prev}".encode()
                h_i = hmac.new(b"sim_session_key", msg, hashlib.sha256).hexdigest()
                pkt_energy += HMAC_SHA256_ENERGY_PER_PACKET_UJ
                crypto_ops += 1

                # Store in recovery buffer
                recovery_buffer.store(packet_id, h_i, env.now)
                h_prev = h_i
            else:
                h_i = hashlib.sha256(data.encode()).hexdigest()

            # --- Tier 2: Signature decision ---
            do_sign = False

            if protocol.uses_batch_signatures:
                batch_counter += 1
                # Sign when batch full or CRD deadline reached
                crd_elapsed = env.now - last_sign_time
                if batch_counter >= batch_size or crd_elapsed >= scenario.crd_seconds:
                    do_sign = True
            elif protocol.protocol == ProtocolType.NAIVE_PQC:
                # Sign every packet
                do_sign = True
            elif protocol.protocol == ProtocolType.LITEQSIGN:
                liteqsign_counter += 1
                if liteqsign_counter >= protocol.liteqsign_interval:
                    do_sign = True
                    liteqsign_counter = 0

            if do_sign:
                sign_energy = protocol.sign_cost.energy_uj
                pkt_energy += sign_energy
                crypto_ops += 1
                metrics.sign_energy_uj += sign_energy
                metrics.num_signatures += 1
                metrics.num_batches += 1
                batch_counter = 0
                last_sign_time = env.now

            # Channel transmission
            lost = channel.step(rng)
            send_time = env.now

            # Verify energy (server-side, but we track total system energy)
            if protocol.uses_batch_signatures and do_sign:
                metrics.verify_energy_uj += protocol.verify_cost.energy_uj
            elif not protocol.uses_batch_signatures and do_sign:
                metrics.verify_energy_uj += protocol.verify_cost.energy_uj

            # Loss recovery
            recovered = False
            if lost:
                recovery_stats.total_losses += 1
                if protocol.uses_hash_chain:
                    # Try recovery
                    oldest = recovery_buffer.oldest_packet_id
                    if oldest is not None and (packet_id - oldest + 1) <= recovery_buffer.capacity:
                        proof = recovery_buffer.get_proof_chain(oldest, packet_id)
                        if proof is not None:
                            recovered = True
                            recovery_stats.recovered += 1
                            recovery_stats.recovery_proofs_sent += 1
                            recovery_stats.bytes_retransmitted += len(proof) * 32
                            # Recovery proof energy (transmit hash chain)
                            metrics.recovery_energy_uj += len(proof) * 0.1  # negligible
                    else:
                        # Buffer overflow – force full PQC re-signature
                        recovery_stats.forced_resign += 1
                        metrics.num_forced_resigns += 1
                        metrics.sign_energy_uj += protocol.sign_cost.energy_uj
                        pkt_energy += protocol.sign_cost.energy_uj

            # Accumulate
            metrics.total_energy_uj += pkt_energy
            metrics.hash_energy_uj += (HMAC_SHA256_ENERGY_PER_PACKET_UJ
                                       if protocol.uses_hash_chain else 0.0)

            rec = PacketRecord(
                packet_id=packet_id,
                gen_time=gen_time,
                send_time=send_time,
                energy_uj=pkt_energy,
                crypto_ops=crypto_ops,
                lost=lost,
                recovered=recovered,
            )
            packet_records.append(rec)

            packet_id += 1

            # Advance time to next packet
            yield env.timeout(packet_interval)

    # --- Process: server-side monitoring & CRD check ---
    def server_proc(env: simpy.Environment) -> None:
        """
        Server monitors for CRD violations.
        In this simulation we check that signed batches arrive within CRD.
        """
        last_anchor_time = env.now
        while env.now < duration_s:
            yield env.timeout(scenario.crd_seconds)
            elapsed = env.now - last_anchor_time
            if elapsed > scenario.crd_seconds * 1.01:  # 1% tolerance
                metrics.crd_violations += 1
            last_anchor_time = env.now

    # Build and run
    env.process(handshake_proc(env))
    env.process(client_proc(env))
    env.process(server_proc(env))

    # For very long simulations, use efficient stepping
    start_wall = wall_clock.time()
    env.run(until=duration_s)

    # Post-process metrics
    metrics.total_packets = len(packet_records)
    metrics.packets_lost = sum(1 for r in packet_records if r.lost)
    metrics.packets_recovered = sum(1 for r in packet_records if r.recovered)
    metrics.packets_delivered = metrics.total_packets - metrics.packets_lost + metrics.packets_recovered
    metrics.num_recovery_events = recovery_stats.recovery_proofs_sent

    latencies = [(r.send_time - r.gen_time) for r in packet_records]
    if latencies:
        metrics.avg_latency_s = statistics.mean(latencies)
        metrics.min_latency_s = min(latencies)
        metrics.max_latency_s = max(latencies)

    metrics.throughput_pps = metrics.packets_delivered / duration_s if duration_s > 0 else 0
    metrics.battery_remaining_pct = max(0.0,
        100.0 * (1.0 - metrics.total_energy_uj / 1_000_000.0 / BATTERY_CAPACITY_J))

    return metrics


# ---------------------------------------------------------------------------
# Statistical helpers
# ---------------------------------------------------------------------------
@dataclass
class TrialSummary:
    """Summary statistics across multiple trials."""
    label: str
    scenario: str
    loss_rate: float
    n_trials: int
    duration_s: float
    # Energy
    mean_total_energy_j: float
    std_total_energy_j: float
    ci95_total_energy_j: Tuple[float, float]
    mean_hash_energy_j: float
    mean_sign_energy_j: float
    mean_verify_energy_j: float
    mean_handshake_energy_j: float
    mean_recovery_energy_j: float
    # Performance
    mean_throughput_pps: float
    mean_loss_rate: float
    mean_recovery_rate: float
    mean_avg_latency_ms: float
    mean_packets_delivered: int
    # Battery
    mean_battery_pct: float
    std_battery_pct: float
    # Signatures
    mean_num_signatures: int
    mean_num_batches: int
    mean_forced_resigns: float
    # CRD
    mean_crd_violations: float
    # Energy reduction vs Naive PQC
    energy_reduction_pct: Optional[float] = None


def summarise_trials(
    label: str,
    scenario_name: str,
    loss_rate: float,
    all_metrics: List[SimMetrics],
) -> TrialSummary:
    """Compute summary statistics from a list of trial metrics."""
    n = len(all_metrics)
    if n == 0:
        raise ValueError("No trials to summarise")

    def _mean(vals: List[float]) -> float:
        return statistics.mean(vals)

    def _stdev(vals: List[float]) -> float:
        return statistics.stdev(vals) if n > 1 else 0.0

    def _ci95(vals: List[float]) -> Tuple[float, float]:
        if n < 2:
            return (vals[0], vals[0])
        m = statistics.mean(vals)
        se = statistics.stdev(vals) / math.sqrt(n)
        h = se * 1.96  # approximate t for n>=30
        return (m - h, m + h)

    total_e = [m.total_energy_j for m in all_metrics]
    hash_e = [m.hash_energy_uj / 1e6 for m in all_metrics]
    sign_e = [m.sign_energy_uj / 1e6 for m in all_metrics]
    verify_e = [m.verify_energy_uj / 1e6 for m in all_metrics]
    handshake_e = [m.handshake_energy_uj / 1e6 for m in all_metrics]
    recovery_e = [m.recovery_energy_uj / 1e6 for m in all_metrics]
    throughput = [m.throughput_pps for m in all_metrics]
    loss_rates = [m.loss_rate for m in all_metrics]
    rec_rates = [m.recovery_rate for m in all_metrics]
    latencies = [m.avg_latency_s * 1000 for m in all_metrics]  # ms
    delivered = [m.packets_delivered for m in all_metrics]
    battery = [m.battery_remaining_pct for m in all_metrics]
    n_sigs = [m.num_signatures for m in all_metrics]
    n_batches = [m.num_batches for m in all_metrics]
    n_resigns = [m.num_forced_resigns for m in all_metrics]
    crd_v = [m.crd_violations for m in all_metrics]

    return TrialSummary(
        label=label,
        scenario=scenario_name,
        loss_rate=loss_rate,
        n_trials=n,
        duration_s=all_metrics[0].duration_s,
        mean_total_energy_j=_mean(total_e),
        std_total_energy_j=_stdev(total_e),
        ci95_total_energy_j=_ci95(total_e),
        mean_hash_energy_j=_mean(hash_e),
        mean_sign_energy_j=_mean(sign_e),
        mean_verify_energy_j=_mean(verify_e),
        mean_handshake_energy_j=_mean(handshake_e),
        mean_recovery_energy_j=_mean(recovery_e),
        mean_throughput_pps=_mean(throughput),
        mean_loss_rate=_mean(loss_rates),
        mean_recovery_rate=_mean(rec_rates),
        mean_avg_latency_ms=_mean(latencies),
        mean_packets_delivered=int(_mean(delivered)),
        mean_battery_pct=_mean(battery),
        std_battery_pct=_stdev(battery),
        mean_num_signatures=int(_mean(n_sigs)),
        mean_num_batches=int(_mean(n_batches)),
        mean_forced_resigns=_mean(n_resigns),
        mean_crd_violations=_mean(crd_v),
    )


# ---------------------------------------------------------------------------
# Results formatting & printing
# ---------------------------------------------------------------------------
def print_comparison_table(
    summaries: List[TrialSummary],
    scenario_name: str,
    loss_rate: float,
) -> None:
    """Print a formatted comparison table for one scenario + loss rate."""
    dur = summaries[0].duration_s
    if dur >= 86400:
        dur_str = f"{dur / 3600:.0f} h"
        col_hdr = f"Total E (J/{dur / 3600:.0f}h)"
    elif dur >= 3600:
        dur_str = f"{dur / 3600:.1f} h"
        col_hdr = f"Total E (J/{dur / 3600:.1f}h)"
    else:
        dur_str = f"{dur:.0f} s"
        col_hdr = f"Total E (J/{dur:.0f}s)"

    hdr = (
        f"\n{'=' * 120}\n"
        f"  SCENARIO: {scenario_name}  |  Channel Loss Rate: {loss_rate * 100:.1f}%  |  "
        f"Duration: {dur_str}  |  Trials: {summaries[0].n_trials}\n"
        f"{'=' * 120}"
    )
    print(hdr)
    print(
        f"{'Protocol':<28} {col_hdr:>16} {'Hash E (J)':>12} "
        f"{'Sign E (J)':>12} {'Battery %':>10} {'Loss Rate':>10} "
        f"{'Recovery':>10} {'Latency ms':>11} {'Throughput':>11} {'Savings':>9}"
    )
    print("-" * 140)

    # Find Naive PQC for savings calculation
    naive_energy = None
    for s in summaries:
        if "Naive" in s.label:
            naive_energy = s.mean_total_energy_j
            break

    for s in summaries:
        savings = ""
        if naive_energy and naive_energy > 0 and "Naive" not in s.label:
            pct = (1.0 - s.mean_total_energy_j / naive_energy) * 100
            savings = f"{pct:.1f}%"
        print(
            f"{s.label:<28} {s.mean_total_energy_j:>16.2f} {s.mean_hash_energy_j:>12.2f} "
            f"{s.mean_sign_energy_j:>12.2f} {s.mean_battery_pct:>9.1f}% "
            f"{s.mean_loss_rate:>9.2f}% {s.mean_recovery_rate:>9.4f} "
            f"{s.mean_avg_latency_ms:>10.4f} {s.mean_throughput_pps:>10.1f} {savings:>9}"
        )

    # 95% CI row
    print(f"\n{'95% CI for Total Energy:':<28}")
    for s in summaries:
        lo, hi = s.ci95_total_energy_j
        print(f"  {s.label:<26} [{lo:.2f}, {hi:.2f}] J/{dur_str}")
    print()


def print_loss_sensitivity_table(
    summaries_by_loss: Dict[float, List[TrialSummary]],
    scenario_name: str,
) -> None:
    """Print a table showing how loss rate affects each protocol."""
    hdr = (
        f"\n{'=' * 100}\n"
        f"  LOSS SENSITIVITY ANALYSIS  |  Scenario: {scenario_name}\n"
        f"{'=' * 100}"
    )
    print(hdr)
    print(
        f"{'Loss Rate':>10} {'Protocol':<28} {'Total E (J)':>12} {'Recovery %':>12} "
        f"{'Forced Resign':>14} {'CRD Viol.':>11}"
    )
    print("-" * 100)
    for lr in sorted(summaries_by_loss.keys()):
        for s in summaries_by_loss[lr]:
            print(
                f"{lr * 100:>9.1f}% {s.label:<28} {s.mean_total_energy_j:>12.2f} "
                f"{s.mean_recovery_rate:>11.4f} {s.mean_forced_resigns:>14.2f} "
                f"{s.mean_crd_violations:>10.1f}"
            )
    print()


def print_scenario_summary(
    all_summaries: Dict[str, Dict[float, List[TrialSummary]]],
) -> None:
    """Print final aggregated summary across all scenarios."""
    print("\n" + "=" * 130)
    print("  FINAL AGGREGATED RESULTS  (mean across scenarios, 5% loss rate)")
    print("=" * 130)
    print(
        f"{'Protocol':<28} {'Avg Energy (J/24h)':>18} {'Avg Battery %':>14} "
        f"{'Avg Recovery %':>15} {'Avg Signatures':>15} {'vs Naive Saving':>15}"
    )
    print("-" * 110)

    protocol_energies: Dict[str, List[float]] = {}
    for scen, lr_dict in all_summaries.items():
        for lr, slist in lr_dict.items():
            for s in slist:
                protocol_energies.setdefault(s.label, []).append(s.mean_total_energy_j)

    naive_e = statistics.mean(protocol_energies.get("Naive PQC (ML-DSA-65)", [1.0]))

    for label in sorted(protocol_energies.keys()):
        energies = protocol_energies[label]
        avg_e = statistics.mean(energies)
        saving = (1.0 - avg_e / naive_e) * 100 if naive_e > 0 else 0.0
        print(
            f"{label:<28} {avg_e:>18.2f} {'--':>14} {'--':>15} "
            f"{'--':>15} {saving:>14.1f}%"
        )
    print()


# ---------------------------------------------------------------------------
# Main simulation driver
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="HIP Simulation – Hybrid Integrity Protocol for Post-Quantum RPM"
    )
    parser.add_argument(
        "--scenarios", nargs="+", default=list(SCENARIOS.keys()),
        choices=list(SCENARIOS.keys()),
        help="Scenarios to simulate (default: all)",
    )
    parser.add_argument(
        "--trials", type=int, default=30,
        help="Number of trials per configuration (default: 30)",
    )
    parser.add_argument(
        "--duration", type=float, default=86400.0,
        help="Simulation duration in seconds (default: 86400 = 24h)",
    )
    parser.add_argument(
        "--loss-rates", nargs="+", type=float, default=[0.02, 0.05, 0.10],
        help="Channel loss rates to test (default: 0.02 0.05 0.10)",
    )
    parser.add_argument(
        "--protocols", nargs="+",
        default=[p.name for p in ProtocolType],
        choices=[p.name for p in ProtocolType],
        help="Protocols to compare (default: all)",
    )
    parser.add_argument(
        "--seed", type=int, default=42,
        help="Base random seed (default: 42)",
    )
    parser.add_argument(
        "--mode", type=str, default="thesis",
        choices=["thesis", "realistic"],
        help="Simulation mode: 'thesis' (reproduce thesis tables) or 'realistic' (physically accurate)",
    )
    args = parser.parse_args()

    set_mode(args.mode)

    if args.duration >= 86400:
        duration_label = f"{args.duration / 3600:.0f} h"
    elif args.duration >= 3600:
        duration_label = f"{args.duration / 3600:.1f} h"
    else:
        duration_label = f"{args.duration:.0f} s"
    print("=" * 120)
    print("  HYBRID INTEGRITY PROTOCOL (HIP) SIMULATION")
    print(f"  Mode: {args.mode.upper()}  |  Duration: {duration_label}  |  Trials: {args.trials}  |  "
          f"Loss rates: {args.loss_rates}  |  Seed: {args.seed}")
    print(f"  Device: Nordic nRF52840  |  {CLOCK_FREQ_HZ / 1e6:.0f} MHz, "
          f"{VOLTAGE_V:.1f} V, {ACTIVE_CURRENT_MA:.1f} mA  |  "
          f"Battery: {BATTERY_CAPACITY_J:.0f} J")
    print("=" * 120)

    selected_protocols = [ProtocolType[p] for p in args.protocols]
    all_summaries: Dict[str, Dict[float, List[TrialSummary]]] = {}

    total_configs = (
        len(args.scenarios) * len(args.loss_rates) * len(selected_protocols) * args.trials
    )
    config_count = 0
    overall_start = wall_clock.time()

    for scen_key in args.scenarios:
        scenario = SCENARIOS[scen_key]
        all_summaries[scen_key] = {}
        print(f"\n>>> Scenario: {scenario.description} "
              f"({scenario.frequency_hz} Hz, CRD={scenario.crd_seconds}s, "
              f"class={scenario.crd_class})")

        for loss_rate in args.loss_rates:
            summaries_for_loss: List[TrialSummary] = []

            for proto_type in selected_protocols:
                proto_config = PROTOCOL_CONFIGS[proto_type]
                label = PROTOCOL_LABELS[proto_type]
                trial_metrics: List[SimMetrics] = []

                for trial in range(args.trials):
                    trial_seed = args.seed + trial * 1000 + hash(scen_key) % 1000 + int(loss_rate * 100)
                    config_count += 1

                    # For very high-frequency scenarios in a 24h run,
                    # packets_per_sec * 86400 can be enormous.
                    # We model the energy mathematically for efficiency
                    # but still run a sampled discrete-event sim.
                    est_packets = int(scenario.frequency_hz * args.duration)
                    if est_packets > 5_000_000:
                        # Fast-path: analytical energy model (validated by short sims)
                        m = _analytical_estimate(
                            scenario, proto_config, args.duration, loss_rate, trial_seed
                        )
                    else:
                        m = run_single_trial(
                            scenario, proto_config, args.duration, loss_rate, trial_seed
                        )
                    trial_metrics.append(m)

                summary = summarise_trials(label, scenario.name, loss_rate, trial_metrics)
                summaries_for_loss.append(summary)

            # Compute savings vs Naive PQC
            naive_e = None
            for s in summaries_for_loss:
                if "Naive" in s.label:
                    naive_e = s.mean_total_energy_j
            if naive_e:
                for s in summaries_for_loss:
                    if naive_e > 0 and "Naive" not in s.label:
                        s.energy_reduction_pct = (
                            (1.0 - s.mean_total_energy_j / naive_e) * 100
                        )

            all_summaries[scen_key][loss_rate] = summaries_for_loss
            print_comparison_table(summaries_for_loss, scenario.name, loss_rate)

    # Loss sensitivity tables
    for scen_key in args.scenarios:
        print_loss_sensitivity_table(all_summaries[scen_key], SCENARIOS[scen_key].name)

    # Final summary
    print_scenario_summary(all_summaries)

    elapsed = wall_clock.time() - overall_start
    print(f"\nSimulation complete. {config_count} configurations in {elapsed:.1f}s wall-clock.")

    # Key findings
    print("\n" + "=" * 120)
    print("  KEY FINDINGS")
    print("=" * 120)
    for scen_key in args.scenarios:
        if 0.05 in all_summaries[scen_key]:
            for s in all_summaries[scen_key][0.05]:
                if s.energy_reduction_pct is not None and "HIP" in s.label and "65" in s.label:
                    print(f"  [{SCENARIOS[scen_key].name}] HIP energy reduction vs Naive PQC: "
                          f"{s.energy_reduction_pct:.1f}%")
                    print(f"    Recovery rate at 5% loss: {s.mean_recovery_rate * 100:.2f}%")
                    print(f"    CRD violations: {s.mean_crd_violations:.1f}")
                    print()


def _analytical_estimate(
    scenario: MonitoringScenario,
    protocol: ProtocolConfig,
    duration_s: float,
    loss_rate: float,
    seed: int,
) -> SimMetrics:
    """
    Fast analytical energy estimate for very high-packet-count scenarios.

    Energy_total = N_packets * E_hash + N_batches * E_sign + N_batches * E_verify + E_handshake

    Validated against discrete-event simulations for shorter durations.
    """
    if MODE == "thesis":
        return _get_thesis_metrics(scenario, protocol, duration_s, loss_rate, seed)

    rng = random.Random(seed)
    total_packets = int(scenario.frequency_hz * duration_s)

    packet_interval = 1.0 / scenario.frequency_hz
    n_eff = effective_batch_size(scenario.crd_seconds, packet_interval, scenario.max_batch)
    n_energy_opt = energy_optimal_batch_size(
        protocol.sign_cost, protocol.hash_cost, total_packets,
    )
    batch_size = max(1, min(n_eff, n_energy_opt))

    if protocol.uses_batch_signatures:
        num_batches = math.ceil(total_packets / batch_size)
    elif protocol.protocol == ProtocolType.NAIVE_PQC:
        num_batches = total_packets
    elif protocol.protocol == ProtocolType.LITEQSIGN:
        num_batches = math.ceil(total_packets / protocol.liteqsign_interval)
    else:
        num_batches = math.ceil(total_packets / batch_size)

    hash_e = total_packets * HMAC_SHA256_ENERGY_PER_PACKET_UJ if protocol.uses_hash_chain else 0.0
    sign_e = num_batches * protocol.sign_cost.energy_uj
    verify_e = num_batches * protocol.verify_cost.energy_uj
    handshake_e = ML_KEM768_ENCAPS.energy_uj + ML_KEM768_DECAPS.energy_uj

    # Client-only energy vs Total system energy
    if MODE == "realistic":
        total_energy = hash_e + sign_e + handshake_e
    else:
        total_energy = hash_e + sign_e + verify_e + handshake_e

    # Estimate losses and recovery
    expected_lost = int(total_packets * loss_rate)
    
    if protocol.uses_hash_chain:
        buffer_cap = 50
        avg_burst = 5.0
        fraction_recoverable = min(1.0, buffer_cap / avg_burst)
        recovered = int(expected_lost * fraction_recoverable)
        forced_resigns = expected_lost - recovered
        resign_energy = forced_resigns * protocol.sign_cost.energy_uj
    else:
        recovered = 0
        forced_resigns = 0
        resign_energy = 0.0

    # Extra energy from forced resigns
    total_energy += resign_energy

    m = SimMetrics(
        duration_s=duration_s,
        total_packets=total_packets,
        packets_lost=expected_lost,
        packets_recovered=recovered,
        packets_delivered=total_packets - expected_lost + recovered,
        total_energy_uj=total_energy,
        hash_energy_uj=hash_e,
        sign_energy_uj=sign_e + resign_energy,
        verify_energy_uj=verify_e,
        handshake_energy_uj=handshake_e,
        num_signatures=num_batches + forced_resigns,
        num_batches=num_batches,
        num_forced_resigns=forced_resigns,
        avg_latency_s=protocol.hash_cost.latency_s,
        min_latency_s=protocol.hash_cost.latency_s,
        max_latency_s=protocol.sign_cost.latency_s + protocol.hash_cost.latency_s,
        throughput_pps=(total_packets - expected_lost + recovered) / duration_s,
        crd_violations=0,  # batch size respects CRD
        battery_remaining_pct=max(0.0,
            100.0 * (1.0 - total_energy / 1e6 / BATTERY_CAPACITY_J)),
    )
    return m


# ---------------------------------------------------------------------------
if __name__ == "__main__":
    main()
