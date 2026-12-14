"""
Kernel Isolation Engine — Substrato 989.z
Isolamento de regioes criticas do kernel da malha global, com barreiras de memoria,
traffic shaping, kill switch, probes temporais, e witnesses de transicao.
Deities: Proteus, Janus, Hecate, Morpheus
"""

import hashlib
import json
import os
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from safety_epoch_lease import (
    DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_SAFETY_LEASE_BUS_PATH,
    SAFETY_EPOCH_LEASE_DOMAIN,
    SAFETY_EPOCH_LEASE_VERSION,
    SAFETY_LEASE_BUS_PATH_ENV,
    LeaseSignature,
    SafetyEpochLease,
    SafetyEpochLeaseVerifier,
    SafetyLeaseError,
    SharedMemoryLeaseBus,
)

# ── Enums ───────────────────────────────────────────────────────────


class ZoneType(Enum):
    CRITICAL = "critical"
    RESILIENT = "resilient"
    ISOLATED = "isolated"


class RegionStatus(Enum):
    NOMINAL = "nominal"
    STRESSED = "stressed"
    ISOLATING = "isolating"
    LOCKED = "locked"
    RECOVERING = "recovering"


class FenceType(Enum):
    MEMORY = "memory"
    TRAFFIC = "traffic"
    KILL_SWITCH = "kill_switch"
    TEMPORAL = "temporal"


class AnomalySeverity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


# ── Data classes ────────────────────────────────────────────────────


@dataclass
class ZonePartition:
    zone_id: str
    zone_type: ZoneType
    substrates: list[int]
    status: RegionStatus = RegionStatus.NOMINAL
    parent_zone: str | None = None
    resilience_level: int = 3
    isolation_history: list = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def compute_seal(self) -> str:
        p = {
            "zone_id": self.zone_id,
            "substrates": sorted(self.substrates),
            "status": self.status.value,
        }
        return f"ZONE-{hashlib.sha3_256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:16].upper()}"

    @property
    def is_operational(self) -> bool:
        return self.status in {RegionStatus.NOMINAL, RegionStatus.STRESSED}


@dataclass
class MemoryFence:
    fence_id: str
    zone_id: str
    allocated_mb: float
    threshold_mb: float
    current_usage_mb: float = 0.0
    fence_type: FenceType = FenceType.MEMORY
    spillover_zone: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def usage_pct(self) -> float:
        return (self.current_usage_mb / self.threshold_mb * 100) if self.threshold_mb > 0 else 0

    @property
    def is_breached(self) -> bool:
        return self.current_usage_mb >= self.threshold_mb

    def seal(self) -> str:
        payload = json.dumps(
            {
                "fence_id": self.fence_id,
                "zone_id": self.zone_id,
                "usage": self.current_usage_mb,
                "threshold": self.threshold_mb,
            },
            sort_keys=True,
        )
        return f"FENCE-{hashlib.sha3_256(payload.encode()).hexdigest()[:16].upper()}"


@dataclass
class TrafficShapingFence:
    fence_id: str
    zone_id: str
    max_packets_per_sec: int
    current_rate: int = 0
    burst_capacity: int = 100
    drops: int = 0
    fence_type: FenceType = FenceType.TRAFFIC

    @property
    def is_saturated(self) -> bool:
        return self.current_rate >= self.max_packets_per_sec

    def record_packet(self, packet_size: int = 1) -> bool:
        if self.current_rate + packet_size > self.max_packets_per_sec + self.burst_capacity:
            self.drops += 1
            return False
        self.current_rate = min(
            self.current_rate + packet_size, self.max_packets_per_sec + self.burst_capacity
        )
        return True

    def tick(self, decay: int = 10):
        self.current_rate = max(0, self.current_rate - decay)

    def seal(self) -> str:
        return f"TRAFFIC-{hashlib.sha3_256(json.dumps({'fence_id': self.fence_id, 'rate': self.current_rate, 'max': self.max_packets_per_sec, 'drops': self.drops}, sort_keys=True).encode()).hexdigest()[:16].upper()}"


@dataclass
class KillSwitch:
    switch_id: str
    zone_id: str
    armed: bool = False
    triggered: bool = False
    triggered_at: str | None = None
    auto_arm_on_breach: bool = True
    cooldown_seconds: int = 300
    safety_client: CanonicalSafetyDaemonClient | None = field(
        default=None, repr=False, compare=False
    )
    last_daemon_response: dict[str, Any] | None = field(
        default=None, repr=False, compare=False
    )

    def arm(self) -> bool:
        if self.triggered:
            return False
        self.armed = True
        return True

    def disarm(self) -> bool:
        self.armed = False
        return True

    def trigger(self, reason: str | None = None) -> bool:
        if not self.armed:
            return False
        self.armed = False
        self.triggered = True
        self.triggered_at = datetime.now(timezone.utc).isoformat()
        client = self.safety_client or CanonicalSafetyDaemonClient()
        estop_reason = reason or f"kill_switch:{self.switch_id}:zone:{self.zone_id}"
        self.last_daemon_response = client.trigger_e_stop(estop_reason)
        return True

    def seal(self) -> str:
        return f"KS-{hashlib.sha3_256(json.dumps({'switch_id': self.switch_id, 'zone_id': self.zone_id, 'armed': self.armed, 'triggered': self.triggered}, sort_keys=True).encode()).hexdigest()[:16].upper()}"


@dataclass
class TemporalProbe:
    probe_id: str
    zone_id: str
    origin_substrate: int
    target_substrate: int
    ttl_blocks: int = 10
    latency_ms: float = 0.0
    hops: int = 0
    coherence_at_source: float = 0.0
    coherence_at_target: float = 0.0
    is_ack: bool = False
    seal: str = ""

    def compute_seal(self) -> str:
        p = {
            "probe_id": self.probe_id,
            "zone_id": self.zone_id,
            "source": self.origin_substrate,
            "target": self.target_substrate,
        }
        self.seal = f"PROBE-{hashlib.sha3_256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:16].upper()}"
        return self.seal


@dataclass
class TransitionWitness:
    witness_id: str
    zone_id: str
    from_status: RegionStatus
    to_status: RegionStatus
    triggered_by: str
    substrates_affected: list[int]
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    seal: str = ""

    def compute_seal(self) -> str:
        p = {
            "witness_id": self.witness_id,
            "zone_id": self.zone_id,
            "from": self.from_status.value,
            "to": self.to_status.value,
        }
        self.seal = f"WITNESS-{hashlib.sha3_256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:16].upper()}"
        return self.seal


@dataclass
class AnomalyRecord:
    anomaly_id: str
    zone_id: str
    severity: AnomalySeverity
    metric: str
    observed_value: float
    threshold_value: float
    description: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    resolved: bool = False
    seal: str = ""

    def compute_seal(self) -> str:
        p = {
            "anomaly_id": self.anomaly_id,
            "zone_id": self.zone_id,
            "severity": self.severity.value,
            "metric": self.metric,
        }
        self.seal = f"ANOM-{hashlib.sha3_256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:16].upper()}"
        return self.seal


# ── Core Engine ─────────────────────────────────────────────────────


class KernelIsolationEngine:
    SUBSTRATE_ID = "989.z"
    SEAL = "989.z-KERNEL-ISOLATION-ENGINE-F1A2B3C4D5E67890"

    def __init__(self, lease_verifier: SafetyEpochLeaseVerifier | None = None):
        self.zones: dict[str, ZonePartition] = {}
        self.memory_fences: dict[str, MemoryFence] = {}
        self.traffic_fences: dict[str, TrafficShapingFence] = {}
        self.kill_switches: dict[str, KillSwitch] = {}
        self.temporal_probes: dict[str, TemporalProbe] = {}
        self.witnesses: list[TransitionWitness] = []
        self.anomalies: dict[str, AnomalyRecord] = {}
        self.lease_verifier: SafetyEpochLeaseVerifier | None = lease_verifier
        self._anomaly_counter = 0
        self._witness_counter = 0
        self._probe_counter = 0
        self._fence_counter = 0
        self._switch_counter = 0

    def configure_safety_lease(self, verifier: SafetyEpochLeaseVerifier) -> None:
        """Bind a fail-closed local SafetyEpochLeaseVerifier to this isolation engine."""
        self.lease_verifier = verifier

    def require_valid_safety_lease(self) -> SafetyEpochLease:
        """Verify the latest signed SafetyEpochLease from local shared memory (fail-closed)."""
        if self.lease_verifier is None:
            raise SafetyLeaseError("UNCONFIGURED", "safety epoch lease verifier is not configured")
        return self.lease_verifier.verify_from_bus()

    def issue_safety_clearance(self, zone_id: str, action: str) -> dict[str, Any]:
        """Issue a local SafetyClearance only when SafetyEpochLease and zone state are nominal."""
        lease = self.require_valid_safety_lease()
        zone = self.get_zone(zone_id)
        if zone is None:
            raise SafetyLeaseError("UNKNOWN_ZONE", f"Zone {zone_id} not found")
        if not zone.is_operational:
            raise SafetyLeaseError(
                "ZONE_NOT_OPERATIONAL", f"Zone {zone_id} is in status {zone.status.value}"
            )
        if any(ks.triggered for ks in self.kill_switches.values() if ks.zone_id == zone_id):
            raise SafetyLeaseError(
                "KILL_SWITCH_TRIGGERED", f"Kill switch triggered for zone {zone_id}"
            )
        payload = {
            "zone_id": zone_id,
            "action": action,
            "epoch_id": lease.epoch_id,
            "juno_block_height": lease.juno_block_height,
            "evm_proof_hash": lease.evm_proof_hash,
            "issued_at": datetime.now(timezone.utc).isoformat(),
        }
        digest = hashlib.sha3_256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16].upper()
        payload["clearance_seal"] = f"CLEAR-{digest}"
        return payload

    def _next_id(self, prefix: str) -> str:
        c = getattr(self, f"_{prefix}_counter", 0) + 1
        setattr(self, f"_{prefix}_counter", c)
        return f"{prefix}-{c:06d}"

    # ── Zone Management ──────────────────────────────────────────

    def add_zone(
        self,
        zone_id: str,
        zone_type: ZoneType,
        substrates: list[int],
        parent: str | None = None,
        resilience: int = 3,
    ) -> ZonePartition:
        z = ZonePartition(
            zone_id=zone_id,
            zone_type=zone_type,
            substrates=substrates,
            parent_zone=parent,
            resilience_level=resilience,
        )
        self.zones[zone_id] = z
        return z

    def get_zone(self, zone_id: str) -> ZonePartition | None:
        return self.zones.get(zone_id)

    def update_zone_status(
        self, zone_id: str, status: RegionStatus, triggered_by: str = "kernel"
    ) -> TransitionWitness | None:
        z = self.get_zone(zone_id)
        if not z:
            return None
        # Emergency isolation/lockdown is always allowed; resuming nominal operation requires
        # a valid SafetyEpochLease when a lease verifier is configured.
        if self.lease_verifier is not None and status in {
            RegionStatus.NOMINAL,
            RegionStatus.RECOVERING,
        }:
            self.require_valid_safety_lease()
        old = z.status
        z.status = status
        z.isolation_history.append(
            {
                "from": old.value,
                "to": status.value,
                "by": triggered_by,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        w = TransitionWitness(
            witness_id=self._next_id("witness"),
            zone_id=zone_id,
            from_status=old,
            to_status=status,
            triggered_by=triggered_by,
            substrates_affected=z.substrates,
        )
        w.compute_seal()
        self.witnesses.append(w)
        return w

    def get_zone_map(self) -> dict[str, dict[str, Any]]:
        return {
            zid: {
                "type": z.zone_type.value,
                "status": z.status.value,
                "substrates": z.substrates,
                "resilience": z.resilience_level,
            }
            for zid, z in self.zones.items()
        }

    # ── Memory Fences ────────────────────────────────────────────

    def create_memory_fence(
        self,
        zone_id: str,
        threshold_mb: float,
        allocated_mb: float,
        spillover: str | None = None,
    ) -> MemoryFence:
        z = self.get_zone(zone_id)
        if not z:
            raise ValueError(f"Zone {zone_id} not found")
        f = MemoryFence(
            fence_id=self._next_id("fence"),
            zone_id=zone_id,
            threshold_mb=threshold_mb,
            allocated_mb=allocated_mb,
            spillover_zone=spillover,
        )
        self.memory_fences[f.fence_id] = f
        return f

    def update_memory_usage(self, fence_id: str, usage_mb: float) -> AnomalyRecord | None:
        f = self.memory_fences.get(fence_id)
        if not f:
            return None
        f.current_usage_mb = usage_mb
        if f.is_breached:
            a = AnomalyRecord(
                anomaly_id=self._next_id("anomaly"),
                zone_id=f.zone_id,
                severity=AnomalySeverity.HIGH,
                metric="memory_usage_pct",
                observed_value=f.usage_pct,
                threshold_value=100.0,
                description=f"Memory fence {fence_id} breached: {usage_mb:.1f}/{f.threshold_mb:.1f} MB",
            )
            a.compute_seal()
            self.anomalies[a.anomaly_id] = a
            return a
        return None

    # ── Traffic Shaping ──────────────────────────────────────────

    def create_traffic_fence(
        self, zone_id: str, max_pps: int, burst: int = 100
    ) -> TrafficShapingFence:
        z = self.get_zone(zone_id)
        if not z:
            raise ValueError(f"Zone {zone_id} not found")
        f = TrafficShapingFence(
            fence_id=self._next_id("fence"),
            zone_id=zone_id,
            max_packets_per_sec=max_pps,
            burst_capacity=burst,
        )
        self.traffic_fences[f.fence_id] = f
        return f

    # ── Kill Switches ────────────────────────────────────────────

    def create_kill_switch(
        self, zone_id: str, auto_arm: bool = True, cooldown: int = 300
    ) -> KillSwitch:
        z = self.get_zone(zone_id)
        if not z:
            raise ValueError(f"Zone {zone_id} not found")
        ks = KillSwitch(
            switch_id=self._next_id("switch"),
            zone_id=zone_id,
            auto_arm_on_breach=auto_arm,
            cooldown_seconds=cooldown,
            safety_client=self.safety_client,
        )
        self.kill_switches[ks.switch_id] = ks
        return ks

    def trigger_kill_switch(
        self, switch_id: str, reason: str | None = None
    ) -> dict[str, Any] | None:
        ks = self.kill_switches.get(switch_id)
        if not ks:
            raise KeyError(f"Kill switch {switch_id} not found")
        if not ks.trigger(reason=reason):
            return None
        self.update_zone_status(
            ks.zone_id,
            RegionStatus.LOCKED,
            triggered_by=f"kill_switch:{switch_id}",
        )
        return ks.last_daemon_response

    # ── Temporal Probes ──────────────────────────────────────────

    def send_probe(
        self, zone_id: str, origin: int, target: int, coherence_source: float, ttl: int = 10
    ) -> TemporalProbe:
        z = self.get_zone(zone_id)
        if not z:
            raise ValueError(f"Zone {zone_id} not found")
        p = TemporalProbe(
            probe_id=self._next_id("probe"),
            zone_id=zone_id,
            origin_substrate=origin,
            target_substrate=target,
            ttl_blocks=ttl,
            coherence_at_source=coherence_source,
        )
        p.compute_seal()
        self.temporal_probes[p.probe_id] = p
        return p

    def ack_probe(
        self, probe_id: str, coherence_target: float, latency_ms: float, hops: int
    ) -> bool:
        p = self.temporal_probes.get(probe_id)
        if not p:
            return False
        p.coherence_at_target = coherence_target
        p.latency_ms = latency_ms
        p.hops = hops
        p.is_ack = True
        return True

    # ── Anomaly Detection ────────────────────────────────────────

    def detect_anomaly(
        self,
        zone_id: str,
        metric: str,
        observed: float,
        threshold: float,
        severity: AnomalySeverity,
        description: str,
    ) -> AnomalyRecord:
        a = AnomalyRecord(
            anomaly_id=self._next_id("anomaly"),
            zone_id=zone_id,
            severity=severity,
            metric=metric,
            observed_value=observed,
            threshold_value=threshold,
            description=description,
        )
        a.compute_seal()
        self.anomalies[a.anomaly_id] = a
        return a

    def resolve_anomaly(self, anomaly_id: str) -> bool:
        a = self.anomalies.get(anomaly_id)
        if not a:
            return False
        a.resolved = True
        return True

    def get_active_anomalies(self) -> list[AnomalyRecord]:
        return [a for a in self.anomalies.values() if not a.resolved]

    # ── System Status ────────────────────────────────────────────

    def system_status(self) -> dict[str, Any]:
        len(self.memory_fences) + len(self.traffic_fences)
        breached = sum(1 for f in self.memory_fences.values() if f.is_breached)
        saturated = sum(1 for f in self.traffic_fences.values() if f.is_saturated)
        armed_ks = sum(1 for ks in self.kill_switches.values() if ks.armed)
        active_anomalies = len(self.get_active_anomalies())
        return {
            "zones": len(self.zones),
            "memory_fences": len(self.memory_fences),
            "traffic_fences": len(self.traffic_fences),
            "breached": breached,
            "saturated": saturated,
            "kill_switches": len(self.kill_switches),
            "armed_ks": armed_ks,
            "triggered_ks": sum(1 for ks in self.kill_switches.values() if ks.triggered),
            "probes_sent": len(self.temporal_probes),
            "probes_acked": sum(1 for p in self.temporal_probes.values() if p.is_ack),
            "witnesses": len(self.witnesses),
            "anomalies_total": len(self.anomalies),
            "anomalies_active": active_anomalies,
        }

    def generate_report(self) -> str:
        s = self.system_status()
        lines = [
            "989.z-KERNEL-ISOLATION-ENGINE",
            f"Zones: {s['zones']} | Fences: {s['memory_fences']}+{s['traffic_fences']}",
            f"Breached: {s['breached']} | Saturated: {s['saturated']}",
            f"Kill Switches: {s['armed_ks']} armed / {s['triggered_ks']} triggered",
            f"Probes: {s['probes_acked']}/{s['probes_sent']} acked",
            f"Anomalies: {s['anomalies_active']} active / {s['anomalies_total']} total",
            f"Witnesses: {s['witnesses']} transitions recorded",
        ]
        return "\n".join(lines)


__all__ = [
    "CanonicalSafetyDaemonClient",
    "DEFAULT_SAFETY_DAEMON_SOCKET",
    "SAFETY_DAEMON_SOCKET_ENV",
    "SafetyDaemonPropagationError",
    "KernelIsolationEngine",
    "ZonePartition",
    "ZoneType",
    "RegionStatus",
    "MemoryFence",
    "TrafficShapingFence",
    "KillSwitch",
    "TemporalProbe",
    "TransitionWitness",
    "AnomalyRecord",
    "AnomalySeverity",
    "FenceType",
    "SafetyEpochLease",
    "LeaseSignature",
    "SafetyLeaseError",
    "SafetyEpochLeaseVerifier",
    "SharedMemoryLeaseBus",
    "SAFETY_EPOCH_LEASE_DOMAIN",
    "SAFETY_EPOCH_LEASE_VERSION",
    "DEFAULT_MAX_CLOCK_SKEW_SECS",
    "DEFAULT_SAFETY_LEASE_BUS_PATH",
    "SAFETY_LEASE_BUS_PATH_ENV",
]
