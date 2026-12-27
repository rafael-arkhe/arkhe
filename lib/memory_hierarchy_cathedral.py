#!/usr/bin/env python3
# substrate_967_memory_hierarchy_cathedral.py
# Substrato 967 — MEMORY-HIERARCHY-CATHEDRAL
# Integrating Drepper's memory knowledge with Cathedral architecture
# Arquiteto ORCID 0009-0005-2697-4668
# 2026-05-29

import random
from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum
from typing import TypedDict


class AccessPattern(Enum):
    SEQUENTIAL = "sequential"
    RANDOM = "random"
    STRIDED = "strided"


@dataclass
class CacheLevel:
    """Represents a level in the CPU cache hierarchy."""

    name: str
    size_kb: int
    latency_cycles: int
    associativity: int
    line_size_bytes: int = 64
    shared: bool = False


@dataclass
class MemoryAccessPattern:
    """Pattern of memory access for a Cathedral substrate."""

    substrate_id: int
    working_set_kb: float
    access_pattern: str  # "sequential", "random", "strided"
    temporal_locality: float  # 0-1
    spatial_locality: float  # 0-1
    read_write_ratio: float  # 0-1 (0=all write, 1=all read)
    stride_bytes: int = 64
    num_threads: int = 1


@dataclass
class AccessResult:
    """Result of a single memory access simulation."""

    cycle: int
    hit_level: str
    latency: int
    address: int
    is_write: bool


class SimulationError(TypedDict):
    """Erro retornado quando o substrato não está registrado."""

    error: str


class SimulationResult(TypedDict):
    """Contrato de métricas da simulação de acessos à hierarquia de memória."""

    substrate_id: int
    num_accesses: int
    hits: dict[str, int]
    misses: dict[str, int]
    reads: int
    writes: int
    dirty_evictions: int
    cache_hit_rate: float
    hit_rate: float
    ram_miss_rate: float
    avg_latency_cycles: float
    total_cycles: int
    bandwidth_gbps: float
    operational_intensity: float
    ridge_point: float
    memory_bound: bool
    working_set_kb: float
    access_pattern: str


class MemoryHierarchyCathedral:
    """
    Hierarquia de Memoria da Catedral — Substrato 967.

    Integra o conhecimento de Drepper ("What Every Programmer Should
    Know About Memory", 2007) com a arquitetura da Catedral.

    Cada substrato da Catedral e mapeado para a hierarquia de memoria
    do hardware, otimizando acesso, pre-fetching, e layout de dados
    para maximizar performance e minimizar latencia.

    Cross-links: 965 (Hamiltonian Cathedral), 960 (ARKHE-STACK),
    955 (Safe-Core-PQC), 276.2 (ARKHE-RTL), 260.2 (ARKHE-JAX)
    """

    def __init__(self):
        """Initialize the memory hierarchy model."""
        # Modern CPU cache hierarchy (2026)
        self.cache_hierarchy = [
            CacheLevel("L1d", 48, 4, 12, 64, False),  # Data cache
            CacheLevel("L1i", 32, 4, 8, 64, False),  # Instruction cache
            CacheLevel("L2", 1024, 12, 16, 64, False),  # Per-core
            CacheLevel("L3", 32768, 40, 16, 64, True),  # Shared (32MB)
        ]

        # Main memory
        self.ram_latency_cycles = 200
        self.ram_bandwidth_gbps = 51.2  # DDR5-6400
        self.peak_compute_gflops = 128.0  # 4 GHz * 32 FLOP/ciclo (Roofline)

        # NUMA topology (for multi-socket systems)
        self.numa_nodes = 2
        self.numa_local_latency = 100  # cycles
        self.numa_remote_latency = 200  # cycles

        # Cathedral substrate memory profiles
        self.substrate_profiles: dict[int, MemoryAccessPattern] = {}

        # Estado simulado da cache (LRU determinístico por nível: line_addr -> dirty)
        self._cache_state: dict[str, OrderedDict[int, bool]] = {
            "L1d": OrderedDict(),
            "L2": OrderedDict(),
            "L3": OrderedDict(),
        }

    def register_substrate(self, substrate_id: int, profile: MemoryAccessPattern):
        """Register a substrate's memory access pattern."""
        self.substrate_profiles[substrate_id] = profile

    def cache_footprint(self, substrate_id: int) -> dict:
        """
        Calculate cache footprint for a substrate.

        Returns which cache levels can hold the working set.
        """
        profile = self.substrate_profiles.get(substrate_id)
        if not profile:
            return {"error": "Substrate not registered"}

        working_set = profile.working_set_kb
        fits_in = []

        for cache in self.cache_hierarchy:
            if working_set <= cache.size_kb:
                fits_in.append(
                    {
                        "level": cache.name,
                        "size_kb": cache.size_kb,
                        "latency_cycles": cache.latency_cycles,
                        "hit_rate_estimate": self._estimate_hit_rate(profile, cache),
                    }
                )

        # RAM fallback
        if not fits_in:
            fits_in.append(
                {
                    "level": "RAM",
                    "size_kb": "unlimited",
                    "latency_cycles": self.ram_latency_cycles,
                    "hit_rate_estimate": 0.0,
                }
            )

        return {
            "substrate_id": substrate_id,
            "working_set_kb": working_set,
            "fits_in_cache_levels": fits_in,
            "optimal_cache": fits_in[0] if fits_in else None,
        }

    def _estimate_hit_rate(self, profile: MemoryAccessPattern, cache: CacheLevel) -> float:
        """Estimate cache hit rate based on access pattern."""
        base_hit_rate = 0.95  # Ideal sequential access

        # Adjust for access pattern
        pattern_penalty = {
            "sequential": 0.0,
            "strided": 0.15,
            "random": 0.40,
        }.get(profile.access_pattern, 0.2)

        # Adjust for locality
        locality_bonus = (profile.temporal_locality + profile.spatial_locality) / 2 * 0.1

        # Adjust for working set vs cache size
        size_ratio = profile.working_set_kb / cache.size_kb
        size_penalty = min(size_ratio * 0.3, 0.3)

        hit_rate = base_hit_rate - pattern_penalty + locality_bonus - size_penalty
        return max(0.0, min(1.0, hit_rate))

    def optimize_data_layout(self, substrate_id: int) -> dict:
        """
        Suggest data layout optimizations for a substrate.

        Based on Drepper's principles:
        - Structure of Arrays (SoA) vs Array of Structures (AoS)
        - Cache line alignment (64 bytes)
        - False sharing avoidance
        - Prefetching hints
        """
        profile = self.substrate_profiles.get(substrate_id)
        if not profile:
            return {"error": "Substrate not registered"}

        recommendations = []

        # Access pattern based recommendations
        if profile.access_pattern == "sequential":
            recommendations.append(
                {
                    "priority": "high",
                    "recommendation": "Use SoA (Structure of Arrays) layout",
                    "reason": "Sequential access benefits from spatial locality",
                    "expected_speedup": "2-5x",
                }
            )
            recommendations.append(
                {
                    "priority": "medium",
                    "recommendation": "Enable hardware prefetching",
                    "reason": "Sequential patterns are easily predicted",
                    "expected_speedup": "1.5-2x",
                }
            )

        elif profile.access_pattern == "random":
            recommendations.append(
                {
                    "priority": "high",
                    "recommendation": "Use AoS (Array of Structures) layout",
                    "reason": "Random access benefits from co-located fields",
                    "expected_speedup": "1.5-3x",
                }
            )
            recommendations.append(
                {
                    "priority": "high",
                    "recommendation": "Implement software prefetching",
                    "reason": "Hardware prefetcher ineffective for random access",
                    "expected_speedup": "1.2-1.5x",
                }
            )

        elif profile.access_pattern == "strided":
            recommendations.append(
                {
                    "priority": "high",
                    "recommendation": "Use SoA with stride-aware prefetching",
                    "reason": "Strided access needs software prefetch distance tuning",
                    "expected_speedup": "2-4x",
                }
            )

        # Working set size recommendations
        if profile.working_set_kb > self.cache_hierarchy[-1].size_kb:
            recommendations.append(
                {
                    "priority": "critical",
                    "recommendation": "Implement tiling/blocking",
                    "reason": "Working set exceeds L3 cache capacity",
                    "expected_speedup": "3-10x",
                }
            )

        # NUMA recommendations
        if profile.working_set_kb > 1024:  # > 1MB
            recommendations.append(
                {
                    "priority": "medium",
                    "recommendation": "Pin threads to NUMA nodes",
                    "reason": "Large working set benefits from local memory",
                    "expected_speedup": "1.5-2x",
                }
            )

        # False sharing for multi-threaded substrates
        if profile.read_write_ratio < 0.9 and profile.num_threads > 1:
            recommendations.append(
                {
                    "priority": "high",
                    "recommendation": "Pad structures to 64-byte cache lines",
                    "reason": "Avoid false sharing between cores",
                    "expected_speedup": "2-10x (multi-threaded)",
                }
            )

        # Read-heavy optimization
        if profile.read_write_ratio > 0.95:
            recommendations.append(
                {
                    "priority": "medium",
                    "recommendation": "Use non-temporal stores for writes",
                    "reason": "Read-heavy workloads should not pollute cache with writes",
                    "expected_speedup": "1.2-1.5x",
                }
            )

        return {
            "substrate_id": substrate_id,
            "access_pattern": profile.access_pattern,
            "working_set_kb": profile.working_set_kb,
            "recommendations": recommendations,
        }

    def _insert_lru_line(
        self,
        level_name: str,
        line_addr: int,
        is_dirty: bool,
        max_lines: int,
    ) -> bool:
        """Insere ou promove uma linha na cache LRU e retorna True se despejou linha suja."""
        cache = self._cache_state[level_name]
        if line_addr in cache:
            cache.move_to_end(line_addr)
            if is_dirty:
                cache[line_addr] = True
            return False

        evicted_dirty = False
        if len(cache) >= max_lines:
            _, was_dirty = cache.popitem(last=False)
            evicted_dirty = was_dirty
        cache[line_addr] = is_dirty
        return evicted_dirty

    def simulate_access(
        self,
        substrate_id: int,
        num_accesses: int = 10000,
        seed: int | None = None,
    ) -> SimulationResult | SimulationError:
        """
        Simulate memory accesses and report performance metrics.
        """
        profile = self.substrate_profiles.get(substrate_id)
        if not profile:
            return {"error": "Substrate not registered"}

        # Reinicia o estado da cache LRU para uma simulação limpa e determinística
        self._cache_state = {
            "L1d": OrderedDict(),
            "L2": OrderedDict(),
            "L3": OrderedDict(),
        }
        rng = random.Random(seed)

        levels = {level.name: level for level in self.cache_hierarchy}
        l1d = levels["L1d"]
        l2 = levels["L2"]
        l3 = levels["L3"]

        line_size = l1d.line_size_bytes
        max_l1d_lines = max(1, (l1d.size_kb * 1024) // line_size)
        max_l2_lines = max(1, (l2.size_kb * 1024) // line_size)
        max_l3_lines = max(1, (l3.size_kb * 1024) // line_size)

        total_cycles = 0
        hits = {"L1d": 0, "L2": 0, "L3": 0, "RAM": 0}
        misses = {"L1d": 0, "L2": 0, "L3": 0}
        reads = 0
        writes = 0
        dirty_evictions = 0
        ram_writebacks = 0

        working_set_bytes = max(line_size, int(profile.working_set_kb * 1024))
        sequential_word_bytes = 8

        for i in range(num_accesses):
            if profile.access_pattern == "sequential":
                addr = (i * sequential_word_bytes) % working_set_bytes
            elif profile.access_pattern == "strided":
                addr = (i * profile.stride_bytes) % working_set_bytes
            else:  # random
                addr = rng.randint(0, working_set_bytes - 1)

            line_addr = addr // line_size

            # Contabiliza leitura vs escrita conforme read_write_ratio
            is_write = rng.random() >= profile.read_write_ratio
            if is_write:
                writes += 1
            else:
                reads += 1

            # Consulta hierarquia LRU (L1d -> L2 -> L3 -> RAM) com custo de write-back
            if line_addr in self._cache_state["L1d"]:
                hits["L1d"] += 1
                latency = l1d.latency_cycles
                self._cache_state["L1d"].move_to_end(line_addr)
                if is_write:
                    self._cache_state["L1d"][line_addr] = True
            elif line_addr in self._cache_state["L2"]:
                hits["L2"] += 1
                misses["L1d"] += 1
                latency = l2.latency_cycles
                self._cache_state["L2"].move_to_end(line_addr)
                if is_write:
                    self._cache_state["L2"][line_addr] = True
                if self._insert_lru_line("L1d", line_addr, is_write, max_l1d_lines):
                    dirty_evictions += 1
                    latency += l2.latency_cycles
            elif line_addr in self._cache_state["L3"]:
                hits["L3"] += 1
                misses["L1d"] += 1
                misses["L2"] += 1
                latency = l3.latency_cycles
                self._cache_state["L3"].move_to_end(line_addr)
                if is_write:
                    self._cache_state["L3"][line_addr] = True
                if self._insert_lru_line("L2", line_addr, is_write, max_l2_lines):
                    dirty_evictions += 1
                    latency += l3.latency_cycles
                if self._insert_lru_line("L1d", line_addr, is_write, max_l1d_lines):
                    dirty_evictions += 1
                    latency += l2.latency_cycles
            else:
                hits["RAM"] += 1
                misses["L1d"] += 1
                misses["L2"] += 1
                misses["L3"] += 1
                latency = self.ram_latency_cycles
                if self._insert_lru_line("L3", line_addr, is_write, max_l3_lines):
                    dirty_evictions += 1
                    ram_writebacks += 1
                    latency += self.ram_latency_cycles
                if self._insert_lru_line("L2", line_addr, is_write, max_l2_lines):
                    dirty_evictions += 1
                    latency += l3.latency_cycles
                if self._insert_lru_line("L1d", line_addr, is_write, max_l1d_lines):
                    dirty_evictions += 1
                    latency += l2.latency_cycles

            total_cycles += latency

        # Métricas de cache excluindo RAM do numerador de cache_hit_rate
        cache_hits = hits["L1d"] + hits["L2"] + hits["L3"]
        cache_hit_rate = cache_hits / num_accesses if num_accesses > 0 else 0.0
        ram_miss_rate = hits["RAM"] / num_accesses if num_accesses > 0 else 0.0
        avg_latency = total_cycles / num_accesses if num_accesses > 0 else 0.0

        # Estimativa de largura de banda e modelo Roofline (intensidade operacional vs ridge point)
        bytes_accessed = num_accesses * line_size
        seconds = total_cycles / 4.0e9  # Frequência de referência: 4 GHz
        bandwidth_gbps = (bytes_accessed / seconds) / 1e9 if seconds > 0 else 0.0

        ridge_point = self.peak_compute_gflops / self.ram_bandwidth_gbps
        ram_bytes = (hits["RAM"] + ram_writebacks) * line_size
        ops_per_access = 8.0
        if num_accesses == 0:
            operational_intensity = 0.0
        elif ram_bytes == 0:
            operational_intensity = float("inf")
        else:
            operational_intensity = (num_accesses * ops_per_access) / ram_bytes

        memory_bound = ram_miss_rate > 0.05 and operational_intensity < ridge_point

        return {
            "substrate_id": substrate_id,
            "num_accesses": num_accesses,
            "hits": hits,
            "misses": misses,
            "reads": reads,
            "writes": writes,
            "dirty_evictions": dirty_evictions,
            "cache_hit_rate": round(cache_hit_rate, 4),
            "hit_rate": round(cache_hit_rate, 4),
            "ram_miss_rate": round(ram_miss_rate, 4),
            "avg_latency_cycles": round(avg_latency, 2),
            "total_cycles": total_cycles,
            "bandwidth_gbps": round(bandwidth_gbps, 2),
            "operational_intensity": round(operational_intensity, 4),
            "ridge_point": round(ridge_point, 4),
            "memory_bound": memory_bound,
            "working_set_kb": profile.working_set_kb,
            "access_pattern": profile.access_pattern,
        }

    def compare_substrates(self, substrate_ids: list[int]) -> dict:
        """Compare memory performance across multiple substrates."""
        results = []
        for sid in substrate_ids:
            sim = self.simulate_access(sid, num_accesses=5000)
            if "error" not in sim:
                results.append(
                    {
                        "substrate_id": sid,
                        "hit_rate": sim["hit_rate"],
                        "avg_latency": sim["avg_latency_cycles"],
                        "bandwidth": sim["bandwidth_gbps"],
                        "memory_bound": sim["memory_bound"],
                    }
                )

        # Rank by efficiency (hit_rate / avg_latency)
        results.sort(key=lambda x: x["hit_rate"] / max(x["avg_latency"], 1), reverse=True)

        return {
            "comparison": results,
            "best_efficiency": results[0] if results else None,
            "worst_efficiency": results[-1] if results else None,
        }

    def generate_memory_report(self, substrate_id: int) -> str:
        """Generate a human-readable memory performance report."""
        footprint = self.cache_footprint(substrate_id)
        optimization = self.optimize_data_layout(substrate_id)
        simulation = self.simulate_access(substrate_id, num_accesses=10000)

        ws = footprint.get("working_set_kb", "N/A")
        oc = footprint.get("optimal_cache", {})
        oc_level = oc.get("level", "N/A") if isinstance(oc, dict) else "N/A"
        hr = simulation.get("hit_rate", "N/A")
        al = simulation.get("avg_latency_cycles", "N/A")
        bw = simulation.get("bandwidth_gbps", "N/A")
        mb = simulation.get("memory_bound", False)
        mb_str = "YES" if mb else "NO"

        report_lines = [
            "=" * 70,
            "  ARKHE CATHEDRAL — MEMORY HIERARCHY REPORT  Substrato " + str(substrate_id),
            "=" * 70,
            "  CACHE FOOTPRINT",
            "  ---------------",
            "  Working Set: " + str(ws) + " KB",
            "  Optimal Cache: " + str(oc_level),
            "",
            "  SIMULATION RESULTS (10K accesses)",
            "  ---------------------------------",
            "  Hit Rate: " + str(hr),
            "  Avg Latency: " + str(al) + " cycles",
            "  Bandwidth: " + str(bw) + " GB/s",
            "  Memory Bound: " + mb_str,
            "",
            "  OPTIMIZATION RECOMMENDATIONS",
            "  ----------------------------",
        ]

        for rec in optimization.get("recommendations", []):
            report_lines.append("  [" + rec["priority"].upper() + "] " + rec["recommendation"])
            report_lines.append(
                "          -> " + rec["reason"] + " (speedup: " + rec["expected_speedup"] + ")"
            )

        report_lines.append("=" * 70)

        return "\n".join(report_lines)

    def drepper_rules_summary(self) -> dict:
        """Return Drepper's key rules as Cathedral principles."""
        return {
            "principle_1": {
                "rule": "RAM is slow, CPU caches are fast",
                "cathedral_mapping": "Map substrate working set to appropriate cache level",
                "substrates": [965, 960, 276],
            },
            "principle_2": {
                "rule": "Cache lines are 64 bytes — align data",
                "cathedral_mapping": "All Cathedral data structures are 64-byte aligned",
                "substrates": [955, 276.2],
            },
            "principle_3": {
                "rule": "Avoid false sharing in multi-threading",
                "cathedral_mapping": "Agent threads (266) use padded structures",
                "substrates": [266, 268, 276.1],
            },
            "principle_4": {
                "rule": "Sequential access is cache-friendly",
                "cathedral_mapping": "Tensor operations (260) use SoA layout",
                "substrates": [260, 260.2, 276.1],
            },
            "principle_5": {
                "rule": "NUMA: memory is not uniform",
                "cathedral_mapping": "Pin GB300 cluster threads to local HBM",
                "substrates": [276.1, 276.2, 267],
            },
            "principle_6": {
                "rule": "Prefetching hides latency",
                "cathedral_mapping": "ARKHE-RTL (276.2) implements hardware prefetch",
                "substrates": [276.2, 955],
            },
        }


# =====================================================================
# DEMONSTRATION / SELF-TEST
# =====================================================================


def main():
    cathedral = MemoryHierarchyCathedral()

    # Register example substrates from the Cathedral ecosystem
    substrates = [
        MemoryAccessPattern(
            substrate_id=260,
            working_set_kb=2048,
            access_pattern="sequential",
            temporal_locality=0.9,
            spatial_locality=0.95,
            read_write_ratio=0.8,
            num_threads=8,
        ),
        MemoryAccessPattern(
            substrate_id=276,
            working_set_kb=512,
            access_pattern="random",
            temporal_locality=0.3,
            spatial_locality=0.2,
            read_write_ratio=0.5,
            num_threads=128,
        ),
        MemoryAccessPattern(
            substrate_id=955,
            working_set_kb=64,
            access_pattern="strided",
            temporal_locality=0.7,
            spatial_locality=0.6,
            read_write_ratio=0.99,
            stride_bytes=128,
            num_threads=4,
        ),
    ]

    for s in substrates:
        cathedral.register_substrate(s.substrate_id, s)

    print("=" * 70)
    print("  ARKHE CATHEDRAL — SUBSTRATO 967: MEMORY HIERARCHY")
    print("  Drepper Integration + Cathedral Architecture")
    print("=" * 70)

    for s in substrates:
        print(cathedral.generate_memory_report(s.substrate_id))

    # Compare all
    print("\n  COMPARATIVE ANALYSIS")
    print("  " + "-" * 66)
    comparison = cathedral.compare_substrates([260, 276, 955])
    for r in comparison["comparison"]:
        print(
            "    Substrato " + str(r["substrate_id"]) + ": hit_rate=" + str(r["hit_rate"]) + ", "
            "latency=" + str(r["avg_latency"]) + "c, bandwidth=" + str(r["bandwidth"]) + " GB/s"
        )

    print("\n    Best Efficiency: Substrato " + str(comparison["best_efficiency"]["substrate_id"]))
    print("    Worst Efficiency: Substrato " + str(comparison["worst_efficiency"]["substrate_id"]))

    # Drepper rules
    print("\n  DREPPER RULES -> CATHEDRAL MAPPING")
    print("  " + "-" * 66)
    rules = cathedral.drepper_rules_summary()
    for key, rule in rules.items():
        print("    " + rule["rule"])
        print("      -> " + rule["cathedral_mapping"])
        print("      -> Substratos: " + str(rule["substrates"]))
        print()

    print("=" * 70)
    print("  Seal: 967-MEMORY-HIERARCHY-CATHEDRAL-DREPPER-2026-05-29")
    print("  Arquiteto ORCID: 0009-0005-2697-4668")
    print("=" * 70)


if __name__ == "__main__":
    main()
