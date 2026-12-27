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
    """Padrão de acesso à memória (AccessProfile) para um substrato da Catedral."""

    substrate_id: int
    working_set_kb: float
    access_pattern: str  # "sequential", "random", "strided"
    temporal_locality: float  # 0-1
    spatial_locality: float  # 0-1
    read_write_ratio: float  # 0-1 (0=all write, 1=all read)
    stride_bytes: int = 64
    num_threads: int = 1
    flops_per_element: float = 0.0
    bytes_per_element: int = 4

    def __post_init__(self) -> None:
        if self.flops_per_element < 0:
            raise ValueError("flops_per_element deve ser >= 0")
        if self.bytes_per_element <= 0:
            raise ValueError("bytes_per_element deve ser > 0")

    @property
    def operational_intensity(self) -> float:
        """Intensidade operacional em FLOPs/byte."""
        return self.flops_per_element / self.bytes_per_element


AccessProfile = MemoryAccessPattern


@dataclass(frozen=True)
class HardwareRooflineSpec:
    """Especificação Roofline do hardware (pico de computação e largura de banda)."""

    peak_tflops: float
    peak_bandwidth_gbps: float

    def __post_init__(self) -> None:
        if self.peak_tflops <= 0:
            raise ValueError("peak_tflops deve ser > 0")
        if self.peak_bandwidth_gbps <= 0:
            raise ValueError("peak_bandwidth_gbps deve ser > 0")

    @property
    def ridge_point(self) -> float:
        """Ponto de transição (peak_flops / peak_bw) em FLOPs/byte."""
        return (self.peak_tflops * 1000.0) / self.peak_bandwidth_gbps

    def is_memory_bound(self, operational_intensity: float) -> bool:
        """Retorna True se a intensidade operacional estiver abaixo do ridge point."""
        return operational_intensity < self.ridge_point

    def attainable_tflops(self, operational_intensity: float) -> float:
        """Desempenho atingível pelo modelo Roofline em TFLOP/s."""
        return min(self.peak_tflops, (operational_intensity * self.peak_bandwidth_gbps) / 1000.0)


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
    writebacks: int
    cache_hit_rate: float
    hit_rate: float
    ram_miss_rate: float
    avg_latency_cycles: float
    total_cycles: int
    bandwidth_gbps: float
    operational_intensity: float
    ridge_point: float
    attainable_tflops: float
    bound_criterion: str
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

    def __init__(
        self,
        roofline_spec: HardwareRooflineSpec | None = None,
        vram_hbm: CacheLevel | None = None,
    ) -> None:
        """Initialize the memory hierarchy model."""
        # Modern CPU cache hierarchy (2026)
        self.cache_hierarchy = [
            CacheLevel("L1d", 48, 4, 12, 64, False),  # Data cache
            CacheLevel("L1i", 32, 4, 8, 64, False),  # Instruction cache
            CacheLevel("L2", 1024, 12, 16, 64, False),  # Per-core
            CacheLevel("L3", 32768, 40, 16, 64, True),  # Shared (32MB)
        ]

        # Optional GPU/accelerator VRAM/HBM level
        self.vram_hbm: CacheLevel | None = vram_hbm
        if vram_hbm is not None:
            self.cache_hierarchy.append(vram_hbm)

        # Main memory
        self.ram_latency_cycles = 200
        self.ram_bandwidth_gbps = 51.2  # DDR5-6400
        self.peak_compute_gflops = 128.0  # 4 GHz * 32 FLOP/ciclo (Roofline)

        # Hardware Roofline specification (defaults to DDR5 CPU profile)
        self.roofline_spec: HardwareRooflineSpec = roofline_spec or HardwareRooflineSpec(
            peak_tflops=1.0,
            peak_bandwidth_gbps=self.ram_bandwidth_gbps,
        )

        # NUMA topology (for multi-socket systems)
        self.numa_nodes = 2
        self.numa_local_latency = 100  # cycles
        self.numa_remote_latency = 200  # cycles

        # Cathedral substrate memory profiles
        self.substrate_profiles: dict[int, MemoryAccessPattern] = {}

        # Estado simulado da cache (LRU O(1) determinístico por nível: line_addr -> dirty)
        self._cache_state: dict[str, OrderedDict[int, bool]] = {
            level.name: OrderedDict() for level in self._data_cache_levels()
        }

    def _data_cache_levels(self) -> list[CacheLevel]:
        """Retorna os níveis de cache de dados (exclui L1i; inclui VRAM_HBM se configurado)."""
        return [level for level in self.cache_hierarchy if level.name != "L1i"]

    @staticmethod
    def _max_lines(level: CacheLevel) -> int:
        """Capacidade máxima do nível de cache em linhas."""
        return max(1, (level.size_kb * 1024) // level.line_size_bytes)

    def _touch_cache_line(
        self,
        level_name: str,
        line_addr: int,
        is_write: bool,
        max_lines: int,
    ) -> tuple[int, bool] | None:
        """Atualiza posição LRU da linha e despeja a menos recentemente usada se exceder capacidade."""
        cache = self._cache_state[level_name]
        if line_addr in cache:
            cache.move_to_end(line_addr)
            if is_write:
                cache[line_addr] = True
            return None

        cache[line_addr] = is_write
        if len(cache) > max_lines:
            return cache.popitem(last=False)
        return None

    def _propagate_dirty_eviction(
        self,
        data_levels: list[CacheLevel],
        from_idx: int,
        evicted_line: int,
    ) -> tuple[bool, int]:
        """Propaga linha suja despejada para o próximo nível; retorna (writeback_ram, latencia)."""
        if from_idx + 1 < len(data_levels):
            next_level = data_levels[from_idx + 1]
            next_cache = self._cache_state[next_level.name]
            if evicted_line in next_cache:
                next_cache[evicted_line] = True
                return False, next_level.latency_cycles
        return True, self.ram_latency_cycles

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

        data_levels = self._data_cache_levels()
        max_lines_by_level = {level.name: self._max_lines(level) for level in data_levels}

        # Reinicia o estado da cache LRU para uma simulação limpa e determinística
        self._cache_state = {level.name: OrderedDict() for level in data_levels}
        rng = random.Random(seed)

        total_cycles = 0
        hits: dict[str, int] = {level.name: 0 for level in data_levels}
        hits["RAM"] = 0
        misses: dict[str, int] = {level.name: 0 for level in data_levels}
        reads = 0
        writes = 0
        dirty_evictions = 0
        writebacks = 0

        line_size = data_levels[0].line_size_bytes
        working_set_bytes = max(line_size, int(profile.working_set_kb * 1024))

        for i in range(num_accesses):
            if profile.access_pattern == "sequential":
                addr = (i * profile.bytes_per_element) % working_set_bytes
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

            # Consulta hierarquia LRU (L1d -> L2 -> L3 [-> VRAM_HBM] -> RAM) com custo de write-back
            hit_idx: int | None = None
            for idx, level in enumerate(data_levels):
                if line_addr in self._cache_state[level.name]:
                    hit_idx = idx
                    break

            if hit_idx is not None:
                hit_level = data_levels[hit_idx]
                hits[hit_level.name] += 1
                for miss_idx in range(hit_idx):
                    misses[data_levels[miss_idx].name] += 1
                latency = hit_level.latency_cycles

                self._touch_cache_line(
                    hit_level.name,
                    line_addr,
                    is_write=(is_write and hit_idx == 0),
                    max_lines=max_lines_by_level[hit_level.name],
                )
                for promo_idx in range(hit_idx - 1, -1, -1):
                    promo_level = data_levels[promo_idx]
                    evicted = self._touch_cache_line(
                        promo_level.name,
                        line_addr,
                        is_write=(is_write and promo_idx == 0),
                        max_lines=max_lines_by_level[promo_level.name],
                    )
                    if evicted is not None and evicted[1]:
                        dirty_evictions += 1
                        went_to_ram, wb_latency = self._propagate_dirty_eviction(
                            data_levels, promo_idx, evicted[0]
                        )
                        latency += wb_latency
                        if went_to_ram:
                            writebacks += 1
            else:
                hits["RAM"] += 1
                for level in data_levels:
                    misses[level.name] += 1
                latency = self.ram_latency_cycles

                for insert_idx in range(len(data_levels) - 1, -1, -1):
                    insert_level = data_levels[insert_idx]
                    evicted = self._touch_cache_line(
                        insert_level.name,
                        line_addr,
                        is_write=(is_write and insert_idx == 0),
                        max_lines=max_lines_by_level[insert_level.name],
                    )
                    if evicted is not None and evicted[1]:
                        dirty_evictions += 1
                        went_to_ram, wb_latency = self._propagate_dirty_eviction(
                            data_levels, insert_idx, evicted[0]
                        )
                        latency += wb_latency
                        if went_to_ram:
                            writebacks += 1

            total_cycles += latency

        # Métricas de cache excluindo RAM do numerador de cache_hit_rate / hit_rate
        cache_hits = sum(count for level_name, count in hits.items() if level_name != "RAM")
        cache_hit_rate = cache_hits / num_accesses if num_accesses > 0 else 0.0
        ram_miss_rate = hits["RAM"] / num_accesses if num_accesses > 0 else 0.0
        avg_latency = total_cycles / num_accesses if num_accesses > 0 else 0.0

        # Estimativa de largura de banda
        bytes_accessed = num_accesses * profile.bytes_per_element
        seconds = total_cycles / 4.0e9  # Frequência de referência: 4 GHz
        bandwidth_gbps = (bytes_accessed / seconds) / 1e9 if seconds > 0 else 0.0

        # Classificação Roofline (fallback para ram_miss_rate quando flops_per_element == 0)
        operational_intensity = profile.operational_intensity
        ridge_point = self.roofline_spec.ridge_point
        attainable_tflops = self.roofline_spec.attainable_tflops(operational_intensity)

        if profile.flops_per_element > 0:
            memory_bound = self.roofline_spec.is_memory_bound(operational_intensity)
            bound_criterion = "roofline"
        else:
            memory_bound = ram_miss_rate > 0.2
            bound_criterion = "ram_miss_rate"

        return {
            "substrate_id": substrate_id,
            "num_accesses": num_accesses,
            "hits": hits,
            "misses": misses,
            "reads": reads,
            "writes": writes,
            "dirty_evictions": dirty_evictions,
            "writebacks": writebacks,
            "cache_hit_rate": round(cache_hit_rate, 4),
            "hit_rate": round(cache_hit_rate, 4),
            "ram_miss_rate": round(ram_miss_rate, 4),
            "avg_latency_cycles": round(avg_latency, 2),
            "total_cycles": total_cycles,
            "bandwidth_gbps": round(bandwidth_gbps, 2),
            "operational_intensity": round(operational_intensity, 4),
            "ridge_point": round(ridge_point, 4),
            "attainable_tflops": round(attainable_tflops, 4),
            "bound_criterion": bound_criterion,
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
        oi = simulation.get("operational_intensity", 0.0)
        rp = simulation.get("ridge_point", "N/A")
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
            "  Operational Intensity: " + str(oi) + " FLOPs/byte (Ridge Point: " + str(rp) + ")",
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
