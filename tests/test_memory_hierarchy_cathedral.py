"""Tests for Substrate 967 — Memory Hierarchy Cathedral."""

import random

import pytest

from lib.memory_hierarchy_cathedral import (
    MemoryAccessPattern,
    MemoryHierarchyCathedral,
    SimulationResult,
)


@pytest.fixture
def cathedral():
    return MemoryHierarchyCathedral()


@pytest.fixture
def registered_substrates(cathedral):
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
    return cathedral


class TestMemoryHierarchyCathedral:
    def test_cache_levels(self, cathedral):
        assert len(cathedral.cache_hierarchy) == 4
        assert cathedral.cache_hierarchy[0].name == "L1d"
        assert cathedral.cache_hierarchy[-1].name == "L3"

    def test_ram_specs(self, cathedral):
        assert cathedral.ram_latency_cycles == 200
        assert cathedral.ram_bandwidth_gbps == 51.2

    def test_register_substrate(self, cathedral):
        p = MemoryAccessPattern(1, 64, "sequential", 0.9, 0.9, 0.8)
        cathedral.register_substrate(1, p)
        assert 1 in cathedral.substrate_profiles

    def test_cache_footprint_small_working_set(self, cathedral):
        p = MemoryAccessPattern(1, 32, "sequential", 1.0, 1.0, 1.0)
        cathedral.register_substrate(1, p)
        fp = cathedral.cache_footprint(1)
        assert "error" not in fp
        assert fp["optimal_cache"]["level"] == "L1d"

    def test_cache_footprint_large_working_set(self, cathedral):
        p = MemoryAccessPattern(1, 65536, "sequential", 0.5, 0.5, 0.5)
        cathedral.register_substrate(1, p)
        fp = cathedral.cache_footprint(1)
        assert fp["optimal_cache"]["level"] == "RAM"

    def test_cache_footprint_unregistered(self, cathedral):
        fp = cathedral.cache_footprint(999)
        assert "error" in fp

    @pytest.mark.parametrize(
        "pattern,expected_min_hit",
        [
            ("sequential", 0.50),
            ("strided", 0.35),
            ("random", 0.20),
        ],
    )
    def test_estimate_hit_rate_patterns(self, cathedral, pattern, expected_min_hit):
        p = MemoryAccessPattern(1, 16, pattern, 0.8, 0.8, 0.5)
        hr = cathedral._estimate_hit_rate(p, cathedral.cache_hierarchy[0])
        assert hr >= expected_min_hit

    def test_optimize_data_layout_sequential(self, registered_substrates):
        opt = registered_substrates.optimize_data_layout(260)
        assert opt["access_pattern"] == "sequential"
        recs = [r["recommendation"] for r in opt["recommendations"]]
        assert any("SoA" in r for r in recs)

    def test_optimize_data_layout_random(self, registered_substrates):
        opt = registered_substrates.optimize_data_layout(276)
        assert opt["access_pattern"] == "random"
        recs = [r["recommendation"] for r in opt["recommendations"]]
        assert any("AoS" in r for r in recs)

    def test_optimize_data_layout_strided(self, registered_substrates):
        opt = registered_substrates.optimize_data_layout(955)
        assert opt["access_pattern"] == "strided"
        recs = [r["recommendation"] for r in opt["recommendations"]]
        assert any("SoA" in r for r in recs)

    def test_optimize_data_layout_critical_tiling(self, cathedral):
        p = MemoryAccessPattern(1, 65536, "sequential", 0.5, 0.5, 0.5)
        cathedral.register_substrate(1, p)
        opt = cathedral.optimize_data_layout(1)
        recs = [r["recommendation"] for r in opt["recommendations"]]
        assert any("tiling" in r.lower() or "blocking" in r.lower() for r in recs)

    def test_optimize_layout_unregistered(self, cathedral):
        opt = cathedral.optimize_data_layout(999)
        assert "error" in opt

    def test_simulate_access_sequential(self, registered_substrates):
        sim = registered_substrates.simulate_access(260, num_accesses=1000)
        assert sim["hit_rate"] > 0.7
        assert sim["num_accesses"] == 1000

    def test_simulate_access_random(self, registered_substrates):
        sim = registered_substrates.simulate_access(276, num_accesses=1000)
        assert sim["num_accesses"] == 1000
        assert sim["avg_latency_cycles"] > 0

    def test_simulate_access_strided(self, registered_substrates):
        sim = registered_substrates.simulate_access(955, num_accesses=1000)
        assert sim["num_accesses"] == 1000

    def test_simulate_access_unregistered(self, cathedral):
        sim = cathedral.simulate_access(999)
        assert "error" in sim

    def test_simulate_access_thrashing_is_memory_bound_and_low_hit_rate(self, cathedral):
        """Regressão: thrashing aleatório de 512 MiB deve ter hit_rate baixo e memory_bound=True."""
        profile = MemoryAccessPattern(
            substrate_id=967,
            working_set_kb=512 * 1024,  # 512 MiB >> L3 (32 MiB)
            access_pattern="random",
            temporal_locality=0.05,
            spatial_locality=0.05,
            read_write_ratio=0.7,
        )
        cathedral.register_substrate(967, profile)
        sim: SimulationResult = cathedral.simulate_access(967, num_accesses=10000, seed=42)

        assert sim["cache_hit_rate"] < 0.05
        assert sim["hit_rate"] == sim["cache_hit_rate"]
        assert sim["ram_miss_rate"] > 0.95
        assert sim["cache_hit_rate"] + sim["ram_miss_rate"] == pytest.approx(1.0, abs=1e-3)
        assert sim["operational_intensity"] < sim["ridge_point"]
        assert sim["memory_bound"] is True

    def test_simulate_access_l1_resident_is_not_memory_bound(self, cathedral):
        """Conjunto de trabalho residente em L1d não deve ser classificado como memory_bound."""
        profile = MemoryAccessPattern(
            substrate_id=968,
            working_set_kb=16,  # 16 KiB < L1d (48 KiB)
            access_pattern="sequential",
            temporal_locality=1.0,
            spatial_locality=1.0,
            read_write_ratio=0.9,
        )
        cathedral.register_substrate(968, profile)
        sim = cathedral.simulate_access(968, num_accesses=10000, seed=7)

        assert sim["cache_hit_rate"] > 0.95
        assert sim["ram_miss_rate"] < 0.05
        assert sim["memory_bound"] is False

    def test_simulate_access_seed_determinism_and_rng_isolation(self, registered_substrates):
        """O parâmetro seed deve garantir determinismo sem mutar o estado global de random."""
        random.seed(12345)
        expected_global_state = random.getstate()

        sim_a = registered_substrates.simulate_access(276, num_accesses=2000, seed=99)
        assert random.getstate() == expected_global_state

        sim_b = registered_substrates.simulate_access(276, num_accesses=2000, seed=99)
        assert sim_a == sim_b

    def test_simulate_access_read_write_and_dirty_evictions(self, cathedral):
        """Escritas devem contabilizar dirty_evictions e aumentar total_cycles por write-back."""
        read_only = MemoryAccessPattern(
            substrate_id=970,
            working_set_kb=128,  # Excede L1d (48 KiB) para forçar despejos
            access_pattern="strided",
            temporal_locality=0.5,
            spatial_locality=0.5,
            read_write_ratio=1.0,
            stride_bytes=64,
        )
        write_only = MemoryAccessPattern(
            substrate_id=971,
            working_set_kb=128,
            access_pattern="strided",
            temporal_locality=0.5,
            spatial_locality=0.5,
            read_write_ratio=0.0,
            stride_bytes=64,
        )
        cathedral.register_substrate(970, read_only)
        cathedral.register_substrate(971, write_only)

        sim_ro = cathedral.simulate_access(970, num_accesses=3000, seed=13)
        sim_wo = cathedral.simulate_access(971, num_accesses=3000, seed=13)

        assert sim_ro["reads"] == 3000
        assert sim_ro["writes"] == 0
        assert sim_ro["dirty_evictions"] == 0

        assert sim_wo["reads"] == 0
        assert sim_wo["writes"] == 3000
        assert sim_wo["dirty_evictions"] > 0
        assert sim_wo["total_cycles"] > sim_ro["total_cycles"]

    def test_compare_substrates(self, registered_substrates):
        comp = registered_substrates.compare_substrates([260, 276, 955])
        assert len(comp["comparison"]) == 3
        assert comp["best_efficiency"] is not None
        assert comp["worst_efficiency"] is not None

    def test_generate_memory_report(self, registered_substrates):
        report = registered_substrates.generate_memory_report(260)
        assert "Substrato 260" in report
        assert "OPTIMIZATION RECOMMENDATIONS" in report
        assert "CACHE FOOTPRINT" in report

    def test_drepper_rules_summary(self, cathedral):
        rules = cathedral.drepper_rules_summary()
        assert len(rules) == 6
        for key, rule in rules.items():
            assert "rule" in rule
            assert "cathedral_mapping" in rule
            assert "substrates" in rule
