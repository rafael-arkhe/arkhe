"""Tests for Substrate 967 — Memory Hierarchy Cathedral."""

import random

import pytest

from lib.memory_hierarchy_cathedral import (
    AccessProfile,
    CacheLevel,
    HardwareRooflineSpec,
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

    def test_roofline_classifies_gemv_memory_bound_and_gemm_compute_bound(self):
        """Guardrail #1: Roofline classifica GEMV como memory-bound e GEMM como compute-bound."""
        h100_spec = HardwareRooflineSpec(peak_tflops=989.0, peak_bandwidth_gbps=3350.0)
        cathedral = MemoryHierarchyCathedral(roofline_spec=h100_spec)

        # GEMV FP32: 2 FLOPs por elemento / 4 bytes = 0.5 FLOPs/byte << ridge_point (~295.22)
        gemv = AccessProfile(
            substrate_id=1001,
            working_set_kb=4096,
            access_pattern="sequential",
            temporal_locality=0.2,
            spatial_locality=0.95,
            read_write_ratio=0.9,
            flops_per_element=2.0,
            bytes_per_element=4,
        )
        # GEMM FP32 bloqueado: 2000 FLOPs por elemento / 4 bytes = 500.0 FLOPs/byte > ridge_point (~295.22)
        gemm = AccessProfile(
            substrate_id=1002,
            working_set_kb=4096,
            access_pattern="sequential",
            temporal_locality=0.95,
            spatial_locality=0.95,
            read_write_ratio=0.9,
            flops_per_element=2000.0,
            bytes_per_element=4,
        )
        cathedral.register_substrate(gemv.substrate_id, gemv)
        cathedral.register_substrate(gemm.substrate_id, gemm)

        gemv_sim = cathedral.simulate_access(gemv.substrate_id, num_accesses=500, seed=42)
        gemm_sim = cathedral.simulate_access(gemm.substrate_id, num_accesses=500, seed=42)

        assert gemv_sim["bound_criterion"] == "roofline"
        assert gemv_sim["operational_intensity"] == pytest.approx(0.5)
        assert gemv_sim["ridge_point"] == pytest.approx(h100_spec.ridge_point, rel=1e-4)
        assert gemv_sim["operational_intensity"] < gemv_sim["ridge_point"]
        assert gemv_sim["memory_bound"] is True

        assert gemm_sim["bound_criterion"] == "roofline"
        assert gemm_sim["operational_intensity"] == pytest.approx(500.0)
        assert gemm_sim["operational_intensity"] >= gemm_sim["ridge_point"]
        assert gemm_sim["memory_bound"] is False
        assert gemm_sim["attainable_tflops"] == pytest.approx(h100_spec.peak_tflops)

    def test_hit_rate_excludes_ram_misses(self, cathedral):
        """Acessos que vão à RAM não podem ser contados como hits de cache."""
        streaming_64b = AccessProfile(
            substrate_id=1010,
            working_set_kb=65536,  # 64 MB > L3 (32 MB)
            access_pattern="sequential",
            temporal_locality=0.0,
            spatial_locality=0.0,
            read_write_ratio=1.0,
            bytes_per_element=64,  # 1 linha inteira por acesso -> 100% miss compulsório
        )
        cathedral.register_substrate(streaming_64b.substrate_id, streaming_64b)
        sim = cathedral.simulate_access(streaming_64b.substrate_id, num_accesses=500, seed=42)

        assert sim["hits"]["RAM"] == 500
        assert sim["hit_rate"] == 0.0
        assert sim["ram_miss_rate"] == 1.0
        assert sim["hit_rate"] + sim["ram_miss_rate"] == pytest.approx(1.0)

    def test_lru_evicts_least_recently_used_line(self, cathedral):
        """LRU real mantém linha re-acessada recentemente e despeja a menos usada."""
        max_l1 = cathedral._max_lines(cathedral.cache_hierarchy[0])  # 768 linhas
        # Preenche L1d com linhas 0..max_l1-1
        for line in range(max_l1):
            evicted = cathedral._touch_cache_line("L1d", line, is_write=False, max_lines=max_l1)
            assert evicted is None

        # Re-acessa linha 0 (move para MRU); agora linha 1 passa a ser LRU
        evicted = cathedral._touch_cache_line("L1d", 0, is_write=False, max_lines=max_l1)
        assert evicted is None

        # Inserção da linha max_l1 deve despejar linha 1 (LRU), preservando linha 0
        evicted = cathedral._touch_cache_line("L1d", max_l1, is_write=False, max_lines=max_l1)
        assert evicted == (1, False)
        assert 0 in cathedral._cache_state["L1d"]
        assert 1 not in cathedral._cache_state["L1d"]

    def test_memory_bound_fallback_uses_ram_miss_rate_when_flops_zero(self, cathedral):
        """Quando flops_per_element == 0, memory_bound usa ram_miss_rate (sem inversão)."""
        l1_resident = AccessProfile(
            substrate_id=1020,
            working_set_kb=16,  # Cabe em L1d (48 KB)
            access_pattern="sequential",
            temporal_locality=0.95,
            spatial_locality=0.95,
            read_write_ratio=1.0,
            flops_per_element=0.0,
            bytes_per_element=4,
        )
        ram_thrashing = AccessProfile(
            substrate_id=1021,
            working_set_kb=65536,  # 64 MB > L3 (32 MB)
            access_pattern="random",
            temporal_locality=0.0,
            spatial_locality=0.0,
            read_write_ratio=1.0,
            flops_per_element=0.0,
            bytes_per_element=64,
        )
        cathedral.register_substrate(l1_resident.substrate_id, l1_resident)
        cathedral.register_substrate(ram_thrashing.substrate_id, ram_thrashing)

        sim_l1 = cathedral.simulate_access(l1_resident.substrate_id, num_accesses=1000, seed=42)
        sim_ram = cathedral.simulate_access(ram_thrashing.substrate_id, num_accesses=1000, seed=42)

        assert sim_l1["bound_criterion"] == "ram_miss_rate"
        assert sim_l1["ram_miss_rate"] <= 0.2
        assert sim_l1["memory_bound"] is False

        assert sim_ram["bound_criterion"] == "ram_miss_rate"
        assert sim_ram["ram_miss_rate"] > 0.2
        assert sim_ram["memory_bound"] is True

    def test_read_write_ratio_tracks_reads_writes_and_writebacks(self):
        """read_write_ratio controla leituras, escritas e penalidade de write-back sujo."""
        # Cache pequeno para forçar despejos sujos do último nível para a RAM
        cathedral = MemoryHierarchyCathedral()
        cathedral.cache_hierarchy = [
            CacheLevel("L1d", 1, 4, 4, 64, False),  # 16 linhas
            CacheLevel("L1i", 1, 4, 4, 64, False),
            CacheLevel("L2", 2, 12, 8, 64, False),  # 32 linhas
            CacheLevel("L3", 4, 40, 8, 64, True),  # 64 linhas
        ]

        read_only = AccessProfile(
            substrate_id=1030,
            working_set_kb=16,  # 256 linhas > L3 (64 linhas)
            access_pattern="sequential",
            temporal_locality=0.1,
            spatial_locality=0.5,
            read_write_ratio=1.0,
            bytes_per_element=64,
        )
        write_only = AccessProfile(
            substrate_id=1031,
            working_set_kb=16,
            access_pattern="sequential",
            temporal_locality=0.1,
            spatial_locality=0.5,
            read_write_ratio=0.0,
            bytes_per_element=64,
        )
        cathedral.register_substrate(read_only.substrate_id, read_only)
        cathedral.register_substrate(write_only.substrate_id, write_only)

        sim_ro = cathedral.simulate_access(read_only.substrate_id, num_accesses=200, seed=42)
        sim_wo = cathedral.simulate_access(write_only.substrate_id, num_accesses=200, seed=42)

        assert sim_ro["reads"] == 200
        assert sim_ro["writes"] == 0
        assert sim_ro["writebacks"] == 0

        assert sim_wo["reads"] == 0
        assert sim_wo["writes"] == 200
        assert sim_wo["writebacks"] > 0
        assert sim_wo["total_cycles"] > sim_ro["total_cycles"]

    def test_optional_vram_hbm_level(self):
        """Nível opcional VRAM_HBM integra footprint e simulação sem quebrar o padrão CPU."""
        hbm3 = CacheLevel(
            "VRAM_HBM",
            size_kb=131072,
            latency_cycles=120,
            associativity=16,
            line_size_bytes=64,
            shared=True,
        )
        h100_spec = HardwareRooflineSpec(peak_tflops=989.0, peak_bandwidth_gbps=3350.0)
        cathedral = MemoryHierarchyCathedral(roofline_spec=h100_spec, vram_hbm=hbm3)

        assert cathedral.cache_hierarchy[-1].name == "VRAM_HBM"
        profile = AccessProfile(
            substrate_id=1040,
            working_set_kb=65536,  # 64 MB: excede L3 (32 MB), cabe em VRAM_HBM (128 MB)
            access_pattern="sequential",
            temporal_locality=0.8,
            spatial_locality=0.9,
            read_write_ratio=0.9,
            flops_per_element=4.0,
            bytes_per_element=4,
        )
        cathedral.register_substrate(profile.substrate_id, profile)

        fp = cathedral.cache_footprint(profile.substrate_id)
        assert fp["optimal_cache"]["level"] == "VRAM_HBM"

        sim = cathedral.simulate_access(profile.substrate_id, num_accesses=200, seed=42)
        assert "VRAM_HBM" in sim["hits"]
        assert "VRAM_HBM" in sim["misses"]
        assert sim["memory_bound"] is True

    def test_contract_validation_fail_closed(self):
        """Validações fail-closed para AccessProfile e HardwareRooflineSpec."""
        assert AccessProfile is MemoryAccessPattern

        with pytest.raises(ValueError, match="bytes_per_element"):
            AccessProfile(1, 64, "sequential", 0.5, 0.5, 0.5, bytes_per_element=0)

        with pytest.raises(ValueError, match="flops_per_element"):
            AccessProfile(1, 64, "sequential", 0.5, 0.5, 0.5, flops_per_element=-1.0)

        with pytest.raises(ValueError, match="peak_tflops"):
            HardwareRooflineSpec(peak_tflops=0.0, peak_bandwidth_gbps=100.0)

        with pytest.raises(ValueError, match="peak_bandwidth_gbps"):
            HardwareRooflineSpec(peak_tflops=10.0, peak_bandwidth_gbps=-5.0)
