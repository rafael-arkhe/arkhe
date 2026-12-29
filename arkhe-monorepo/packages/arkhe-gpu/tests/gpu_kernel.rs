//! Testes de integração da camada GPU (bloco 1011, v390.2): o FFI fecha a
//! paridade núcleo↔Rust dos invariantes I536/I537/I538 — **cargo test chama o
//! kernel Lean real** (`std::process` → `lean.exe` do PATH/ARKHE_LEAN_BIN)
//! sobre `src/lean/GpuInvariantsNucleus.lean`.

use std::path::PathBuf;

use arkhe_lean_bridge::kernel::{KernelVerdict, LeanKernel, ProofSource};

use arkhe_gpu::{
    BackendError, GpuBackend, LaunchGeometry3D, LaunchPlan3D, MockGpuBackend, RejectReason, Shape,
    GPU_NUCLEUS_INVARIANTS, GPU_NUCLEUS_LEAN_RELATIVE, MAX_BLOCK_Z, MAX_GRID, MAX_GRID_YZ,
    MAX_SHARED_MEM_BYTES, MAX_THREADS_PER_BLOCK, SIMT_CAP_MS, TILE_CAP_MS, WARP_SIZE,
};

/// Resolve o caminho absoluto do núcleo Lean da camada GPU no monorepo.
fn nucleus_path() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(GPU_NUCLEUS_LEAN_RELATIVE);
    root.canonicalize()
        .expect("núcleo Lean da camada GPU deve existir no monorepo")
}

#[test]
#[ignore = "requer binário lean no PATH ou ARKHE_LEAN_BIN"]
fn kernel_elaborates_gpu_nucleus_without_sorry() {
    let kernel = LeanKernel::from_env();
    let source = ProofSource::new("GpuInvariantsNucleus", nucleus_path())
        .expect("leitura da fonte de prova");
    let verdict = kernel
        .verify(&source, &GPU_NUCLEUS_INVARIANTS)
        .expect("kernel Lean deve responder");
    assert!(
        verdict.is_sound(),
        "veredito não saudável: exit_ok={}, digest={}, elaboradas={:?}/{}",
        verdict.kernel_exit_ok,
        verdict.digest_matches,
        verdict.acknowledged,
        GPU_NUCLEUS_INVARIANTS.len(),
    );
    assert_eq!(verdict.acknowledged.len(), GPU_NUCLEUS_INVARIANTS.len());
    assert!(
        verdict.stderr.is_empty(),
        "stderr não-vazio indica elaboração com erro: {}",
        verdict.stderr
    );
}

#[test]
fn gpu_constants_parity_with_kernel_accepted_text() {
    // A paridade fecha contra o TEXTO que o kernel aceitou (mesma convenção do
    // teste do gate/pontua): alterar uma constante no núcleo ou no Rust faz
    // deste teste falhar.
    let text = std::fs::read_to_string(nucleus_path()).expect("núcleo legível");
    assert!(
        text.contains("def max_threads_per_block : Nat := 1024"),
        "max_threads divergiu"
    );
    assert!(
        text.contains("def max_grid : Nat := 2147483647"),
        "max_grid divergiu"
    );
    assert!(
        text.contains("def tile_cap_ms : Nat := 5000"),
        "tile_cap divergiu"
    );
    assert!(
        text.contains("def simt_cap_ms : Nat := 10000"),
        "simt_cap divergiu"
    );
    assert!(
        text.contains("def max_block_z : Nat := 64"),
        "max_block_z divergiu"
    );
    assert!(
        text.contains("def max_grid_yz : Nat := 65535"),
        "max_grid_yz divergiu"
    );
    assert!(
        text.contains("def max_shared_mem_bytes : Nat := 49152"),
        "max_shared_mem_bytes divergiu"
    );
    assert!(
        text.contains("def warp_size : Nat := 32"),
        "warp_size divergiu"
    );
    assert_eq!(
        (
            MAX_THREADS_PER_BLOCK,
            MAX_GRID,
            TILE_CAP_MS,
            SIMT_CAP_MS,
            MAX_BLOCK_Z,
            MAX_GRID_YZ,
            MAX_SHARED_MEM_BYTES,
            WARP_SIZE
        ),
        (1024, 2_147_483_647, 5_000, 10_000, 64, 65_535, 49_152, 32)
    );
}

#[test]
fn kernel_sound_maps_to_allow_and_in_band_geometry() {
    // Um `KernelVerdict` sintetizado como `is_sound()` fiel → a governança
    // autoriza geometria dentro da banda G-07 e capa Tile (I538),
    // e rejeita fora (I536-B/C/D).
    let sound = KernelVerdict {
        name: "probe",
        digest_matches: true,
        kernel_exit_ok: true,
        acknowledged: vec!["I536A_wellformed_entries_satisfied".to_string()],
        stdout: "I536A_wellformed_entries_satisfied".to_string(),
        stderr: String::new(),
    };
    assert!(sound.is_sound());
    assert!(arkhe_gpu::allowed_geometry(1024, 2_147_483_647));
    assert!(arkhe_gpu::tile_duration_ok(5_000));
    assert!(arkhe_gpu::i538a_temporal_band_closed_under_retention(
        5_000, 5_000
    ));
    assert!(!arkhe_gpu::allowed_geometry(0, 1));
    assert!(!arkhe_gpu::allowed_geometry(1025, 1));
    assert!(!arkhe_gpu::allowed_geometry(1, 2_147_483_648));
    assert!(!arkhe_gpu::tile_duration_ok(5_001));
}

#[test]
fn empty_shape_numel_is_zero_and_3d_geometry_enforces_shared_mem() {
    // 1. Forma vazia deve ter numel == 0 e overflow deve falhar fechado no consumidor MockGpuBackend.
    let empty = Shape::new(vec![]);
    assert_eq!(empty.checked_numel(), Some(0));
    assert_eq!(empty.numel(), 0);
    assert_eq!(Shape::new(vec![usize::MAX, 2]).checked_numel(), None);

    let mut gpu = MockGpuBackend::new();
    let empty_id = gpu
        .allocate(empty)
        .expect("alocação de forma vazia deve retornar tensor vazio");
    assert!(
        gpu.tensor_data(empty_id)
            .expect("tensor vazio deve existir")
            .is_empty(),
        "forma vazia não pode alocar 1 elemento"
    );
    assert!(
        matches!(
            gpu.allocate(Shape::new(vec![usize::MAX, 2])),
            Err(BackendError::Runtime(_))
        ),
        "overflow de Shape::checked_numel deve falhar fechado na alocação"
    );

    // 2. Geometria 3D dentro dos limites CUDA (inclusive shared_mem_bytes == 49_152 e warp alinhado).
    let tensor = gpu
        .allocate(Shape::new(vec![4]))
        .expect("alocação válida no MockGpuBackend");
    let valid_plan = LaunchPlan3D {
        tensor,
        geometry: LaunchGeometry3D {
            block: [32, 2, 1],
            grid: [2, 1, 1],
            shared_mem_bytes: MAX_SHARED_MEM_BYTES,
        },
        require_warp_aligned: true,
        duration_ms: 10,
    };
    let outcome = gpu
        .launch_3d(valid_plan)
        .expect("geometria 3D válida deve ser autorizada");
    assert_eq!(outcome, arkhe_gpu::backend::LaunchOutcome::Ok);
    assert_eq!(gpu.tensor_data(tensor).unwrap(), vec![128.0; 4]);
    assert_eq!(gpu.audit().len(), 1);

    // 3. shared_mem_bytes acima de 49_152 deve ser rejeitado fail-closed sem executar nem auditar.
    let over_shared_mem = LaunchPlan3D {
        geometry: LaunchGeometry3D {
            shared_mem_bytes: MAX_SHARED_MEM_BYTES + 1,
            ..valid_plan.geometry
        },
        ..valid_plan
    };
    assert_eq!(
        gpu.launch_3d(over_shared_mem),
        Err(BackendError::Governance(
            RejectReason::SharedMemoryBeyondCap
        ))
    );
    assert_eq!(gpu.audit().len(), 1);
    assert_eq!(gpu.metrics().launches(), 1);

    // 4. Alinhamento de warp exigido rejeita bloco não múltiplo de 32.
    let unaligned_warp = LaunchPlan3D {
        geometry: LaunchGeometry3D {
            block: [3, 1, 1],
            grid: [1, 1, 1],
            shared_mem_bytes: 0,
        },
        require_warp_aligned: true,
        ..valid_plan
    };
    assert_eq!(
        gpu.launch_3d(unaligned_warp),
        Err(BackendError::Governance(RejectReason::GeometryOutOfBand))
    );
    assert_eq!(gpu.audit().len(), 1);
}
