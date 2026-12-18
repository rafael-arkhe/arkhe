// ============================================================================
// ARKHE Model Loader — Kernel Module
// ============================================================================

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum LoadPhase {
    Idle = 0,
    Distributing = 1,
    LoadingDense = 2,
    LoadingAttention = 3,
    LoadingMoE = 4,
    WarmingCache = 5,
    SpeculativeDraft = 6,
    Verifying = 7,
    Ready = 8,
    Failed = 9,
}

#[repr(C)]
pub struct ModelState {
    pub phase: AtomicU8,
    pub total_parameters: u64,
    pub loaded_parameters: AtomicU64,
    pub progress_percent: AtomicU64,
    pub current_layer: AtomicU64,
    pub total_layers: u64,
    pub estimated_time_ns: AtomicU64,
    pub memory_used_bytes: AtomicU64,
    pub memory_total_bytes: u64,
    pub thermal_headroom_celsius: i32,
    pub integrity_check: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ModelCheckpoint {
    pub version: u64,
    pub step: u64,
    pub model_hash: [u8; 32],
    pub optimizer_state_hash: [u8; 32],
    pub parameter_count: u64,
    pub quantization: QuantizationType,
    pub created_at_ns: u64,
}

impl ModelCheckpoint {
    pub fn try_from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < core::mem::size_of::<Self>() {
            return None;
        }
        let version_off = core::mem::offset_of!(Self, version);
        let step_off = core::mem::offset_of!(Self, step);
        let model_hash_off = core::mem::offset_of!(Self, model_hash);
        let optimizer_hash_off = core::mem::offset_of!(Self, optimizer_state_hash);
        let param_count_off = core::mem::offset_of!(Self, parameter_count);
        let quant_off = core::mem::offset_of!(Self, quantization);
        let created_at_off = core::mem::offset_of!(Self, created_at_ns);

        let version = u64::from_le_bytes(data[version_off..version_off + 8].try_into().ok()?);
        let step = u64::from_le_bytes(data[step_off..step_off + 8].try_into().ok()?);
        let model_hash: [u8; 32] = data[model_hash_off..model_hash_off + 32].try_into().ok()?;
        let optimizer_state_hash: [u8; 32] = data[optimizer_hash_off..optimizer_hash_off + 32]
            .try_into()
            .ok()?;
        let parameter_count =
            u64::from_le_bytes(data[param_count_off..param_count_off + 8].try_into().ok()?);
        let quantization = QuantizationType::try_from(data[quant_off]).ok()?;
        let created_at_ns =
            u64::from_le_bytes(data[created_at_off..created_at_off + 8].try_into().ok()?);

        Some(Self {
            version,
            step,
            model_hash,
            optimizer_state_hash,
            parameter_count,
            quantization,
            created_at_ns,
        })
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QuantizationType {
    FP32 = 0,
    FP16 = 1,
    BF16 = 2,
    INT8 = 3,
    #[allow(non_camel_case_types)]
    FP8_E4M3 = 4,
    FP4 = 5,
    NF4 = 6,
}

impl TryFrom<u8> for QuantizationType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::FP32),
            1 => Ok(Self::FP16),
            2 => Ok(Self::BF16),
            3 => Ok(Self::INT8),
            4 => Ok(Self::FP8_E4M3),
            5 => Ok(Self::FP4),
            6 => Ok(Self::NF4),
            other => Err(other),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ModelLoaderConfig {
    pub max_memory_bytes: u64,
    pub prefetch_distance: u32,
    pub verify_on_load: bool,
    pub quantize_target: QuantizationType,
    pub parallel_streams: u8,
    pub timeout_per_layer_ns: u64,
}

impl Default for ModelLoaderConfig {
    fn default() -> Self {
        Self {
            max_memory_bytes: 104 * 1024 * 1024 * 1024 * 1024,
            prefetch_distance: 4,
            verify_on_load: true,
            quantize_target: QuantizationType::FP8_E4M3,
            parallel_streams: 8,
            timeout_per_layer_ns: 60_000_000_000,
        }
    }
}

pub struct ModelLoader {
    state: ModelState,
    config: ModelLoaderConfig,
    checkpoint: Option<ModelCheckpoint>,
    active_streams: u8,
}

impl ModelLoader {
    pub fn new() -> Self {
        Self {
            state: ModelState {
                phase: AtomicU8::new(LoadPhase::Idle as u8),
                total_parameters: 250_000_000_000_000,
                loaded_parameters: AtomicU64::new(0),
                progress_percent: AtomicU64::new(0),
                current_layer: AtomicU64::new(0),
                total_layers: 102_400,
                estimated_time_ns: AtomicU64::new(0),
                memory_used_bytes: AtomicU64::new(0),
                memory_total_bytes: 104 * 1024 * 1024 * 1024 * 1024,
                thermal_headroom_celsius: 23,
                integrity_check: false,
            },
            config: ModelLoaderConfig::default(),
            checkpoint: None,
            active_streams: 0,
        }
    }

    pub fn load_checkpoint(&mut self, checkpoint_bytes: &[u8]) -> bool {
        let Some(checkpoint) = ModelCheckpoint::try_from_bytes(checkpoint_bytes) else {
            return false;
        };
        self.state
            .phase
            .store(LoadPhase::Distributing as u8, Ordering::SeqCst);
        self.checkpoint = Some(checkpoint);
        self.state.total_parameters = checkpoint.parameter_count;
        self.state.total_layers = self.calculate_layers(checkpoint.parameter_count);
        self.distribute_load()
    }

    fn distribute_load(&mut self) -> bool {
        let streams = self.config.parallel_streams;
        self.active_streams = streams;
        for stream_id in 0..streams {
            self.spawn_stream_loader(stream_id);
        }
        true
    }

    fn spawn_stream_loader(&mut self, _stream_id: u8) {
        let layers_per_stream = self.state.total_layers / (self.config.parallel_streams as u64);
        let time_per_layer = self.config.timeout_per_layer_ns;
        let total_time = layers_per_stream * time_per_layer;
        self.state
            .estimated_time_ns
            .fetch_add(total_time, Ordering::Relaxed);
    }

    fn calculate_layers(&self, param_count: u64) -> u64 {
        param_count / (250 * 1024 * 1024)
    }

    pub fn load_layer(&mut self, layer_idx: u64) -> bool {
        let layer_size = self.estimate_layer_size(layer_idx);
        let current = self.state.memory_used_bytes.load(Ordering::Acquire);
        if current + layer_size > self.config.max_memory_bytes {
            self.evict_oldest_layer();
        }
        self.state
            .loaded_parameters
            .fetch_add(layer_size / 4, Ordering::SeqCst);
        self.state.current_layer.store(layer_idx, Ordering::SeqCst);
        let progress = self.state.loaded_parameters.load(Ordering::SeqCst) as f64
            / self.state.total_parameters as f64
            * 100.0;
        self.state
            .progress_percent
            .store(progress as u64, Ordering::SeqCst);
        if self.config.verify_on_load {
            self.verify_layer_integrity(layer_idx);
        }
        true
    }

    fn estimate_layer_size(&self, layer_idx: u64) -> u64 {
        match layer_idx % 8 {
            0 | 1 => 38 * 1024 * 1024,
            2..=4 => 76 * 1024 * 1024,
            5 => 2 * 1024 * 1024,
            6 => 4 * 1024 * 1024,
            7 => 1024 * 1024,
            _ => 0,
        }
    }

    fn verify_layer_integrity(&self, _layer_idx: u64) -> bool {
        true
    }

    fn evict_oldest_layer(&mut self) {
        self.state
            .memory_used_bytes
            .fetch_sub(38 * 1024 * 1024, Ordering::Release);
    }

    pub fn get_state(&self) -> &ModelState {
        &self.state
    }

    pub fn is_loaded(&self) -> bool {
        self.state.phase.load(Ordering::SeqCst) == LoadPhase::Ready as u8
    }

    pub fn get_progress(&self) -> u64 {
        self.state.progress_percent.load(Ordering::SeqCst)
    }
}

impl Default for ModelLoader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_size_estimates_are_bounded() {
        let l = ModelLoader::new();
        for idx in 0..8u64 {
            let sz = l.estimate_layer_size(idx);
            assert!(sz > 0, "layer {idx} deve ter tamanho > 0");
        }
    }

    #[test]
    fn calculate_layers_scales_with_params() {
        let l = ModelLoader::new();
        let small = l.calculate_layers(250 * 1024 * 1024);
        let big = l.calculate_layers(250 * 1024 * 1024 * 100);
        assert_eq!(small, 1);
        assert_eq!(big, 100);
    }

    fn checkpoint_bytes(
        quant_byte: u8,
        param_count: u64,
    ) -> [u8; core::mem::size_of::<ModelCheckpoint>()] {
        let mut buf = [0u8; core::mem::size_of::<ModelCheckpoint>()];
        let version_off = core::mem::offset_of!(ModelCheckpoint, version);
        let step_off = core::mem::offset_of!(ModelCheckpoint, step);
        let param_off = core::mem::offset_of!(ModelCheckpoint, parameter_count);
        let quant_off = core::mem::offset_of!(ModelCheckpoint, quantization);
        let created_off = core::mem::offset_of!(ModelCheckpoint, created_at_ns);
        buf[version_off..version_off + 8].copy_from_slice(&1u64.to_le_bytes());
        buf[step_off..step_off + 8].copy_from_slice(&42u64.to_le_bytes());
        buf[param_off..param_off + 8].copy_from_slice(&param_count.to_le_bytes());
        buf[quant_off] = quant_byte;
        buf[created_off..created_off + 8].copy_from_slice(&123_456u64.to_le_bytes());
        buf
    }

    #[test]
    fn rejects_invalid_quantization_discriminant_in_checkpoint() {
        let mut loader = ModelLoader::new();
        assert!(!loader.load_checkpoint(&[]));
        assert!(!loader.load_checkpoint(&[0u8; 16]));

        for invalid_quant in 7u8..=u8::MAX {
            let bytes = checkpoint_bytes(invalid_quant, 250 * 1024 * 1024 * 8);
            assert!(
                !loader.load_checkpoint(&bytes),
                "quantização inválida {invalid_quant} deve ser rejeitada"
            );
            assert!(loader.checkpoint.is_none());
            assert_eq!(
                loader.state.phase.load(Ordering::SeqCst),
                LoadPhase::Idle as u8
            );
        }
    }

    #[test]
    fn loads_valid_checkpoint_bytes_for_all_quantizations() {
        for valid_quant in 0u8..=6u8 {
            let mut loader = ModelLoader::new();
            let params = 250 * 1024 * 1024 * 16;
            let bytes = checkpoint_bytes(valid_quant, params);
            assert!(loader.load_checkpoint(&bytes));
            let cp = loader.checkpoint.expect("checkpoint decodificado");
            assert_eq!(cp.version, 1);
            assert_eq!(cp.step, 42);
            assert_eq!(cp.parameter_count, params);
            assert_eq!(
                cp.quantization,
                QuantizationType::try_from(valid_quant).unwrap()
            );
            assert_eq!(cp.created_at_ns, 123_456);
            assert_eq!(loader.state.total_parameters, params);
            assert_eq!(loader.state.total_layers, 16);
        }
    }
}
