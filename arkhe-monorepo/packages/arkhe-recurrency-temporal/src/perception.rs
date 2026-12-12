//! Identificadores de percepção e ação consumidos pelo daemon temporal.

use std::collections::BTreeMap;

/// Identificador de uma ação concreta executada pelo sistema.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct ActionId(pub String);

/// Ciclo completo percepção–ação, graduado pelo nível de integridade observado.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Perception {
    /// Ação que fechou a malha de controle.
    pub action_id: ActionId,
    /// Delta perceptual (dimensão de embedding); vetor nulo indica ausência de eco.
    pub delta: Vec<f64>,
    /// Latência do ciclo em milissegundos.
    pub latency_ms: u64,
    /// Integridade da percepção (`0.0` = hostil/sem ancoragem).
    pub integrity: f64,
    /// Timestamp monotônico atribuído no ponto de captura (ns), quando disponível (`PC-2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_timestamp_ns: Option<u64>,
    /// Timestamps monotônicos individuais por sensor (ex.: `"imu"`, `"stereo_camera"`) em ns (`PC-1`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sensor_timestamps_ns: BTreeMap<String, u64>,
}

impl Perception {
    /// Calcula o maior desalinhamento temporal (`|t_i - t_j|`) em nanossegundos entre os
    /// sensores registrados em `sensor_timestamps_ns`.
    pub fn max_sensor_skew_ns(&self) -> u64 {
        if self.sensor_timestamps_ns.len() < 2 {
            return 0;
        }
        let mut min_ts = u64::MAX;
        let mut max_ts = 0u64;
        for &ts in self.sensor_timestamps_ns.values() {
            if ts < min_ts {
                min_ts = ts;
            }
            if ts > max_ts {
                max_ts = ts;
            }
        }
        max_ts.saturating_sub(min_ts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perception_tracks_sensor_timestamps_and_computes_skew() {
        let mut sensor_timestamps_ns = BTreeMap::new();
        sensor_timestamps_ns.insert("imu".into(), 100_000_000);
        sensor_timestamps_ns.insert("stereo_camera".into(), 102_500_000);
        let p = Perception {
            action_id: ActionId("balance_step".into()),
            delta: vec![0.1; 4],
            latency_ms: 1,
            integrity: 1.0,
            capture_timestamp_ns: Some(100_000_000),
            sensor_timestamps_ns,
        };
        assert_eq!(p.capture_timestamp_ns, Some(100_000_000));
        assert_eq!(p.max_sensor_skew_ns(), 2_500_000);
    }

    #[test]
    fn perception_returns_zero_skew_with_fewer_than_two_sensors() {
        let empty = Perception {
            action_id: ActionId("probe".into()),
            delta: vec![0.5],
            latency_ms: 10,
            integrity: 1.0,
            capture_timestamp_ns: None,
            sensor_timestamps_ns: BTreeMap::new(),
        };
        assert_eq!(empty.max_sensor_skew_ns(), 0);

        let mut single = empty.clone();
        single.sensor_timestamps_ns.insert("imu".into(), 42_000_000);
        assert_eq!(single.max_sensor_skew_ns(), 0);
    }
}
