//! Controlador autônomo de *working memory* em tempo real (`ASM-G1..G3`).
//!
//! Implementa [`arkhe_core::AutonomousStateController`] garantindo:
//! - validação fail-closed contra `NaN`, infinitos e valores fora de `[0.0, 1.0]`;
//! - retenção explícita sob incerteza ([`AsmLifecycleState::UncertainRetained`]);
//! - retropropagação determinística de relevância para predecessores causais;
//! - compressão com proveniência criptográfica ([`AsmLifecycleState::Compressed`]);
//! - aposentadoria estritamente não destrutiva ([`AsmLifecycleState::Retired`]) com
//!   emissão de [`AsmCandidateAct`] verificável.

use arkhe_core::{
    AsmCandidateAct, AsmError, AsmLifecycleState, AsmSlot, AsmTransitionKind,
    AutonomousStateController,
};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};

/// Configuração determinística da política de *working memory* ASM.
#[derive(Debug, Clone, PartialEq)]
pub struct AsmPolicyConfig {
    /// Capacidade máxima de slots ativos simultâneos antes de acionar
    /// aposentadoria não destrutiva.
    pub max_active_slots: usize,
    /// Limiar de incerteza epistêmica a partir do qual o slot é retido em
    /// [`AsmLifecycleState::UncertainRetained`].
    pub uncertainty_retention_threshold: f32,
    /// Fator de decaimento aplicado na retropropagação de relevância para
    /// predecessores causais (`[0.0, 1.0]`).
    pub backprop_decay: f32,
}

impl Default for AsmPolicyConfig {
    fn default() -> Self {
        Self {
            max_active_slots: 8,
            uncertainty_retention_threshold: 0.55,
            backprop_decay: 0.5,
        }
    }
}

/// Controlador autônomo de estado de *working memory* (`ASM-G1..G3`).
#[derive(Debug, Clone)]
pub struct WorkingMemoryAsmController {
    config: AsmPolicyConfig,
    slots: HashMap<String, AsmSlot>,
    insertion_order: Vec<String>,
    candidate_acts: Vec<AsmCandidateAct>,
    act_seq: u64,
}

impl Default for WorkingMemoryAsmController {
    fn default() -> Self {
        Self::new(AsmPolicyConfig::default())
    }
}

impl WorkingMemoryAsmController {
    /// Cria um controlador ASM com a política configurada.
    ///
    /// Caso `max_active_slots == 0`, aplica o piso seguro `1` para evitar
    /// aposentadoria imediata de todos os slots.
    pub fn new(mut config: AsmPolicyConfig) -> Self {
        if config.max_active_slots == 0 {
            config.max_active_slots = 1;
        }
        if !config.uncertainty_retention_threshold.is_finite() {
            config.uncertainty_retention_threshold = 0.55;
        } else {
            config.uncertainty_retention_threshold =
                config.uncertainty_retention_threshold.clamp(0.0, 1.0);
        }
        if !config.backprop_decay.is_finite() {
            config.backprop_decay = 0.5;
        } else {
            config.backprop_decay = config.backprop_decay.clamp(0.0, 1.0);
        }
        Self {
            config,
            slots: HashMap::new(),
            insertion_order: Vec::new(),
            candidate_acts: Vec::new(),
            act_seq: 0,
        }
    }

    /// Retorna a configuração ativa do controlador ASM.
    pub fn config(&self) -> &AsmPolicyConfig {
        &self.config
    }

    /// Atualiza a política ASM preservando todos os slots e recibos existentes.
    pub fn set_config(&mut self, config: AsmPolicyConfig) {
        let normalized = Self::new(config).config;
        self.config = normalized;
    }

    /// Retorna todas as chaves de slots rastreadas na ordem determinística de inserção
    /// (incluindo slots aposentados de forma não destrutiva).
    pub fn tracked_slot_ids(&self) -> Vec<String> {
        self.insertion_order.clone()
    }

    /// Planeja quais slots ativos seriam aposentados por capacidade ao admitir `incoming_slot_id`,
    /// sem mutar o estado interno (permite autorização prévia no `AsmActionGate`).
    pub fn plan_capacity_evictions(&self, incoming_slot_id: &str) -> Vec<String> {
        let clean_id = incoming_slot_id.trim();
        let projected_active = if let Some(existing) = self.slots.get(clean_id) {
            if Self::is_active_state(existing.state) {
                self.active_count()
            } else {
                self.active_count() + 1
            }
        } else {
            self.active_count() + 1
        };
        if projected_active <= self.config.max_active_slots {
            return Vec::new();
        }
        let overflow = projected_active - self.config.max_active_slots;
        let mut candidates: Vec<(usize, String, u8, f32)> = self
            .insertion_order
            .iter()
            .enumerate()
            .filter_map(|(idx, sid)| {
                if sid == clean_id {
                    return None;
                }
                let candidate = self.slots.get(sid)?;
                if !Self::is_active_state(candidate.state) {
                    return None;
                }
                let uncertain_priority =
                    u8::from(candidate.state == AsmLifecycleState::UncertainRetained);
                Some((idx, sid.clone(), uncertain_priority, candidate.relevance))
            })
            .collect();
        candidates.sort_by(|a, b| {
            a.2.cmp(&b.2)
                .then_with(|| a.3.total_cmp(&b.3))
                .then_with(|| a.0.cmp(&b.0))
        });
        candidates
            .into_iter()
            .take(overflow)
            .map(|(_, sid, _, _)| sid)
            .collect()
    }

    /// Comprime um único slot de *working memory* in-place preservando proveniência criptográfica.
    pub fn compress_single_slot(
        &mut self,
        slot_id: &str,
        compressed_value: String,
        new_uncertainty: f32,
        reason: &str,
        timestamp: DateTime<Utc>,
    ) -> Result<(AsmSlot, AsmCandidateAct), AsmError> {
        let clean_reason = reason.trim();
        if clean_reason.is_empty() {
            return Err(AsmError::EmptyReason);
        }
        let valid_uncertainty = Self::validate_unit_uncertainty(new_uncertainty)?;
        let existing = self
            .slots
            .get(slot_id)
            .cloned()
            .ok_or_else(|| AsmError::SlotNotFound(slot_id.to_string()))?;
        if existing.state == AsmLifecycleState::Retired {
            return Err(AsmError::AlreadyRetired(slot_id.to_string()));
        }
        let prev_state = existing.state;
        let prov_material = format!(
            "{slot_id}|{compressed_value}|{prev_hash}",
            prev_hash = existing.provenance_hash
        );
        let provenance_hash = Self::sha256_hex("ARKHE:ASM:COMPRESSED:v1", &prov_material);
        let compressed = AsmSlot {
            value: compressed_value,
            uncertainty: valid_uncertainty,
            state: AsmLifecycleState::Compressed,
            timestamp,
            provenance_hash: provenance_hash.clone(),
            ..existing
        };
        self.slots.insert(slot_id.to_string(), compressed.clone());
        let act = self.emit_candidate_act(
            AsmTransitionKind::Compress,
            vec![slot_id.to_string()],
            Some(slot_id.to_string()),
            vec![prev_state],
            AsmLifecycleState::Compressed,
            clean_reason,
            compressed.relevance,
            compressed.uncertainty,
            provenance_hash,
            timestamp,
        )?;
        Ok((compressed, act))
    }

    /// Falha fechado em qualquer tentativa de deleção destrutiva (`ASM-G1`).
    pub fn delete(&mut self, slot_id: &str) -> Result<(), AsmError> {
        Err(AsmError::DestructiveDeletionForbidden(slot_id.to_string()))
    }

    fn validate_unit_score(value: f32) -> Result<f32, AsmError> {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return Err(AsmError::InvalidScore(format!("{value:?}")));
        }
        Ok(value)
    }

    fn validate_unit_uncertainty(value: f32) -> Result<f32, AsmError> {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return Err(AsmError::InvalidUncertainty(format!("{value:?}")));
        }
        Ok(value)
    }

    fn is_active_state(state: AsmLifecycleState) -> bool {
        matches!(
            state,
            AsmLifecycleState::Active
                | AsmLifecycleState::UncertainRetained
                | AsmLifecycleState::Compressed
        )
    }

    fn sha256_hex(domain: &str, payload: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(domain.as_bytes());
        hasher.update(b":");
        hasher.update(payload.as_bytes());
        format!("0x{}", hex::encode(hasher.finalize()))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_candidate_act(
        &mut self,
        transition: AsmTransitionKind,
        target_slot_ids: Vec<String>,
        resulting_slot_id: Option<String>,
        from_states: Vec<AsmLifecycleState>,
        to_state: AsmLifecycleState,
        reason: &str,
        relevance: f32,
        uncertainty: f32,
        provenance_hash: String,
        timestamp: DateTime<Utc>,
    ) -> Result<AsmCandidateAct, AsmError> {
        let clean_reason = reason.trim();
        if clean_reason.is_empty() {
            return Err(AsmError::EmptyReason);
        }
        self.act_seq = self.act_seq.saturating_add(1);
        let act_id = format!("asm-act-{:06}", self.act_seq);
        let receipt_material = format!(
            "{act_id}|{transition:?}|{}|{resulting_slot_id:?}|{from_states:?}|{to_state:?}|{clean_reason}|{relevance:.6}|{uncertainty:.6}|{provenance_hash}|non_destructive=true",
            target_slot_ids.join(",")
        );
        let receipt_hash = Self::sha256_hex("ARKHE:ASM:CANDIDATE_ACT:v1", &receipt_material);
        let act = AsmCandidateAct {
            act_id,
            transition,
            target_slot_ids,
            resulting_slot_id,
            from_states,
            to_state,
            reason: clean_reason.to_string(),
            relevance,
            uncertainty,
            provenance_hash,
            receipt_hash,
            non_destructive: true,
            timestamp,
        };
        self.candidate_acts.push(act.clone());
        Ok(act)
    }

    fn active_count(&self) -> usize {
        self.insertion_order
            .iter()
            .filter_map(|sid| self.slots.get(sid))
            .filter(|slot| Self::is_active_state(slot.state))
            .count()
    }
}

impl AutonomousStateController for WorkingMemoryAsmController {
    fn admit(
        &mut self,
        slot_id: String,
        value: String,
        relevance: f32,
        uncertainty: f32,
        causal_parents: Vec<String>,
        tainted: bool,
        timestamp: DateTime<Utc>,
    ) -> Result<(AsmSlot, Vec<AsmCandidateAct>), AsmError> {
        let clean_id = slot_id.trim().to_string();
        if clean_id.is_empty() {
            return Err(AsmError::EmptySlotId);
        }
        if let Some(existing) = self.slots.get(&clean_id) {
            if existing.state == AsmLifecycleState::Retired {
                return Err(AsmError::AlreadyRetired(clean_id));
            }
        }
        let valid_relevance = Self::validate_unit_score(relevance)?;
        let valid_uncertainty = Self::validate_unit_uncertainty(uncertainty)?;
        let clean_parents: Vec<String> = causal_parents
            .into_iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();

        let (target_state, transition_kind, reason) =
            if valid_uncertainty >= self.config.uncertainty_retention_threshold {
                (
                    AsmLifecycleState::UncertainRetained,
                    AsmTransitionKind::RetainUncertain,
                    "retain_under_epistemic_uncertainty",
                )
            } else {
                (
                    AsmLifecycleState::Active,
                    AsmTransitionKind::Admit,
                    "admit_working_memory",
                )
            };

        let provenance_material = format!(
            "{clean_id}|{value}|{valid_relevance:.6}|{valid_uncertainty:.6}|{}|{tainted}",
            clean_parents.join(",")
        );
        let provenance_hash = Self::sha256_hex("ARKHE:ASM:SLOT:v1", &provenance_material);

        let from_states = self
            .slots
            .get(&clean_id)
            .map(|prev| vec![prev.state])
            .unwrap_or_default();

        let slot = AsmSlot {
            slot_id: clean_id.clone(),
            value,
            relevance: valid_relevance,
            uncertainty: valid_uncertainty,
            state: target_state,
            timestamp,
            provenance_hash: provenance_hash.clone(),
            causal_parents: clean_parents,
            source_slot_ids: Vec::new(),
            retired_reason: None,
            tainted,
        };

        if !self.slots.contains_key(&clean_id) {
            self.insertion_order.push(clean_id.clone());
        }
        self.slots.insert(clean_id.clone(), slot.clone());

        let mut emitted = vec![self.emit_candidate_act(
            transition_kind,
            vec![clean_id.clone()],
            Some(clean_id.clone()),
            from_states,
            target_state,
            reason,
            valid_relevance,
            valid_uncertainty,
            provenance_hash,
            timestamp,
        )?];

        // Aposenta excedentes de forma estritamente não destrutiva quando a capacidade é excedida.
        let active_total = self.active_count();
        let overflow = active_total.saturating_sub(self.config.max_active_slots);
        if overflow > 0 {
            let mut candidates: Vec<(usize, String, u8, f32)> = self
                .insertion_order
                .iter()
                .enumerate()
                .filter_map(|(idx, sid)| {
                    if sid == &clean_id {
                        return None;
                    }
                    let candidate = self.slots.get(sid)?;
                    if !Self::is_active_state(candidate.state) {
                        return None;
                    }
                    let uncertain_priority =
                        u8::from(candidate.state == AsmLifecycleState::UncertainRetained);
                    Some((idx, sid.clone(), uncertain_priority, candidate.relevance))
                })
                .collect();

            if !candidates.is_empty() {
                let k = overflow.min(candidates.len());
                let cmp = |a: &(usize, String, u8, f32), b: &(usize, String, u8, f32)| {
                    a.2.cmp(&b.2)
                        .then_with(|| a.3.total_cmp(&b.3))
                        .then_with(|| a.0.cmp(&b.0))
                };
                if k < candidates.len() {
                    candidates.select_nth_unstable_by(k - 1, cmp);
                }
                let victims = &mut candidates[..k];
                victims.sort_by(cmp);
                for (_, victim_id, _, _) in victims.iter() {
                    let (_, retire_act) = self.retire(
                        victim_id,
                        "working_memory_capacity_non_destructive_retire",
                        timestamp,
                    )?;
                    emitted.push(retire_act);
                }
            }
        }

        Ok((slot, emitted))
    }

    fn backpropagate_relevance(
        &mut self,
        target_slot_id: &str,
        delta: f32,
        reason: &str,
        timestamp: DateTime<Utc>,
    ) -> Result<Vec<AsmCandidateAct>, AsmError> {
        if !delta.is_finite() || !(-1.0..=1.0).contains(&delta) {
            return Err(AsmError::InvalidScore(format!("{delta:?}")));
        }
        let clean_reason = reason.trim();
        if clean_reason.is_empty() {
            return Err(AsmError::EmptyReason);
        }
        let root = self
            .slots
            .get(target_slot_id)
            .cloned()
            .ok_or_else(|| AsmError::SlotNotFound(target_slot_id.to_string()))?;

        let mut emitted = Vec::new();
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(target_slot_id.to_string());

        let mut frontier: VecDeque<(String, f32)> = root
            .causal_parents
            .into_iter()
            .map(|p| (p, delta * self.config.backprop_decay))
            .collect();

        while let Some((parent_id, propagated)) = frontier.pop_front() {
            if !visited.insert(parent_id.clone()) || propagated.abs() < 1e-6 {
                continue;
            }
            let Some(mut parent) = self.slots.get(&parent_id).cloned() else {
                continue;
            };
            let prev_state = parent.state;
            parent.relevance = (parent.relevance + propagated).clamp(0.0, 1.0);
            parent.timestamp = timestamp;
            let next_parents = parent.causal_parents.clone();
            let updated_relevance = parent.relevance;
            let updated_uncertainty = parent.uncertainty;
            let updated_provenance = parent.provenance_hash.clone();
            let updated_state = parent.state;
            self.slots.insert(parent_id.clone(), parent);

            emitted.push(self.emit_candidate_act(
                AsmTransitionKind::BackpropagateRelevance,
                vec![target_slot_id.to_string(), parent_id.clone()],
                Some(parent_id.clone()),
                vec![prev_state],
                updated_state,
                clean_reason,
                updated_relevance,
                updated_uncertainty,
                updated_provenance,
                timestamp,
            )?);

            for gp in next_parents {
                if !visited.contains(&gp) {
                    frontier.push_back((gp, propagated * self.config.backprop_decay));
                }
            }
        }

        Ok(emitted)
    }

    fn compress(
        &mut self,
        slot_ids: &[String],
        summary_slot_id: String,
        summary_value: String,
        reason: &str,
        timestamp: DateTime<Utc>,
    ) -> Result<(AsmSlot, Vec<AsmCandidateAct>), AsmError> {
        let clean_summary_id = summary_slot_id.trim().to_string();
        if clean_summary_id.is_empty() {
            return Err(AsmError::EmptySlotId);
        }
        let clean_reason = reason.trim();
        if clean_reason.is_empty() {
            return Err(AsmError::EmptyReason);
        }

        let mut seen: HashSet<&str> = HashSet::with_capacity(slot_ids.len());
        let mut unique_ids = Vec::with_capacity(slot_ids.len());
        for sid in slot_ids {
            if seen.insert(sid.as_str()) {
                unique_ids.push(sid.clone());
            }
        }
        if unique_ids.len() < 2 {
            return Err(AsmError::InsufficientSlotsForCompression(unique_ids.len()));
        }

        let mut sources = Vec::with_capacity(unique_ids.len());
        for sid in &unique_ids {
            let slot = self
                .slots
                .get(sid)
                .cloned()
                .ok_or_else(|| AsmError::SlotNotFound(sid.clone()))?;
            if slot.state == AsmLifecycleState::Retired {
                return Err(AsmError::AlreadyRetired(sid.clone()));
            }
            sources.push(slot);
        }

        let mut emitted = Vec::new();
        let retire_reason = format!("compressed_into:{clean_summary_id}");
        for src in &sources {
            let (_, retire_act) = self.retire(&src.slot_id, &retire_reason, timestamp)?;
            emitted.push(retire_act);
        }

        let agg_relevance = sources
            .iter()
            .map(|s| s.relevance)
            .fold(0.0_f32, f32::max)
            .clamp(0.0, 1.0);
        let agg_uncertainty = (sources.iter().map(|s| s.uncertainty).sum::<f32>()
            / sources.len() as f32)
            .clamp(0.0, 1.0);
        let agg_tainted = sources.iter().any(|s| s.tainted);

        let prov_material = format!(
            "{clean_summary_id}|{summary_value}|{}",
            sources
                .iter()
                .map(|s| format!("{}:{}", s.slot_id, s.provenance_hash))
                .collect::<Vec<_>>()
                .join(",")
        );
        let provenance_hash = Self::sha256_hex("ARKHE:ASM:COMPRESSED:v1", &prov_material);
        let source_ids: Vec<String> = sources.iter().map(|s| s.slot_id.clone()).collect();
        let from_states: Vec<AsmLifecycleState> = sources.iter().map(|s| s.state).collect();

        let compressed = AsmSlot {
            slot_id: clean_summary_id.clone(),
            value: summary_value,
            relevance: agg_relevance,
            uncertainty: agg_uncertainty,
            state: AsmLifecycleState::Compressed,
            timestamp,
            provenance_hash: provenance_hash.clone(),
            causal_parents: source_ids.clone(),
            source_slot_ids: source_ids.clone(),
            retired_reason: None,
            tainted: agg_tainted,
        };

        if !self.slots.contains_key(&clean_summary_id) {
            self.insertion_order.push(clean_summary_id.clone());
        }
        self.slots
            .insert(clean_summary_id.clone(), compressed.clone());

        emitted.push(self.emit_candidate_act(
            AsmTransitionKind::Compress,
            source_ids,
            Some(clean_summary_id),
            from_states,
            AsmLifecycleState::Compressed,
            clean_reason,
            agg_relevance,
            agg_uncertainty,
            provenance_hash,
            timestamp,
        )?);

        Ok((compressed, emitted))
    }

    fn retire(
        &mut self,
        slot_id: &str,
        reason: &str,
        timestamp: DateTime<Utc>,
    ) -> Result<(AsmSlot, AsmCandidateAct), AsmError> {
        let clean_reason = reason.trim();
        if clean_reason.is_empty() {
            return Err(AsmError::EmptyReason);
        }
        let existing = self
            .slots
            .get(slot_id)
            .cloned()
            .ok_or_else(|| AsmError::SlotNotFound(slot_id.to_string()))?;
        if existing.state == AsmLifecycleState::Retired {
            return Err(AsmError::AlreadyRetired(slot_id.to_string()));
        }

        let prev_state = existing.state;
        let retired = AsmSlot {
            state: AsmLifecycleState::Retired,
            timestamp,
            retired_reason: Some(clean_reason.to_string()),
            ..existing
        };
        // Aposentadoria não destrutiva: mantém o slot no mapa para auditoria.
        self.slots.insert(slot_id.to_string(), retired.clone());

        let act = self.emit_candidate_act(
            AsmTransitionKind::Retire,
            vec![slot_id.to_string()],
            Some(slot_id.to_string()),
            vec![prev_state],
            AsmLifecycleState::Retired,
            clean_reason,
            retired.relevance,
            retired.uncertainty,
            retired.provenance_hash.clone(),
            timestamp,
        )?;
        Ok((retired, act))
    }

    fn get_slot(&self, slot_id: &str) -> Option<AsmSlot> {
        self.slots.get(slot_id).cloned()
    }

    fn active_slots(&self) -> Vec<AsmSlot> {
        self.insertion_order
            .iter()
            .filter_map(|sid| self.slots.get(sid))
            .filter(|slot| Self::is_active_state(slot.state))
            .cloned()
            .collect()
    }

    fn retired_slots(&self) -> Vec<AsmSlot> {
        self.insertion_order
            .iter()
            .filter_map(|sid| self.slots.get(sid))
            .filter(|slot| slot.state == AsmLifecycleState::Retired)
            .cloned()
            .collect()
    }

    fn candidate_acts(&self) -> Vec<AsmCandidateAct> {
        self.candidate_acts.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_nan_scores_and_destructive_deletion() {
        let mut ctrl = WorkingMemoryAsmController::default();
        let now = Utc::now();

        assert!(matches!(
            ctrl.admit("s1".into(), "v".into(), f32::NAN, 0.2, vec![], false, now),
            Err(AsmError::InvalidScore(_))
        ));
        assert!(matches!(
            ctrl.admit(
                "s1".into(),
                "v".into(),
                0.5,
                f32::INFINITY,
                vec![],
                false,
                now
            ),
            Err(AsmError::InvalidUncertainty(_))
        ));
        assert!(matches!(
            ctrl.delete("s1"),
            Err(AsmError::DestructiveDeletionForbidden(_))
        ));
    }

    #[test]
    fn retains_uncertain_slots_and_retires_capacity_overflow_non_destructively() {
        let mut ctrl = WorkingMemoryAsmController::new(AsmPolicyConfig {
            max_active_slots: 2,
            uncertainty_retention_threshold: 0.6,
            backprop_decay: 0.5,
        });
        let now = Utc::now();

        let (s1, acts1) = ctrl
            .admit(
                "s1".into(),
                "low priority".into(),
                0.3,
                0.1,
                vec![],
                false,
                now,
            )
            .unwrap();
        assert_eq!(s1.state, AsmLifecycleState::Active);
        assert_eq!(acts1.len(), 1);

        let (s2, acts2) = ctrl
            .admit(
                "s2".into(),
                "uncertain observation".into(),
                0.25,
                0.85,
                vec!["s1".into()],
                false,
                now,
            )
            .unwrap();
        assert_eq!(s2.state, AsmLifecycleState::UncertainRetained);
        assert_eq!(acts2[0].transition, AsmTransitionKind::RetainUncertain);

        // Admitir um terceiro slot deve aposentar s1 (não incerto) sem deletá-lo.
        let (_, acts3) = ctrl
            .admit(
                "s3".into(),
                "new high priority".into(),
                0.9,
                0.2,
                vec!["s2".into()],
                false,
                now,
            )
            .unwrap();
        assert!(acts3
            .iter()
            .any(|a| a.transition == AsmTransitionKind::Retire && a.non_destructive));

        let retired_s1 = ctrl
            .get_slot("s1")
            .expect("slot aposentado deve permanecer consultável");
        assert_eq!(retired_s1.state, AsmLifecycleState::Retired);
        assert!(retired_s1.retired_reason.is_some());
        assert_eq!(ctrl.active_slots().len(), 2);
        assert_eq!(ctrl.retired_slots().len(), 1);
    }

    #[test]
    fn backpropagates_relevance_and_compresses_with_provenance() {
        let mut ctrl = WorkingMemoryAsmController::default();
        let now = Utc::now();

        ctrl.admit("p1".into(), "premise".into(), 0.4, 0.2, vec![], false, now)
            .unwrap();
        ctrl.admit(
            "c1".into(),
            "conclusion".into(),
            0.8,
            0.1,
            vec!["p1".into()],
            false,
            now,
        )
        .unwrap();

        let bp_acts = ctrl
            .backpropagate_relevance("c1", 0.4, "verified_outcome", now)
            .unwrap();
        assert_eq!(bp_acts.len(), 1);
        assert_eq!(
            bp_acts[0].transition,
            AsmTransitionKind::BackpropagateRelevance
        );
        let updated_p1 = ctrl.get_slot("p1").unwrap();
        assert!((updated_p1.relevance - 0.6).abs() < 1e-5);

        let (summary, comp_acts) = ctrl
            .compress(
                &["p1".into(), "c1".into()],
                "sum-1".into(),
                "condensed premise+conclusion".into(),
                "context_window_compaction",
                now,
            )
            .unwrap();
        assert_eq!(summary.state, AsmLifecycleState::Compressed);
        assert_eq!(summary.source_slot_ids, vec!["p1", "c1"]);
        assert!(summary.provenance_hash.starts_with("0x"));
        assert!(comp_acts
            .iter()
            .any(|a| a.transition == AsmTransitionKind::Compress && a.non_destructive));
        assert_eq!(
            ctrl.get_slot("p1").unwrap().state,
            AsmLifecycleState::Retired
        );
        assert_eq!(
            ctrl.get_slot("c1").unwrap().state,
            AsmLifecycleState::Retired
        );
    }
}
