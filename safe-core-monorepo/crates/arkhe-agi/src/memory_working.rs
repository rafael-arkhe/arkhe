//! Ciclo de vida de *working memory* e autorização criptográfica ASM (`AsmActionGate` /
//! `AsmStateTransitionReceipt`) para [`MemoryOrchestrator`].

use crate::asm_controller::AsmPolicyConfig;
use crate::memory::{MemoryOrchestrator, WorkingCycleReport};
use crate::reflection::{
    AsmCandidateAct as GateAsmCandidateAct, AsmStateTransitionReceipt,
    AsmTransitionKind as GateAsmTransitionKind, ACTION_TYPE_STATE_TRANSITION,
};
use arkhe_core::{
    validate_uncertainty, AgentMemory, AsmCandidateAct, AsmError, AsmSlot,
    AsmWorkingMemorySnapshot, AutonomousStateController, MemoryEntry, MemoryLayer,
    StateLifecycleStatus,
};
use chrono::Utc;
use sha2::{Digest, Sha256};

impl<M: AgentMemory> MemoryOrchestrator<M> {
    /// Retorna todos os [`AsmStateTransitionReceipt`] emitidos durante transições de *working memory*.
    pub fn asm_state_transition_receipts(&self) -> Vec<AsmStateTransitionReceipt> {
        self.asm_state_transition_receipts
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Autoriza uma transição de estado ASM via [`crate::reflection::AsmActionGate`] em modo fail-closed.
    ///
    /// Retorna `Ok(receipt)` somente quando o gate está presente, aprova a transição e o recibo
    /// verifica criptograficamente para `candidate`; caso contrário registra o recibo rejeitado e
    /// retorna `Err(...)`.
    pub fn authorize_state_transition(
        &self,
        candidate: &GateAsmCandidateAct,
    ) -> Result<AsmStateTransitionReceipt, String> {
        let active_gate = self
            .asm_action_gate
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let receipt = match active_gate {
            Some(gate) => gate.authorize_state_transition(candidate),
            None => AsmStateTransitionReceipt {
                approved: false,
                reason_code: "REJECTED_NO_ACTION_GATE".to_string(),
                receipt_hash: String::new(),
                action_type_code: ACTION_TYPE_STATE_TRANSITION,
                candidate_digest: candidate.digest(),
            },
        };
        let verified = receipt.verifies_for(candidate);
        let mut audit_receipt = receipt.clone();
        if !verified {
            audit_receipt.approved = false;
        }
        self.asm_state_transition_receipts
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(audit_receipt);
        if !verified {
            return Err(format!(
                "ASM state transition blocked by ActionGate (fail-closed): {}",
                receipt.reason_code
            ));
        }
        Ok(receipt)
    }

    pub(super) fn build_gate_candidate(
        transition_kind: GateAsmTransitionKind,
        target_keys: Vec<String>,
        delta: Option<f32>,
        rationale: &str,
    ) -> GateAsmCandidateAct {
        let mut hasher = Sha256::new();
        hasher.update(b"arkhe:asm:memory:rationale:v1:");
        hasher.update(transition_kind.as_str().as_bytes());
        hasher.update(b"|");
        hasher.update(rationale.as_bytes());
        let rationale_digest = hex::encode(hasher.finalize());
        GateAsmCandidateAct {
            transition_kind,
            target_keys,
            delta,
            rationale_digest,
            action_scope: "scope:asm:working-memory:v1".to_string(),
            action_type_code: ACTION_TYPE_STATE_TRANSITION,
        }
    }

    /// Atualiza a política do controlador ASM de *working memory*.
    pub fn set_asm_config(&self, config: AsmPolicyConfig) {
        let mut ctrl = self
            .asm_controller
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.set_config(config);
    }

    /// Retorna uma fotografia consolidada da *working memory* ASM.
    pub fn working_memory_snapshot(&self) -> AsmWorkingMemorySnapshot {
        let ctrl = self
            .asm_controller
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.snapshot()
    }

    /// Recupera um slot de *working memory* ASM por chave, incluindo aposentados.
    pub fn working_memory_slot(&self, slot_id: &str) -> Option<AsmSlot> {
        let ctrl = self
            .asm_controller
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.get_slot(slot_id)
    }

    /// Retorna todos os `Candidate Act`s emitidos pela *working memory* ASM.
    pub fn working_memory_candidate_acts(&self) -> Vec<AsmCandidateAct> {
        let ctrl = self
            .asm_controller
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.candidate_acts()
    }

    /// Aposenta um slot de *working memory* de forma não destrutiva emitindo [`AsmCandidateAct`]
    /// somente após autorização verificada do [`crate::reflection::AsmActionGate`] (fail-closed).
    pub fn retire_working_slot(
        &self,
        slot_id: &str,
        reason: &str,
    ) -> Result<(AsmSlot, AsmCandidateAct), AsmError> {
        let candidate = Self::build_gate_candidate(
            GateAsmTransitionKind::AsmRetire,
            vec![slot_id.to_string()],
            None,
            reason,
        );
        self.authorize_state_transition(&candidate)
            .map_err(AsmError::InvalidScore)?;
        let mut ctrl = self
            .asm_controller
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.retire(slot_id, reason, Utc::now())
    }

    /// Retropropaga relevância para os predecessores causais de um slot de *working memory*
    /// somente após autorização verificada do [`crate::reflection::AsmActionGate`] (fail-closed).
    pub fn backpropagate_working_relevance(
        &self,
        target_slot_id: &str,
        delta: f32,
        reason: &str,
    ) -> Result<Vec<AsmCandidateAct>, AsmError> {
        let candidate = Self::build_gate_candidate(
            GateAsmTransitionKind::AsmRetroReweight,
            vec![target_slot_id.to_string()],
            Some(delta),
            reason,
        );
        self.authorize_state_transition(&candidate)
            .map_err(AsmError::InvalidScore)?;
        let mut ctrl = self
            .asm_controller
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.backpropagate_relevance(target_slot_id, delta, reason, Utc::now())
    }

    /// Comprime múltiplos slots de *working memory* preservando proveniência criptográfica
    /// somente após autorização verificada do [`crate::reflection::AsmActionGate`] (fail-closed).
    pub fn compress_working_slots(
        &self,
        slot_ids: &[String],
        summary_slot_id: String,
        summary_value: String,
        reason: &str,
    ) -> Result<(AsmSlot, Vec<AsmCandidateAct>), AsmError> {
        let candidate = Self::build_gate_candidate(
            GateAsmTransitionKind::AsmCompress,
            slot_ids.to_vec(),
            None,
            reason,
        );
        self.authorize_state_transition(&candidate)
            .map_err(AsmError::InvalidScore)?;
        let mut ctrl = self
            .asm_controller
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.compress(slot_ids, summary_slot_id, summary_value, reason, Utc::now())
    }

    /// Returns tracked [`MemoryLayer::Working`] entries in [`StateLifecycleStatus::Active`]
    /// or [`StateLifecycleStatus::Compressed`], ordered by lowest uncertainty first.
    /// Retired entries remain stored in the backend with their archive pointers
    /// and are never destructively deleted.
    pub async fn active_working_entries(&self, limit: usize) -> Vec<MemoryEntry> {
        if limit == 0 {
            return Vec::new();
        }
        let keys = self.tracked_working_keys().await;
        let mut active = Vec::new();
        for key in keys {
            if let Some(entry) = self.memory.get(&key).await {
                if entry.layer == MemoryLayer::Working
                    && entry.status != StateLifecycleStatus::Retired
                {
                    active.push(entry);
                }
            }
        }
        active.sort_by(|a, b| a.uncertainty.total_cmp(&b.uncertainty));
        active.truncate(limit);
        active
    }

    /// Returns the ordered list of tracked [`MemoryLayer::Working`] keys
    /// sourced directly from [`crate::asm_controller::WorkingMemoryAsmController`] (including non-destructively retired keys).
    pub async fn tracked_working_keys(&self) -> Vec<String> {
        let ctrl = self
            .asm_controller
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.tracked_slot_ids()
    }

    /// Compresses a [`MemoryLayer::Working`] entry in-place while preserving its
    /// provenance reference and validating uncertainty and [`crate::reflection::AsmActionGate`] receipt fail-closed.
    pub async fn compress_working_entry(
        &self,
        key: &str,
        compressed_summary: &str,
        new_uncertainty: f32,
    ) -> Result<MemoryEntry, String> {
        let validated_uncertainty =
            validate_uncertainty(new_uncertainty).map_err(|e| e.to_string())?;
        let Some(mut entry) = self.memory.get(key).await else {
            return Err(format!("working memory entry not found: {key}"));
        };
        if entry.layer != MemoryLayer::Working {
            return Err(format!("entry '{key}' is not in MemoryLayer::Working"));
        }
        if entry.status == StateLifecycleStatus::Retired {
            return Err(format!(
                "working memory entry '{key}' is already Retired and cannot be compressed"
            ));
        }
        let summary = compressed_summary.trim();
        if summary.is_empty() {
            return Err("compressed_summary must not be empty".to_string());
        }
        let candidate = Self::build_gate_candidate(
            GateAsmTransitionKind::AsmCompress,
            vec![key.to_string()],
            None,
            &format!("compress_working_entry:{key}:u={validated_uncertainty:.4}"),
        );
        self.authorize_state_transition(&candidate)?;

        let compressed_value = format!("[COMPRESSED origin={key}] {summary}");
        {
            let mut ctrl = self
                .asm_controller
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if ctrl.get_slot(key).is_some() {
                ctrl.compress_single_slot(
                    key,
                    compressed_value.clone(),
                    validated_uncertainty,
                    "working_cycle_uncertainty_compress",
                    Utc::now(),
                )
                .map_err(|e| e.to_string())?;
            }
        }

        entry.value = compressed_value;
        entry.uncertainty = validated_uncertainty;
        entry.status = StateLifecycleStatus::Compressed;
        entry.retired_archive_ref = None;
        self.memory.store(entry.clone()).await?;
        Ok(entry)
    }

    /// Retires a [`MemoryLayer::Working`] entry non-destructively: marks it
    /// [`StateLifecycleStatus::Retired`], attaches an immutable `archive_ref`,
    /// and re-stores it without deleting the underlying record, only after a
    /// verified [`AsmStateTransitionReceipt`] from [`crate::reflection::AsmActionGate`].
    pub async fn retire_working_entry(
        &self,
        key: &str,
        archive_ref: &str,
    ) -> Result<MemoryEntry, String> {
        let trimmed_ref = archive_ref.trim();
        if trimmed_ref.is_empty() {
            return Err("retired_archive_ref must not be empty".to_string());
        }
        let Some(entry) = self.memory.get(key).await else {
            return Err(format!("working memory entry not found: {key}"));
        };
        if entry.layer != MemoryLayer::Working {
            return Err(format!("entry '{key}' is not in MemoryLayer::Working"));
        }
        let candidate = Self::build_gate_candidate(
            GateAsmTransitionKind::AsmRetire,
            vec![key.to_string()],
            None,
            &format!("retire_working_entry:{key}:{trimmed_ref}"),
        );
        self.authorize_state_transition(&candidate)?;

        {
            let mut ctrl = self
                .asm_controller
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(slot) = ctrl.get_slot(key) {
                if slot.state != arkhe_core::AsmLifecycleState::Retired {
                    ctrl.retire(key, trimmed_ref, Utc::now())
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        let retired = entry
            .with_lifecycle(StateLifecycleStatus::Retired, Some(trimmed_ref.to_string()))
            .map_err(|e| e.to_string())?;
        self.memory.store(retired.clone()).await?;
        Ok(retired)
    }

    /// Actively evaluates all tracked [`MemoryLayer::Working`] entries in real time
    /// over [`crate::asm_controller::WorkingMemoryAsmController`] as the single source of truth:
    /// - retires entries with `uncertainty >= retire_uncertainty_threshold` non-destructively;
    /// - compresses entries with `uncertainty >= compress_uncertainty_threshold` with provenance;
    /// - retires excess active entries above `max_active_entries` non-destructively
    ///   (highest uncertainty / oldest first), never deleting entries from `AgentMemory`.
    ///
    /// Every transition requires a verified [`AsmStateTransitionReceipt`] (fail-closed).
    pub async fn evaluate_working_cycle(
        &self,
        max_active_entries: usize,
        compress_uncertainty_threshold: f32,
        retire_uncertainty_threshold: f32,
    ) -> Result<WorkingCycleReport, String> {
        let compress_thr =
            validate_uncertainty(compress_uncertainty_threshold).map_err(|e| e.to_string())?;
        let retire_thr =
            validate_uncertainty(retire_uncertainty_threshold).map_err(|e| e.to_string())?;
        if compress_thr > retire_thr {
            return Err(
                "compress_uncertainty_threshold cannot exceed retire_uncertainty_threshold"
                    .to_string(),
            );
        }
        if self
            .asm_action_gate
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_none()
        {
            return Err("FAIL_CLOSED:REJECTED_NO_ACTION_GATE:evaluate_working_cycle".to_string());
        }

        let keys = self.tracked_working_keys().await;
        let mut active_candidates: Vec<(usize, MemoryEntry)> = Vec::new();
        let mut compressed_keys = Vec::new();
        let mut retired_keys = Vec::new();

        for (idx, key) in keys.iter().enumerate() {
            let Some(entry) = self.memory.get(key).await else {
                continue;
            };
            if entry.layer != MemoryLayer::Working {
                continue;
            }
            match entry.status {
                StateLifecycleStatus::Retired => {
                    retired_keys.push(entry.key);
                }
                StateLifecycleStatus::Compressed => {
                    if entry.uncertainty >= retire_thr {
                        let archive_ref = format!("archive://working/uncertainty/{}", entry.key);
                        self.retire_working_entry(&entry.key, &archive_ref).await?;
                        retired_keys.push(entry.key);
                    } else {
                        compressed_keys.push(entry.key);
                    }
                }
                StateLifecycleStatus::Active => {
                    if entry.uncertainty >= retire_thr {
                        let archive_ref = format!("archive://working/uncertainty/{}", entry.key);
                        self.retire_working_entry(&entry.key, &archive_ref).await?;
                        retired_keys.push(entry.key);
                    } else if entry.uncertainty >= compress_thr {
                        let snippet: String = entry.value.chars().take(120).collect();
                        self.compress_working_entry(&entry.key, &snippet, entry.uncertainty)
                            .await?;
                        compressed_keys.push(entry.key);
                    } else {
                        active_candidates.push((idx, entry));
                    }
                }
            }
        }

        if active_candidates.len() > max_active_entries {
            let overflow = active_candidates.len() - max_active_entries;
            // Prioritize retiring highest-uncertainty, then oldest entries — non-destructively.
            active_candidates.sort_by(|(idx_a, a), (idx_b, b)| {
                b.uncertainty
                    .total_cmp(&a.uncertainty)
                    .then_with(|| idx_a.cmp(idx_b))
            });
            for (_, entry) in active_candidates.drain(..overflow) {
                let archive_ref = format!("archive://working/capacity/{}", entry.key);
                self.retire_working_entry(&entry.key, &archive_ref).await?;
                retired_keys.push(entry.key);
            }
        }

        let retained_keys = active_candidates
            .into_iter()
            .map(|(_, entry)| entry.key)
            .collect();

        Ok(WorkingCycleReport {
            retained_keys,
            compressed_keys,
            retired_keys,
        })
    }
}
