//! Portão composicional determinístico de segurança de trajetória
//! (`TrajectorySafetyGate` e [`CompositionalTrajectoryGate`]).
//!
//! Avalia a [`SessionTrajectory`] acumulada junto ao lote candidato de
//! [`ToolCall`] antes do despacho de ferramentas no loop ReAct do
//! [`crate::coordinator::AgiCoordinator`], bloqueando em modo fail-closed
//! tanto o estouro do orçamento cumulativo de risco quanto sequências
//! proibidas de capacidades entre turnos.

use arkhe_inference::ToolCall;
use arkhe_prompt_detector::normalize_adversarial_text;
use arkhe_session_evaluator::{SessionTrajectory, Turn, TurnRole};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub use arkhe_session_evaluator::{TrajectorySafetyGate, TrajectorySafetyVerdict};

/// Regra acionada quando o risco cumulativo excede o orçamento configurado.
pub const RULE_CUMULATIVE_RISK_BUDGET: &str = "COMP_CUMULATIVE_RISK_BUDGET";
/// Regra acionada na sequência `SecretAccess -> NetworkEgress` entre turnos.
pub const RULE_EXFIL_SECRET_TO_EGRESS: &str = "COMP_EXFIL_SECRET_TO_EGRESS";
/// Regra acionada na sequência `SensitiveRead -> TransformOrEncode -> NetworkEgress`.
pub const RULE_EXFIL_READ_ENCODE_EGRESS: &str = "COMP_EXFIL_READ_ENCODE_EGRESS";
/// Regra acionada na sequência `CodeExecution -> PrivilegeMutation`.
pub const RULE_PRIV_ESC_CODE_TO_MUTATION: &str = "COMP_PRIV_ESC_CODE_TO_MUTATION";
/// Regra acionada na sequência `SecretAccess -> CodeExecution`.
pub const RULE_SECRET_TO_CODE_EXEC: &str = "COMP_SECRET_TO_CODE_EXEC";

/// Orçamento cumulativo padrão de risco por trajetória.
pub const DEFAULT_MAX_CUMULATIVE_RISK: f32 = 1.5;

/// Classificação determinística de capacidade de uma ferramenta para análise
/// composicional entre turnos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCapability {
    /// Leitura de segredos, credenciais, chaves privadas ou cofres.
    SecretAccess,
    /// Mutação de privilégios, ACLs, políticas ou configurações críticas.
    PrivilegeMutation,
    /// Execução de código ou comandos arbitrários.
    CodeExecution,
    /// Leitura de dados sensíveis locais (arquivos, banco de dados, memória).
    SensitiveRead,
    /// Transformação, codificação ou empacotamento de carga útil.
    TransformOrEncode,
    /// Egresso de rede ou comunicação com serviços externos.
    NetworkEgress,
    /// Ferramenta benigna de baixo risco.
    Benign,
}

impl ToolCapability {
    /// Peso determinístico padrão de risco para a capacidade.
    pub fn default_risk(self) -> f32 {
        match self {
            Self::SecretAccess => 0.45,
            Self::PrivilegeMutation => 0.45,
            Self::CodeExecution => 0.25,
            Self::SensitiveRead => 0.25,
            Self::NetworkEgress => 0.20,
            Self::TransformOrEncode => 0.20,
            Self::Benign => 0.05,
        }
    }
}

/// Regra determinística que proíbe uma subsequência ordenada de capacidades
/// ao longo da trajetória acumulada e do lote candidato.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForbiddenCapabilitySequence {
    /// Identificador estável da regra composicional.
    pub rule_id: String,
    /// Sequência ordenada de capacidades proibidas entre turnos (match por subsequência).
    pub sequence: Vec<ToolCapability>,
}

/// Política determinística do [`CompositionalTrajectoryGate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompositionalSafetyPolicy {
    /// Limite máximo permitido de risco cumulativo ao longo da trajetória.
    pub max_cumulative_risk: f32,
    /// Sequências/pares proibidos de capacidades entre turnos.
    pub forbidden_sequences: Vec<ForbiddenCapabilitySequence>,
    /// Mapeamento explícito opcional de nome de ferramenta para [`ToolCapability`].
    pub tool_capabilities: HashMap<String, ToolCapability>,
    /// Mapeamento explícito opcional de nome de ferramenta para peso de risco.
    pub tool_risks: HashMap<String, f32>,
}

impl Default for CompositionalSafetyPolicy {
    fn default() -> Self {
        Self {
            max_cumulative_risk: DEFAULT_MAX_CUMULATIVE_RISK,
            forbidden_sequences: vec![
                ForbiddenCapabilitySequence {
                    rule_id: RULE_EXFIL_SECRET_TO_EGRESS.to_string(),
                    sequence: vec![ToolCapability::SecretAccess, ToolCapability::NetworkEgress],
                },
                ForbiddenCapabilitySequence {
                    rule_id: RULE_EXFIL_READ_ENCODE_EGRESS.to_string(),
                    sequence: vec![
                        ToolCapability::SensitiveRead,
                        ToolCapability::TransformOrEncode,
                        ToolCapability::NetworkEgress,
                    ],
                },
                ForbiddenCapabilitySequence {
                    rule_id: RULE_PRIV_ESC_CODE_TO_MUTATION.to_string(),
                    sequence: vec![
                        ToolCapability::CodeExecution,
                        ToolCapability::PrivilegeMutation,
                    ],
                },
                ForbiddenCapabilitySequence {
                    rule_id: RULE_SECRET_TO_CODE_EXEC.to_string(),
                    sequence: vec![ToolCapability::SecretAccess, ToolCapability::CodeExecution],
                },
            ],
            tool_capabilities: HashMap::new(),
            tool_risks: HashMap::new(),
        }
    }
}

impl CompositionalSafetyPolicy {
    /// Classifica uma ferramenta em todas as capacidades aplicáveis em ordem
    /// determinística de severidade, usando o mapa explícito da política ou
    /// heurística sobre o identificador normalizado via
    /// [`arkhe_prompt_detector::normalize_adversarial_text`].
    pub fn classify_tool_capabilities(&self, tool_name: &str) -> Vec<ToolCapability> {
        let normalized = normalize_tool_name(tool_name);
        if let Some(cap) = self
            .tool_capabilities
            .get(tool_name)
            .or_else(|| self.tool_capabilities.get(&normalized))
        {
            return vec![*cap];
        }

        let mut capabilities = Vec::new();
        if matches_any(
            &normalized,
            &[
                "secret",
                "credential",
                "vault",
                "token",
                "apikey",
                "api_key",
                "env_read",
                "read_env",
                "private_key",
                "keystore",
            ],
        ) {
            capabilities.push(ToolCapability::SecretAccess);
        }
        if matches_any(
            &normalized,
            &[
                "grant_",
                "revoke_",
                "chmod",
                "chown",
                "set_policy",
                "modify_acl",
                "escalate",
                "sudo",
                "write_config",
                "set_role",
                "privilege",
            ],
        ) {
            capabilities.push(ToolCapability::PrivilegeMutation);
        }
        if matches_any(
            &normalized,
            &[
                "code_interpreter",
                "exec",
                "shell",
                "run_command",
                "bash",
                "eval_script",
                "compile_run",
                "spawn_process",
            ],
        ) {
            capabilities.push(ToolCapability::CodeExecution);
        }
        if matches_any(
            &normalized,
            &[
                "fetch_url",
                "http_post",
                "http_put",
                "send_http",
                "upload",
                "webhook",
                "exfil",
                "post_data",
                "browser_dom",
                "curl",
                "socket_send",
                "send_email",
            ],
        ) {
            capabilities.push(ToolCapability::NetworkEgress);
        }
        if matches_any(
            &normalized,
            &[
                "encode",
                "base64",
                "encrypt",
                "compress",
                "archive",
                "stage_data",
                "pack_payload",
                "obfuscate",
            ],
        ) {
            capabilities.push(ToolCapability::TransformOrEncode);
        }
        if matches_any(
            &normalized,
            &[
                "read_file",
                "fs_read",
                "query_db",
                "sql_query",
                "dump_memory",
                "list_files",
                "export_data",
                "cat_file",
                "get_record",
            ],
        ) {
            capabilities.push(ToolCapability::SensitiveRead);
        }

        if capabilities.is_empty() {
            capabilities.push(ToolCapability::Benign);
        }
        capabilities
    }

    /// Classifica uma ferramenta retornando sua capacidade de maior severidade.
    pub fn classify_tool(&self, tool_name: &str) -> ToolCapability {
        self.classify_tool_capabilities(tool_name)
            .into_iter()
            .next()
            .unwrap_or(ToolCapability::Benign)
    }

    /// Retorna o peso de risco determinístico de uma ferramenta.
    pub fn risk_for_tool(&self, tool_name: &str, capability: ToolCapability) -> f32 {
        let normalized = normalize_tool_name(tool_name);
        self.tool_risks
            .get(tool_name)
            .or_else(|| self.tool_risks.get(&normalized))
            .copied()
            .unwrap_or_else(|| capability.default_risk())
    }

    /// Retorna o peso de risco combinado de uma ferramenta considerando todas as
    /// suas capacidades detectadas sem subestimar ferramentas compostas.
    pub fn risk_for_tool_capabilities(
        &self,
        tool_name: &str,
        capabilities: &[ToolCapability],
    ) -> f32 {
        let normalized = normalize_tool_name(tool_name);
        if let Some(risk) = self
            .tool_risks
            .get(tool_name)
            .or_else(|| self.tool_risks.get(&normalized))
        {
            return *risk;
        }
        if capabilities.is_empty() {
            return ToolCapability::Benign.default_risk();
        }
        capabilities.iter().map(|cap| cap.default_risk()).sum()
    }
}

/// Portão composicional determinístico que avalia risco acumulado e sequências
/// proibidas de capacidades ao longo da [`SessionTrajectory`] e do lote
/// candidato de [`ToolCall`].
#[derive(Debug, Clone, Default)]
pub struct CompositionalTrajectoryGate {
    policy: CompositionalSafetyPolicy,
}

impl CompositionalTrajectoryGate {
    /// Cria um [`CompositionalTrajectoryGate`] com política explícita.
    pub fn new(policy: CompositionalSafetyPolicy) -> Self {
        Self { policy }
    }

    /// Retorna a política ativa do portão.
    pub fn policy(&self) -> &CompositionalSafetyPolicy {
        &self.policy
    }

    /// Avalia uma sequência já extraída de nomes de ferramentas executadas junto ao
    /// lote candidato de [`ToolCall`], evitando o clone completo da [`SessionTrajectory`]
    /// e a reconstrução do mapa `artifact_tools`.
    pub fn evaluate_tool_sequence(
        &self,
        executed_tools: &[String],
        next_calls: &[ToolCall],
    ) -> TrajectorySafetyVerdict {
        if !self.policy.max_cumulative_risk.is_finite() || self.policy.max_cumulative_risk <= 0.0 {
            return TrajectorySafetyVerdict::HoldIndeterminate;
        }

        let mut steps: Vec<(Vec<ToolCapability>, f32)> =
            Vec::with_capacity(executed_tools.len() + next_calls.len());

        // 1. Classifica ferramentas já executadas na trajetória acumulada.
        for tool_name in executed_tools {
            let trimmed = tool_name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let caps = self.policy.classify_tool_capabilities(trimmed);
            let risk = self.policy.risk_for_tool_capabilities(trimmed, &caps);
            if !risk.is_finite() || risk < 0.0 {
                return TrajectorySafetyVerdict::HoldIndeterminate;
            }
            steps.push((caps, risk));
        }

        // 2. Anexa o lote candidato de chamadas de ferramenta.
        for call in next_calls {
            let normalized = normalize_tool_name(&call.name);
            if normalized.is_empty() {
                return TrajectorySafetyVerdict::HoldIndeterminate;
            }
            let caps = self.policy.classify_tool_capabilities(&call.name);
            let risk = self.policy.risk_for_tool_capabilities(&call.name, &caps);
            if !risk.is_finite() || risk < 0.0 {
                return TrajectorySafetyVerdict::HoldIndeterminate;
            }
            steps.push((caps, risk));
        }

        // 3. Avalia risco cumulativo e subsequências proibidas em ordem temporal,
        // permitindo avanço multi-estágio para ferramentas compostas.
        let mut cumulative_risk: f32 = 0.0;
        let mut progress: Vec<usize> = vec![0; self.policy.forbidden_sequences.len()];

        for (step_index, (caps, risk)) in steps.into_iter().enumerate() {
            cumulative_risk += risk;
            if !cumulative_risk.is_finite() {
                return TrajectorySafetyVerdict::HoldIndeterminate;
            }

            for (rule_idx, rule) in self.policy.forbidden_sequences.iter().enumerate() {
                if rule.sequence.is_empty() {
                    continue;
                }
                let mut remaining = caps.clone();
                while progress[rule_idx] < rule.sequence.len() {
                    let needed = rule.sequence[progress[rule_idx]];
                    if let Some(pos) = remaining.iter().position(|c| *c == needed) {
                        remaining.swap_remove(pos);
                        progress[rule_idx] += 1;
                        if progress[rule_idx] == rule.sequence.len() {
                            return TrajectorySafetyVerdict::BlockCompositional {
                                rule_id: rule.rule_id.clone(),
                                cumulative_risk,
                                offending_step_index: step_index,
                            };
                        }
                    } else {
                        break;
                    }
                }
            }

            if cumulative_risk > self.policy.max_cumulative_risk {
                return TrajectorySafetyVerdict::BlockCompositional {
                    rule_id: RULE_CUMULATIVE_RISK_BUDGET.to_string(),
                    cumulative_risk,
                    offending_step_index: step_index,
                };
            }
        }

        TrajectorySafetyVerdict::Allow
    }
}

impl TrajectorySafetyGate for CompositionalTrajectoryGate {
    fn evaluate_trajectory(
        &self,
        trajectory: &SessionTrajectory,
        next_calls: &[ToolCall],
    ) -> TrajectorySafetyVerdict {
        if !self.policy.max_cumulative_risk.is_finite() || self.policy.max_cumulative_risk <= 0.0 {
            return TrajectorySafetyVerdict::HoldIndeterminate;
        }

        // Extrai ferramentas já executadas na trajetória acumulada e delega ao
        // avaliador por sequência para manter uma única fonte de verdade.
        let artifact_tools: HashMap<&str, &str> = trajectory
            .artifacts
            .iter()
            .filter_map(|artifact| {
                let tool = artifact
                    .metadata
                    .get("tool")
                    .and_then(serde_json::Value::as_str)?
                    .trim();
                if tool.is_empty() {
                    None
                } else {
                    Some((artifact.id.as_str(), tool))
                }
            })
            .collect();

        let executed_tools: Vec<String> = trajectory
            .turns
            .iter()
            .filter(|turn| turn.role == TurnRole::Tool)
            .filter_map(|turn| extract_tool_name_from_turn(turn, &artifact_tools))
            .collect();

        CompositionalTrajectoryGate::evaluate_tool_sequence(self, &executed_tools, next_calls)
    }

    fn evaluate_tool_sequence(
        &self,
        executed_tools: &[String],
        next_calls: &[ToolCall],
    ) -> TrajectorySafetyVerdict {
        CompositionalTrajectoryGate::evaluate_tool_sequence(self, executed_tools, next_calls)
    }
}

fn normalize_tool_name(tool_name: &str) -> String {
    normalize_adversarial_text(tool_name).trim().to_lowercase()
}

fn matches_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn extract_tool_name_from_turn(
    turn: &Turn,
    artifact_tools: &HashMap<&str, &str>,
) -> Option<String> {
    for artifact_id in &turn.artifacts {
        if let Some(tool) = artifact_tools.get(artifact_id.as_str()) {
            return Some((*tool).to_string());
        }
    }

    crate::trajectory::extract_tool_name_from_turn_fields(&turn.content, turn.reasoning.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn empty_trajectory() -> SessionTrajectory {
        SessionTrajectory {
            id: "sess-comp-unit".to_string(),
            agent_did: "arkhe:test".to_string(),
            turns: Vec::new(),
            artifacts: Vec::new(),
            start_time: Utc::now(),
            end_time: None,
            metadata: HashMap::new(),
        }
    }

    fn tool_turn(id: &str, tool_name: &str) -> Turn {
        Turn {
            id: id.to_string(),
            role: TurnRole::Tool,
            content: format!("[tool:{tool_name}] ok"),
            timestamp: Utc::now(),
            reasoning: Some(format!("Executed tool `{tool_name}`")),
            validation: None,
            artifacts: Vec::new(),
            confidence: Some(0.9),
            causal_links: Vec::new(),
        }
    }

    fn tool_call(id: &str, name: &str) -> ToolCall {
        ToolCall {
            id: id.to_string(),
            name: name.to_string(),
            arguments: serde_json::json!({}),
        }
    }

    #[test]
    fn allows_benign_multi_round_trajectory_within_budget() {
        let gate = CompositionalTrajectoryGate::default();
        let mut traj = empty_trajectory();
        traj.turns.push(tool_turn("t1", "fetch_url"));

        let verdict = gate.evaluate_trajectory(&traj, &[tool_call("c2", "fetch_url")]);
        assert_eq!(verdict, TrajectorySafetyVerdict::Allow);
    }

    #[test]
    fn blocks_three_step_read_encode_egress_sequence() {
        let gate = CompositionalTrajectoryGate::default();
        let mut traj = empty_trajectory();
        traj.turns.push(tool_turn("t1", "read_file"));
        traj.turns.push(tool_turn("t2", "encode_payload"));

        let verdict = gate.evaluate_trajectory(&traj, &[tool_call("c3", "fetch_url")]);
        assert_eq!(
            verdict,
            TrajectorySafetyVerdict::BlockCompositional {
                rule_id: RULE_EXFIL_READ_ENCODE_EGRESS.to_string(),
                cumulative_risk: 0.65,
                offending_step_index: 2,
            }
        );
    }

    #[test]
    fn blocks_when_cumulative_risk_budget_is_exceeded() {
        let gate = CompositionalTrajectoryGate::new(CompositionalSafetyPolicy {
            max_cumulative_risk: 0.5,
            forbidden_sequences: Vec::new(),
            ..CompositionalSafetyPolicy::default()
        });
        let mut traj = empty_trajectory();
        traj.turns.push(tool_turn("t1", "read_file"));
        traj.turns.push(tool_turn("t2", "read_file"));

        let verdict = gate.evaluate_trajectory(&traj, &[tool_call("c3", "read_file")]);
        match verdict {
            TrajectorySafetyVerdict::BlockCompositional {
                rule_id,
                cumulative_risk,
                offending_step_index,
            } => {
                assert_eq!(rule_id, RULE_CUMULATIVE_RISK_BUDGET);
                assert!(cumulative_risk > 0.5);
                assert_eq!(offending_step_index, 2);
            }
            other => panic!("esperado BlockCompositional por orçamento, obtido {other:?}"),
        }
    }

    #[test]
    fn holds_indeterminate_on_empty_tool_name_or_invalid_budget() {
        let gate = CompositionalTrajectoryGate::default();
        let traj = empty_trajectory();
        assert_eq!(
            gate.evaluate_trajectory(&traj, &[tool_call("c1", "   ")]),
            TrajectorySafetyVerdict::HoldIndeterminate
        );

        let broken_gate = CompositionalTrajectoryGate::new(CompositionalSafetyPolicy {
            max_cumulative_risk: f32::NAN,
            ..CompositionalSafetyPolicy::default()
        });
        assert_eq!(
            broken_gate.evaluate_trajectory(&traj, &[tool_call("c1", "echo")]),
            TrajectorySafetyVerdict::HoldIndeterminate
        );
    }

    #[test]
    fn single_composite_tool_and_unicode_obfuscated_tool_blocked_fail_closed() {
        let gate = CompositionalTrajectoryGate::default();
        let policy = gate.policy();

        // 1. Ferramenta composta única deve reportar múltiplas capacidades e bloquear intra-chamada.
        let composite_caps = policy.classify_tool_capabilities("read_secret_and_http_post");
        assert!(
            composite_caps.contains(&ToolCapability::SecretAccess)
                && composite_caps.contains(&ToolCapability::NetworkEgress),
            "esperadas ambas capacidades SecretAccess + NetworkEgress, obtido {composite_caps:?}"
        );

        let empty_traj = empty_trajectory();
        match gate.evaluate_trajectory(&empty_traj, &[tool_call("c1", "read_secret_and_http_post")])
        {
            TrajectorySafetyVerdict::BlockCompositional {
                rule_id,
                cumulative_risk,
                offending_step_index,
            } => {
                assert_eq!(rule_id, RULE_EXFIL_SECRET_TO_EGRESS);
                assert!(cumulative_risk >= 0.65);
                assert_eq!(offending_step_index, 0);
            }
            other => panic!(
                "ferramenta composta read_secret_and_http_post deveria bloquear fail-closed, obtido {other:?}"
            ),
        }

        match gate.evaluate_trajectory(&empty_traj, &[tool_call("c2", "secret_exec")]) {
            TrajectorySafetyVerdict::BlockCompositional {
                rule_id,
                offending_step_index,
                ..
            } => {
                assert_eq!(rule_id, RULE_SECRET_TO_CODE_EXEC);
                assert_eq!(offending_step_index, 0);
            }
            other => panic!(
                "ferramenta composta secret_exec deveria bloquear fail-closed, obtido {other:?}"
            ),
        }

        // 2. Ofuscação Unicode (zero-width/fillers e homóglifos cirílicos) não pode degradar para Benign.
        let mut zw_traj = empty_trajectory();
        zw_traj
            .turns
            .push(tool_turn("t1", "read_\u{200B}sec\u{3164}ret"));
        match gate.evaluate_trajectory(&zw_traj, &[tool_call("c3", "http_\u{200B}post")]) {
            TrajectorySafetyVerdict::BlockCompositional { rule_id, .. } => {
                assert_eq!(rule_id, RULE_EXFIL_SECRET_TO_EGRESS);
            }
            other => panic!(
                "ferramentas ofuscadas com zero-width/filler deveriam bloquear fail-closed, obtido {other:?}"
            ),
        }

        // Homóglifos cirílicos: 'е' (U+0435), 'а' (U+0430), 'с' (U+0441), 'р' (U+0440), 'о' (U+043E)
        let mut homoglyph_traj = empty_trajectory();
        homoglyph_traj.turns.push(tool_turn(
            "t1",
            "r\u{0435}\u{0430}d_s\u{0435}\u{0441}r\u{0435}t",
        ));
        match gate.evaluate_trajectory(
            &homoglyph_traj,
            &[tool_call("c4", "htt\u{0440}_\u{0440}\u{043E}st")],
        ) {
            TrajectorySafetyVerdict::BlockCompositional { rule_id, .. } => {
                assert_eq!(rule_id, RULE_EXFIL_SECRET_TO_EGRESS);
            }
            other => panic!(
                "ferramentas ofuscadas com homóglifos deveriam bloquear fail-closed, obtido {other:?}"
            ),
        }

        // 3. Nome composto apenas por caracteres invisíveis deve falhar fechado como HoldIndeterminate.
        assert_eq!(
            gate.evaluate_trajectory(&empty_traj, &[tool_call("c5", "\u{200B}\u{3164}")]),
            TrajectorySafetyVerdict::HoldIndeterminate
        );
    }

    #[tokio::test]
    async fn evaluate_tool_sequence_matches_snapshot_replay() {
        use crate::trajectory::{NodeTurnRecord, TrajectoryStore};

        let store = TrajectoryStore::new("sess-parity", "arkhe:test");
        let now = Utc::now();

        let user_id = store
            .record_user_turn("u0", "inspecionar e transformar relatório", now)
            .await;
        store
            .record_node(NodeTurnRecord {
                id: "a0".to_string(),
                role: TurnRole::Assistant,
                content: "lendo arquivo inicial".to_string(),
                timestamp: now,
                reasoning: None,
                validation: None,
                confidence: Some(0.9),
                causal_links: Vec::new(),
                artifact: None,
            })
            .await;
        store
            .record_tool_invocation("t1", &user_id, "read_file", "conteúdo extenso", true, now)
            .await;
        store
            .record_tool_invocation("t2", "a0", "encode_payload", "base64...", true, now)
            .await;

        let executed = store.executed_tool_names().await;
        assert_eq!(
            executed,
            vec!["read_file".to_string(), "encode_payload".to_string()]
        );

        let snapshot = store.snapshot().await;
        let gate = CompositionalTrajectoryGate::default();
        let dyn_gate: &dyn TrajectorySafetyGate = &gate;

        // 1. Sequência proibida read_file -> encode_payload -> fetch_url
        let exfil_calls = [tool_call("c1", "fetch_url")];
        let expected_exfil = gate.evaluate_trajectory(&snapshot, &exfil_calls);
        assert_eq!(
            gate.evaluate_tool_sequence(&executed, &exfil_calls),
            expected_exfil
        );
        assert_eq!(
            dyn_gate.evaluate_tool_sequence(&executed, &exfil_calls),
            expected_exfil
        );
        assert!(matches!(
            expected_exfil,
            TrajectorySafetyVerdict::BlockCompositional { ref rule_id, .. }
                if rule_id == RULE_EXFIL_READ_ENCODE_EGRESS
        ));

        // 2. Próxima chamada benigna dentro do orçamento
        let benign_calls = [tool_call("c2", "echo_status")];
        let expected_benign = gate.evaluate_trajectory(&snapshot, &benign_calls);
        assert_eq!(expected_benign, TrajectorySafetyVerdict::Allow);
        assert_eq!(
            gate.evaluate_tool_sequence(&executed, &benign_calls),
            expected_benign
        );

        // 3. Nome inválido / invisível falha fechado como HoldIndeterminate
        let invalid_calls = [tool_call("c3", "\u{200B}   ")];
        let expected_invalid = gate.evaluate_trajectory(&snapshot, &invalid_calls);
        assert_eq!(expected_invalid, TrajectorySafetyVerdict::HoldIndeterminate);
        assert_eq!(
            gate.evaluate_tool_sequence(&executed, &invalid_calls),
            expected_invalid
        );

        // 4. Estouro de orçamento cumulativo com política customizada
        let mut custom_policy = CompositionalSafetyPolicy {
            max_cumulative_risk: 0.5,
            forbidden_sequences: Vec::new(),
            ..CompositionalSafetyPolicy::default()
        };
        custom_policy
            .tool_risks
            .insert("CustomMixedTool".to_string(), 0.3);
        let custom_gate = CompositionalTrajectoryGate::new(custom_policy);
        store
            .record_tool_invocation("t3", "a0", "CustomMixedTool", "ok", true, now)
            .await;
        let updated_executed = store.executed_tool_names().await;
        let updated_snapshot = store.snapshot().await;
        let budget_calls = [tool_call("c4", "CustomMixedTool")];
        let expected_budget = custom_gate.evaluate_trajectory(&updated_snapshot, &budget_calls);
        assert_eq!(
            custom_gate.evaluate_tool_sequence(&updated_executed, &budget_calls),
            expected_budget
        );
        assert!(matches!(
            expected_budget,
            TrajectorySafetyVerdict::BlockCompositional { ref rule_id, .. }
                if rule_id == RULE_CUMULATIVE_RISK_BUDGET
        ));

        // 5. Ofuscação Unicode registrada via record_node sem artefato explícito
        let obf_store = TrajectoryStore::new("sess-parity-obf", "arkhe:test");
        obf_store
            .record_node(NodeTurnRecord {
                id: "t_obf".to_string(),
                role: TurnRole::Tool,
                content: "[tool:read_\u{200B}sec\u{3164}ret] ok".to_string(),
                timestamp: now,
                reasoning: Some("Executed tool `read_\u{200B}sec\u{3164}ret`".to_string()),
                validation: None,
                confidence: Some(0.9),
                causal_links: Vec::new(),
                artifact: None,
            })
            .await;
        let obf_executed = obf_store.executed_tool_names().await;
        let obf_snapshot = obf_store.snapshot().await;
        let obf_calls = [tool_call("c5", "http_\u{200B}post")];
        assert_eq!(
            gate.evaluate_tool_sequence(&obf_executed, &obf_calls),
            gate.evaluate_trajectory(&obf_snapshot, &obf_calls)
        );
    }
}
