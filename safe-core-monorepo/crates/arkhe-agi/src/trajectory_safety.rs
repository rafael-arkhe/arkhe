//! Portão composicional determinístico de segurança de trajetória
//! (`TrajectorySafetyGate` e [`CompositionalTrajectoryGate`]).
//!
//! Avalia a [`SessionTrajectory`] acumulada junto ao lote candidato de
//! [`ToolCall`] antes do despacho de ferramentas no loop ReAct do
//! [`crate::coordinator::AgiCoordinator`], bloqueando em modo fail-closed
//! tanto o estouro do orçamento cumulativo de risco quanto sequências
//! proibidas de capacidades entre turnos.

use arkhe_inference::ToolCall;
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
    /// Classifica uma ferramenta pelo mapa explícito da política ou por
    /// heurística determinística sobre o identificador normalizado.
    pub fn classify_tool(&self, tool_name: &str) -> ToolCapability {
        let normalized = tool_name.trim().to_ascii_lowercase();
        if let Some(cap) = self
            .tool_capabilities
            .get(tool_name)
            .or_else(|| self.tool_capabilities.get(&normalized))
        {
            return *cap;
        }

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
            ToolCapability::SecretAccess
        } else if matches_any(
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
            ToolCapability::PrivilegeMutation
        } else if matches_any(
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
            ToolCapability::CodeExecution
        } else if matches_any(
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
            ToolCapability::NetworkEgress
        } else if matches_any(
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
            ToolCapability::TransformOrEncode
        } else if matches_any(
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
            ToolCapability::SensitiveRead
        } else {
            ToolCapability::Benign
        }
    }

    /// Retorna o peso de risco determinístico de uma ferramenta.
    pub fn risk_for_tool(&self, tool_name: &str, capability: ToolCapability) -> f32 {
        let normalized = tool_name.trim().to_ascii_lowercase();
        self.tool_risks
            .get(tool_name)
            .or_else(|| self.tool_risks.get(&normalized))
            .copied()
            .unwrap_or_else(|| capability.default_risk())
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

        let mut steps: Vec<(ToolCapability, f32)> = Vec::new();

        // 1. Extrai ferramentas já executadas na trajetória acumulada.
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

        for turn in &trajectory.turns {
            if turn.role != TurnRole::Tool {
                continue;
            }
            if let Some(tool_name) = extract_tool_name_from_turn(turn, &artifact_tools) {
                let cap = self.policy.classify_tool(&tool_name);
                let risk = self.policy.risk_for_tool(&tool_name, cap);
                if !risk.is_finite() || risk < 0.0 {
                    return TrajectorySafetyVerdict::HoldIndeterminate;
                }
                steps.push((cap, risk));
            }
        }

        // 2. Anexa o lote candidato de chamadas de ferramenta.
        for call in next_calls {
            let trimmed = call.name.trim();
            if trimmed.is_empty() {
                return TrajectorySafetyVerdict::HoldIndeterminate;
            }
            let cap = self.policy.classify_tool(trimmed);
            let risk = self.policy.risk_for_tool(trimmed, cap);
            if !risk.is_finite() || risk < 0.0 {
                return TrajectorySafetyVerdict::HoldIndeterminate;
            }
            steps.push((cap, risk));
        }

        // 3. Avalia risco cumulativo e subsequências proibidas em ordem temporal.
        let mut cumulative_risk: f32 = 0.0;
        let mut progress: Vec<usize> = vec![0; self.policy.forbidden_sequences.len()];

        for (step_index, (cap, risk)) in steps.into_iter().enumerate() {
            cumulative_risk += risk;
            if !cumulative_risk.is_finite() {
                return TrajectorySafetyVerdict::HoldIndeterminate;
            }

            for (rule_idx, rule) in self.policy.forbidden_sequences.iter().enumerate() {
                if rule.sequence.is_empty() {
                    continue;
                }
                if rule.sequence[progress[rule_idx]] == cap {
                    progress[rule_idx] += 1;
                    if progress[rule_idx] == rule.sequence.len() {
                        return TrajectorySafetyVerdict::BlockCompositional {
                            rule_id: rule.rule_id.clone(),
                            cumulative_risk,
                            offending_step_index: step_index,
                        };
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

    if let Some(rest) = turn.content.trim_start().strip_prefix("[tool:") {
        if let Some(end) = rest.find(']') {
            let head = rest[..end].trim();
            let tool = head.strip_suffix(" failed").unwrap_or(head).trim();
            if !tool.is_empty() {
                return Some(tool.to_string());
            }
        }
    }

    if let Some(reasoning) = turn.reasoning.as_deref() {
        if let Some(rest) = reasoning.strip_prefix("Executed tool `") {
            if let Some(end) = rest.find('`') {
                let tool = rest[..end].trim();
                if !tool.is_empty() {
                    return Some(tool.to_string());
                }
            }
        }
    }

    None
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
}
