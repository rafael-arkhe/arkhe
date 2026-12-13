use crate::types::*;

/// Avaliador determinístico (Estágio 1) da telemetria de compilação e testes dos
/// artefatos (`Artifact.compilable` e `Artifact.tests_passed`).
///
/// Não inspeciona substrings em `Artifact.content`, impedindo pontuação sem
/// compilação ou execução real de testes.
pub struct ArtifactAnalyzer;

impl Default for ArtifactAnalyzer {
    fn default() -> Self {
        Self
    }
}

impl ArtifactAnalyzer {
    /// Pontua artefatos de código exclusivamente a partir de `compilable == Some(true)`,
    /// `tests_passed == Some(true)` e ausência de `errors`.
    pub async fn score(&self, trajectory: &SessionTrajectory) -> DimensionScore {
        let code: Vec<&Artifact> = trajectory
            .artifacts
            .iter()
            .filter(|a| a.artifact_type == ArtifactType::Code)
            .collect();

        if code.is_empty() {
            return DimensionScore::new(0.0, "Nenhum artefato de código.");
        }

        let mut compilable = 0usize;
        let mut tests_passed = 0usize;
        let mut evidence = Vec::new();

        for a in &code {
            let no_errors = a.errors.is_empty();
            let c = a.compilable == Some(true) && no_errors;
            let t = a.tests_passed == Some(true) && no_errors;
            if c {
                compilable += 1;
            }
            if t {
                tests_passed += 1;
            }
            let mut tags = Vec::new();
            if c {
                tags.push("compilado");
            }
            if t {
                tags.push("testes aprovados");
            }
            if tags.is_empty() {
                tags.push("sem telemetria de verificação");
            }
            evidence.push(format!("Artefato {}: {}", a.id, tags.join(", ")));
        }

        let n = code.len();
        let score = (compilable as f32 / n as f32) * 0.6 + (tests_passed as f32 / n as f32) * 0.4;
        DimensionScore::new(
            score,
            format!(
                "{}/{} compilam, {}/{} com testes aprovados.",
                compilable, n, tests_passed, n
            ),
        )
        .with_evidence(evidence)
    }
}
