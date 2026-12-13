//! Histórico de sessão — mantém estado e metadados entre turnos.

use arkhe_inference::{ChatMessage, TokenUsage};
use arkhe_session_evaluator::{
    Artifact, ArtifactType, CausalLink, CausalRelation, ValidationOutcome,
};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, VecDeque};

const MAX_HISTORY_TURNS: usize = 100;

/// Per-turn metadata stored alongside each [`ChatMessage`] in [`SessionHistory`].
#[derive(Debug, Clone)]
pub struct TurnMetadata {
    /// Monotonic turn identifier within the session (e.g., `"t0"`, `"t1"`).
    pub turn_id: String,
    /// Actual UTC timestamp when this turn was recorded.
    pub timestamp: DateTime<Utc>,
    /// Optional reasoning summary (e.g., from `InferenceResponse::metadata`).
    pub reasoning: Option<String>,
    /// Optional geometric verification or tool execution validation outcome.
    pub validation: Option<ValidationOutcome>,
    /// Identifiers of artifacts produced during this turn (e.g., tool outputs).
    pub artifacts: Vec<String>,
    /// Confidence score in `[0.0, 1.0]` derived from finish reason and tool success.
    pub confidence: Option<f32>,
    /// Causal links pointing from triggering prior turns to this turn.
    pub causal_links: Vec<CausalLink>,
}

/// One tool execution turn captured during a bounded ReAct loop.
#[derive(Debug, Clone)]
pub struct RecordedToolTurn {
    /// The `ChatMessage::tool(...)` message sent back to the inference engine.
    pub message: ChatMessage,
    /// Actual UTC timestamp when the tool finished executing.
    pub timestamp: DateTime<Utc>,
    /// Name of the invoked tool.
    pub tool_name: String,
    /// Whether the tool succeeded without safety rejection or execution error.
    pub succeeded: bool,
}

/// Details for recording a full turn (user input, optional tool turns, and final assistant reply).
#[derive(Debug, Clone)]
pub struct RecordedTurn {
    /// User input text.
    pub user_input: String,
    /// UTC timestamp when the user input was received.
    pub user_timestamp: DateTime<Utc>,
    /// Tool turns executed during the ReAct loop for this user input.
    pub tool_turns: Vec<RecordedToolTurn>,
    /// Final assistant response text.
    pub assistant_response: String,
    /// UTC timestamp when the assistant response was finalized.
    pub assistant_timestamp: DateTime<Utc>,
    /// Optional reasoning summary extracted from `InferenceResponse::metadata`.
    pub reasoning: Option<String>,
    /// Geometric verification outcome.
    pub validation: Option<ValidationOutcome>,
    /// Confidence score derived from finish reason and tool execution success.
    pub confidence: Option<f32>,
    /// Aggregated token usage across all inference rounds for this turn.
    pub usage: TokenUsage,
}

/// Histórico de uma sessão de conversa.
#[derive(Debug, Clone)]
pub struct SessionHistory {
    session_id: String,
    messages: VecDeque<ChatMessage>,
    metadata: VecDeque<TurnMetadata>,
    artifacts: Vec<Artifact>,
    started_at: DateTime<Utc>,
    next_turn_seq: u64,
    total_usage: TokenUsage,
    turn_count: u64,
}

impl SessionHistory {
    /// Associated function `new`.
    pub fn new(session_id: &str) -> Self {
        Self {
            session_id: session_id.to_string(),
            messages: VecDeque::with_capacity(MAX_HISTORY_TURNS),
            metadata: VecDeque::with_capacity(MAX_HISTORY_TURNS),
            artifacts: Vec::new(),
            started_at: Utc::now(),
            next_turn_seq: 0,
            total_usage: TokenUsage::default(),
            turn_count: 0,
        }
    }

    /// Method `session_id`.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Method `turn_count`.
    pub fn turn_count(&self) -> u64 {
        self.turn_count
    }

    /// Method `total_usage`.
    pub fn total_usage(&self) -> &TokenUsage {
        &self.total_usage
    }

    /// Method `messages`.
    pub fn messages(&self) -> &VecDeque<ChatMessage> {
        &self.messages
    }

    /// Returns per-turn metadata aligned 1:1 with [`Self::messages`].
    pub fn metadata(&self) -> &VecDeque<TurnMetadata> {
        &self.metadata
    }

    /// Returns all session-level artifacts captured during tool executions.
    pub fn artifacts(&self) -> &[Artifact] {
        &self.artifacts
    }

    /// Returns the UTC timestamp when this session history was created.
    pub fn started_at(&self) -> DateTime<Utc> {
        self.started_at
    }

    fn alloc_turn_id(&mut self) -> String {
        let id = format!("t{}", self.next_turn_seq);
        self.next_turn_seq += 1;
        id
    }

    /// Adiciona uma mensagem ao histórico com metadados padrão.
    pub fn push(&mut self, message: ChatMessage) {
        let turn_id = self.alloc_turn_id();
        let meta = TurnMetadata {
            turn_id,
            timestamp: Utc::now(),
            reasoning: None,
            validation: None,
            artifacts: Vec::new(),
            confidence: None,
            causal_links: Vec::new(),
        };
        self.push_with_metadata(message, meta);
    }

    /// Appends a message together with explicit [`TurnMetadata`].
    pub fn push_with_metadata(&mut self, message: ChatMessage, meta: TurnMetadata) {
        self.messages.push_back(message);
        self.metadata.push_back(meta);
        if self.messages.len() > MAX_HISTORY_TURNS {
            self.messages.pop_front();
            self.metadata.pop_front();
        }
    }

    /// Adiciona par usuário+assistente e acumula uso.
    pub fn push_turn(&mut self, user: &str, assistant: &str, usage: TokenUsage) {
        let now = Utc::now();
        self.push_recorded_turn(RecordedTurn {
            user_input: user.to_string(),
            user_timestamp: now,
            tool_turns: Vec::new(),
            assistant_response: assistant.to_string(),
            assistant_timestamp: now,
            reasoning: None,
            validation: None,
            confidence: None,
            usage,
        });
    }

    /// Records a full coordinator turn with timestamps, tool turns, artifacts,
    /// geometric validation outcome, confidence score, and causal links.
    pub fn push_recorded_turn(&mut self, turn: RecordedTurn) {
        let user_turn_id = self.alloc_turn_id();
        self.push_with_metadata(
            ChatMessage::user(&turn.user_input),
            TurnMetadata {
                turn_id: user_turn_id.clone(),
                timestamp: turn.user_timestamp,
                reasoning: None,
                validation: None,
                artifacts: Vec::new(),
                confidence: None,
                causal_links: Vec::new(),
            },
        );

        let mut assistant_causal_links = vec![CausalLink {
            from_turn: user_turn_id.clone(),
            to_turn: String::new(), // filled once assistant_turn_id is allocated
            relation: CausalRelation::Premise,
            strength: 0.9,
        }];
        let mut assistant_artifact_ids = Vec::new();
        let mut tool_link_entries = Vec::new();

        for tool_turn in turn.tool_turns {
            let tool_turn_id = self.alloc_turn_id();
            let artifact_id = format!("artifact:{}:{}", tool_turn_id, tool_turn.tool_name);
            let mut art_meta = HashMap::new();
            art_meta.insert(
                "tool_name".to_string(),
                serde_json::Value::String(tool_turn.tool_name.clone()),
            );
            art_meta.insert(
                "succeeded".to_string(),
                serde_json::Value::Bool(tool_turn.succeeded),
            );
            self.artifacts.push(Artifact {
                id: artifact_id.clone(),
                artifact_type: ArtifactType::Other,
                content: tool_turn.message.content.clone(),
                metadata: art_meta,
                compilable: None,
                tests_passed: Some(tool_turn.succeeded),
                errors: if tool_turn.succeeded {
                    Vec::new()
                } else {
                    vec![tool_turn.message.content.clone()]
                },
            });

            self.push_with_metadata(
                tool_turn.message,
                TurnMetadata {
                    turn_id: tool_turn_id.clone(),
                    timestamp: tool_turn.timestamp,
                    reasoning: None,
                    validation: Some(if tool_turn.succeeded {
                        ValidationOutcome::Verified
                    } else {
                        ValidationOutcome::Failed
                    }),
                    artifacts: vec![artifact_id.clone()],
                    confidence: Some(if tool_turn.succeeded { 1.0 } else { 0.0 }),
                    causal_links: vec![CausalLink {
                        from_turn: user_turn_id.clone(),
                        to_turn: tool_turn_id.clone(),
                        relation: CausalRelation::Premise,
                        strength: 0.85,
                    }],
                },
            );

            assistant_artifact_ids.push(artifact_id);
            tool_link_entries.push((tool_turn_id, tool_turn.succeeded));
        }

        let assistant_turn_id = self.alloc_turn_id();
        assistant_causal_links[0].to_turn = assistant_turn_id.clone();
        for (tool_turn_id, succeeded) in tool_link_entries {
            assistant_causal_links.push(CausalLink {
                from_turn: tool_turn_id,
                to_turn: assistant_turn_id.clone(),
                relation: CausalRelation::Validation,
                strength: if succeeded { 0.85 } else { 0.4 },
            });
        }

        self.push_with_metadata(
            ChatMessage::assistant(&turn.assistant_response),
            TurnMetadata {
                turn_id: assistant_turn_id,
                timestamp: turn.assistant_timestamp,
                reasoning: turn.reasoning,
                validation: turn.validation,
                artifacts: assistant_artifact_ids,
                confidence: turn.confidence,
                causal_links: assistant_causal_links,
            },
        );

        self.total_usage = self.total_usage.add(&turn.usage);
        self.turn_count += 1;
    }

    /// Retorna todas as mensagens como vec (para InferenceRequest).
    pub fn to_vec(&self) -> Vec<ChatMessage> {
        self.messages.iter().cloned().collect()
    }

    /// Limpa o histórico mantendo o session_id.
    pub fn clear(&mut self) {
        self.messages.clear();
        self.metadata.clear();
        self.artifacts.clear();
        self.next_turn_seq = 0;
        self.total_usage = TokenUsage::default();
        self.turn_count = 0;
    }
}
