use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ─── Request ────────────────────────────────────────────────────────────────

/// Struct `InferenceRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceRequest {
    /// Field `messages`.
    pub messages: Vec<ChatMessage>,
    /// Field `params`.
    pub params: SamplingParams,
    /// Field `tools`.
    #[serde(default)]
    pub tools: Vec<ToolDefinition>,
    /// Field `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

impl InferenceRequest {
    /// Construtor simples — única mensagem de usuário.
    pub fn simple(prompt: &str) -> Self {
        Self {
            messages: vec![ChatMessage::user(prompt)],
            params: SamplingParams::default(),
            tools: Vec::new(),
            session_id: None,
        }
    }

    /// Construtor com sistema + usuário.
    pub fn with_system(system: &str, user: &str) -> Self {
        Self {
            messages: vec![ChatMessage::system(system), ChatMessage::user(user)],
            params: SamplingParams::default(),
            tools: Vec::new(),
            session_id: None,
        }
    }
}

// ─── Message ────────────────────────────────────────────────────────────────

/// Struct `ChatMessage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    /// Field `role`.
    pub role: ChatRole,
    /// Field `content`.
    pub content: String,
    /// Field `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Field `tool_calls`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
}

impl ChatMessage {
    /// Associated function `system`.
    pub fn system(content: &str) -> Self {
        Self {
            role: ChatRole::System,
            content: content.to_string(),
            name: None,
            tool_calls: Vec::new(),
        }
    }
    /// Associated function `user`.
    pub fn user(content: &str) -> Self {
        Self {
            role: ChatRole::User,
            content: content.to_string(),
            name: None,
            tool_calls: Vec::new(),
        }
    }
    /// Associated function `assistant`.
    pub fn assistant(content: &str) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.to_string(),
            name: None,
            tool_calls: Vec::new(),
        }
    }
    /// Associated function `tool`.
    pub fn tool(name: &str, content: &str, _call_id: &str) -> Self {
        Self {
            role: ChatRole::Tool,
            content: content.to_string(),
            name: Some(name.to_string()),
            tool_calls: Vec::new(),
        }
    }
}

/// Enum `ChatRole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChatRole {
    /// Variant `System`.
    System,
    /// Variant `User`.
    User,
    /// Variant `Assistant`.
    Assistant,
    /// Variant `Tool`.
    Tool,
}

// ─── Sampling ───────────────────────────────────────────────────────────────

/// Struct `SamplingParams`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamplingParams {
    /// Field `temperature`.
    #[serde(default = "default_temperature")]
    pub temperature: f32,
    /// Field `top_p`.
    #[serde(default = "default_top_p")]
    pub top_p: f32,
    /// Field `top_k`.
    #[serde(default = "default_top_k")]
    pub top_k: u32,
    /// Field `max_tokens`.
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
    /// Field `stop_sequences`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stop_sequences: Vec<String>,
    /// Field `stream`.
    #[serde(default)]
    pub stream: bool,
}

fn default_temperature() -> f32 {
    0.7
}
fn default_top_p() -> f32 {
    0.9
}
fn default_top_k() -> u32 {
    40
}
fn default_max_tokens() -> u32 {
    4096
}

impl Default for SamplingParams {
    fn default() -> Self {
        Self {
            temperature: default_temperature(),
            top_p: default_top_p(),
            top_k: default_top_k(),
            max_tokens: default_max_tokens(),
            stop_sequences: Vec::new(),
            stream: false,
        }
    }
}

// ─── Tools ──────────────────────────────────────────────────────────────────

/// Struct `ToolDefinition`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefinition {
    /// Field `name`.
    pub name: String,
    /// Field `description`.
    pub description: String,
    /// Field `parameters`.
    pub parameters: serde_json::Value,
}

/// Struct `ToolCall`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    /// Field `id`.
    pub id: String,
    /// Field `name`.
    pub name: String,
    /// Field `arguments`.
    pub arguments: serde_json::Value,
}

// ─── Response ───────────────────────────────────────────────────────────────

/// Struct `InferenceResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceResponse {
    /// Field `content`.
    pub content: String,
    /// Field `tool_calls`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    /// Field `usage`.
    pub usage: TokenUsage,
    /// Field `finish_reason`.
    pub finish_reason: FinishReason,
    /// Field `timestamp`.
    pub timestamp: DateTime<Utc>,
    /// Field `metadata`.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub metadata: HashMap<String, String>,
}

// ─── Streaming ──────────────────────────────────────────────────────────────

/// Evento de streaming — enviado token a token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamChunk {
    /// Field `token`.
    pub token: String,
    /// Field `finish_reason`.
    pub finish_reason: Option<FinishReason>,
    /// Field `timestamp`.
    pub timestamp: DateTime<Utc>,
}

/// Eventos possíveis durante streaming.
#[derive(Debug, Clone)]
pub enum StreamEvent {
    /// Token recebido.
    Token(String),
    /// Streaming completo.
    Done(FinishReason),
    /// Erro durante streaming.
    Error(String),
}

// ─── TokenUsage ─────────────────────────────────────────────────────────────

/// Struct `TokenUsage`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct TokenUsage {
    /// Field `prompt_tokens`.
    pub prompt_tokens: u32,
    /// Field `completion_tokens`.
    pub completion_tokens: u32,
    /// Field `total_tokens`.
    pub total_tokens: u32,
}

impl TokenUsage {
    /// Associated function `new`.
    pub fn new(prompt_tokens: u32, completion_tokens: u32) -> Self {
        Self {
            prompt_tokens,
            completion_tokens,
            total_tokens: prompt_tokens + completion_tokens,
        }
    }

    /// Method `is_zero`.
    pub fn is_zero(&self) -> bool {
        self.total_tokens == 0
    }

    /// Method `add`.
    pub fn add(&self, other: &Self) -> Self {
        Self {
            prompt_tokens: self.prompt_tokens + other.prompt_tokens,
            completion_tokens: self.completion_tokens + other.completion_tokens,
            total_tokens: self.total_tokens + other.total_tokens,
        }
    }

    /// Zera os contadores (útil para reset entre turnos).
    pub fn reset(&self) -> Self {
        Self::default()
    }
}

impl std::fmt::Display for TokenUsage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}+{}={}",
            self.prompt_tokens, self.completion_tokens, self.total_tokens
        )
    }
}

// ─── FinishReason ───────────────────────────────────────────────────────────

/// Enum `FinishReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FinishReason {
    /// Variant `Stop`.
    Stop,
    /// Variant `Length`.
    Length,
    /// Variant `ToolCall`.
    ToolCall,
    /// Variant `Error`.
    Error,
}

impl std::fmt::Display for FinishReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stop => write!(f, "stop"),
            Self::Length => write!(f, "length"),
            Self::ToolCall => write!(f, "tool_call"),
            Self::Error => write!(f, "error"),
        }
    }
}

#[cfg(test)]
mod token_usage_tests {
    use super::*;

    #[test]
    fn new_sums_total() {
        let u = TokenUsage::new(30, 12);
        assert_eq!(u.total_tokens, 42);
        assert!(!u.is_zero());
    }

    #[test]
    fn default_is_zero_and_add_accumulates() {
        let z = TokenUsage::default();
        assert!(z.is_zero());
        let a = TokenUsage::new(10, 5);
        let b = TokenUsage::new(1, 2);
        let s = a.add(&b);
        assert_eq!(s.prompt_tokens, 11);
        assert_eq!(s.completion_tokens, 7);
        assert_eq!(s.total_tokens, 18);
    }

    #[test]
    fn display_format_is_stable() {
        assert_eq!(format!("{}", TokenUsage::new(3, 4)), "3+4=7");
    }
}
