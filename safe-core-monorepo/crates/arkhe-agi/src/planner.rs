//! Task planning and deterministic sentence splitting.
//!
//! [`TaskPlanner`] abstracts how `AgiCoordinator::process_planned` decomposes
//! one input into an ordered [`Plan`] of [`PlanStep`] items before executing
//! each step through `process()`.
//!
//! Two implementations ship out of the box:
//!
//! - [`SentencePlanner`] (the default): wraps [`decompose`], a synchronous,
//!   total, deterministic sentence-boundary splitter. A single sentence
//!   produces one step, and the same input always yields the same plan.
//! - [`LlmTaskPlanner`]: prompts an [`InferenceEngine`](arkhe_inference::InferenceEngine)
//!   for a JSON array of structured steps (with optional `rationale`) and falls
//!   back to a single step on inference or parse failure.
//!
//! # How [`decompose`] works
//!
//! A step ends after a run of `.`, `!`, or `?` that is followed by
//! whitespace or by the end of the input. The punctuation stays attached to
//! the sentence it closes, so `"Really?!"` is one step ending `Really?!`,
//! and each step is trimmed of surrounding whitespace. An input with no
//! sentence-ending punctuation is a single step — one `process()` call,
//! indistinguishable from calling `process` directly — which is what makes
//! `"hello arkhe"` decompose to exactly one step.
//!
//! Empty input, and input that is nothing but whitespace, decompose to a
//! plan with **no steps**: there is nothing to ask, and `process_planned`
//! therefore returns `Ok(vec![])` having recorded no turn — rather than
//! fabricating a turn from an empty question.
//!
//! ```
//! use arkhe_agi::planner::decompose;
//!
//! let plan = decompose("What is X? What is Y?");
//! let texts: Vec<&str> = plan.steps.iter().map(|s| s.text.as_str()).collect();
//! assert_eq!(texts, ["What is X?", "What is Y?"]);
//!
//! // One sentence, one step — `process_planned` then behaves like `process`.
//! assert_eq!(decompose("hello arkhe").steps.len(), 1);
//!
//! // Nothing to ask.
//! assert!(decompose("   \n ").steps.is_empty());
//! ```

use arkhe_inference::{InferenceEngine, InferenceRequest};
use serde::Deserialize;
use std::sync::Arc;
use tracing::warn;

/// Default system prompt used by [`LlmTaskPlanner`] to request a structured JSON plan.
const DEFAULT_PLANNER_PROMPT: &str = "You are a task planner. Decompose the user request into an ordered JSON array of executable steps. Respond ONLY with a JSON array of strings or objects of the form {\"text\": \"...\", \"rationale\": \"...\"}. Do not split sentences on abbreviations such as \"Dr.\".";

/// One step of a [`Plan`]: the text handed to `AgiCoordinator::process`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    /// The step's text with surrounding whitespace trimmed and its
    /// sentence-ending punctuation kept — the coordinator passes this
    /// verbatim as a `process()` input.
    pub text: String,
    /// Optional rationale explaining why this step is included in the plan.
    pub rationale: Option<String>,
}

impl PlanStep {
    /// Creates a [`PlanStep`] with no rationale.
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            rationale: None,
        }
    }

    /// Creates a [`PlanStep`] with an explicit rationale.
    pub fn with_rationale(text: impl Into<String>, rationale: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            rationale: Some(rationale.into()),
        }
    }
}

/// An ordered decomposition of one input.
///
/// `steps` may be empty (nothing to ask); it is never `None` and the order
/// is the order the steps must run in, because each step's turn is appended
/// to the same session history and evidence chain as the ones before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The steps, in the order they must run.
    pub steps: Vec<PlanStep>,
}

/// Trait for decomposing a user request into an ordered [`Plan`] of [`PlanStep`] items.
#[async_trait::async_trait]
pub trait TaskPlanner: Send + Sync {
    /// Produces an ordered [`Plan`] for `user_input`.
    async fn plan(&self, user_input: &str) -> Plan;
}

/// Deterministic [`TaskPlanner`] wrapper around [`decompose`].
///
/// Used as the default planner in `AgiCoordinator::new` so existing callers
/// preserve exact sentence-boundary decomposition.
#[derive(Debug, Default, Clone, Copy)]
pub struct SentencePlanner;

#[async_trait::async_trait]
impl TaskPlanner for SentencePlanner {
    async fn plan(&self, user_input: &str) -> Plan {
        decompose(user_input)
    }
}

/// LLM-backed [`TaskPlanner`] that prompts an [`InferenceEngine`] for a JSON array of steps.
///
/// Accepts either a JSON array of strings (`["step 1", "step 2"]`) or a JSON array
/// of objects (`[{"text": "step 1", "rationale": "why"}]`). On inference failure,
/// malformed JSON, or an empty step list, it falls back safely to a single step
/// containing the trimmed `user_input`.
pub struct LlmTaskPlanner<I: InferenceEngine> {
    engine: Arc<I>,
    system_prompt: String,
}

impl<I: InferenceEngine> LlmTaskPlanner<I> {
    /// Creates an [`LlmTaskPlanner`] backed by `engine` with the default planning prompt.
    pub fn new(engine: Arc<I>) -> Self {
        Self {
            engine,
            system_prompt: DEFAULT_PLANNER_PROMPT.to_string(),
        }
    }

    /// Creates an [`LlmTaskPlanner`] with a custom system prompt.
    pub fn with_system_prompt(engine: Arc<I>, system_prompt: impl Into<String>) -> Self {
        Self {
            engine,
            system_prompt: system_prompt.into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawPlanStep {
    Text(String),
    Detailed {
        text: String,
        #[serde(default)]
        rationale: Option<String>,
    },
}

fn parse_plan_json(raw: &str) -> Option<Vec<PlanStep>> {
    let trimmed = raw.trim();
    let candidate = strip_code_fences(trimmed);

    let parsed: Vec<RawPlanStep> = serde_json::from_str(candidate).ok().or_else(|| {
        let start = candidate.find('[')?;
        let end = candidate.rfind(']')?;
        if end < start {
            return None;
        }
        serde_json::from_str(&candidate[start..=end]).ok()
    })?;

    let steps: Vec<PlanStep> = parsed
        .into_iter()
        .filter_map(|item| match item {
            RawPlanStep::Text(t) => {
                let text = t.trim().to_string();
                if text.is_empty() {
                    None
                } else {
                    Some(PlanStep {
                        text,
                        rationale: None,
                    })
                }
            }
            RawPlanStep::Detailed { text, rationale } => {
                let text = text.trim().to_string();
                if text.is_empty() {
                    None
                } else {
                    let rationale = rationale.and_then(|r| {
                        let trimmed = r.trim();
                        if trimmed.is_empty() {
                            None
                        } else {
                            Some(trimmed.to_string())
                        }
                    });
                    Some(PlanStep { text, rationale })
                }
            }
        })
        .collect();

    if steps.is_empty() {
        None
    } else {
        Some(steps)
    }
}

fn strip_code_fences(input: &str) -> &str {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let rest = match rest.find('\n') {
            Some(idx) => &rest[idx + 1..],
            None => rest,
        };
        if let Some(inner) = rest.strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

#[async_trait::async_trait]
impl<I: InferenceEngine> TaskPlanner for LlmTaskPlanner<I> {
    async fn plan(&self, user_input: &str) -> Plan {
        let trimmed = user_input.trim();
        if trimmed.is_empty() {
            return Plan { steps: Vec::new() };
        }

        let mut request = InferenceRequest::with_system(&self.system_prompt, trimmed);
        request.params.temperature = 0.0;

        match self.engine.complete(request).await {
            Ok(response) => match parse_plan_json(&response.content) {
                Some(steps) => Plan { steps },
                None => {
                    warn!("LlmTaskPlanner failed to parse JSON plan; falling back to single step");
                    Plan {
                        steps: vec![PlanStep::new(trimmed)],
                    }
                }
            },
            Err(err) => {
                warn!(error = %err, "LlmTaskPlanner inference failed; falling back to single step");
                Plan {
                    steps: vec![PlanStep::new(trimmed)],
                }
            }
        }
    }
}

/// Splits `input` into steps at sentence boundaries.
///
/// Synchronous, total, and deterministic: the same input always produces the
/// same plan, and no input is an error. See the [module docs](self) for the
/// exact rule and its known limits.
pub fn decompose(input: &str) -> Plan {
    let chars: Vec<char> = input.chars().collect();
    let mut steps = Vec::new();
    let mut start = 0;

    let mut i = 0;
    while i < chars.len() {
        if !ends_a_sentence(chars[i]) {
            i += 1;
            continue;
        }

        // Take the whole run: "?!" is one sentence end, not two.
        let mut end = i;
        while end + 1 < chars.len() && ends_a_sentence(chars[end + 1]) {
            end += 1;
        }

        let boundary = end + 1;
        if boundary == chars.len() || chars[boundary].is_whitespace() {
            push_step(&mut steps, &chars[start..boundary]);
            start = boundary;
        }
        i = boundary;
    }

    push_step(&mut steps, &chars[start..]);
    Plan { steps }
}

/// Is this one of the punctuation marks that can end a sentence?
fn ends_a_sentence(c: char) -> bool {
    matches!(c, '.' | '!' | '?')
}

/// Appends `slice` as a step unless it is blank once trimmed.
///
/// The slice is not weighted by length, wording, or any other content: a
/// step is a step.
fn push_step(steps: &mut Vec<PlanStep>, slice: &[char]) {
    let text: String = slice.iter().collect();
    let text = text.trim();
    if !text.is_empty() {
        steps.push(PlanStep {
            text: text.to_string(),
            rationale: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_inference::{FinishReason, InferenceResponse, InferenceResult, ModelId, TokenUsage};

    struct StaticPlannerEngine {
        model_id: ModelId,
        reply: String,
    }

    #[async_trait::async_trait]
    impl InferenceEngine for StaticPlannerEngine {
        fn model_id(&self) -> &ModelId {
            &self.model_id
        }

        async fn complete(&self, _request: InferenceRequest) -> InferenceResult<InferenceResponse> {
            Ok(InferenceResponse {
                content: self.reply.clone(),
                tool_calls: Vec::new(),
                usage: TokenUsage::new(10, 10),
                finish_reason: FinishReason::Stop,
                timestamp: chrono::Utc::now(),
                metadata: Default::default(),
            })
        }
    }

    fn texts(input: &str) -> Vec<String> {
        decompose(input).steps.into_iter().map(|s| s.text).collect()
    }

    #[test]
    fn a_single_sentence_is_a_single_step() {
        assert_eq!(texts("hello arkhe"), ["hello arkhe"]);
    }

    #[test]
    fn each_sentence_ending_is_a_boundary() {
        assert_eq!(texts("One. Two! Three?"), ["One.", "Two!", "Three?"]);
    }

    #[test]
    fn the_punctuation_stays_with_its_sentence() {
        // The coordinator's `process_planned` test depends on this: a step's
        // text is what the engine sees, so the "?" has to survive.
        assert_eq!(texts("What is X? What is Y?"), ["What is X?", "What is Y?"]);
    }

    #[test]
    fn a_run_of_punctuation_is_one_boundary() {
        assert_eq!(texts("Really?! Yes."), ["Really?!", "Yes."]);
    }

    #[test]
    fn whitespace_is_trimmed_and_never_becomes_a_step() {
        assert_eq!(texts("  Hello.  World.  "), ["Hello.", "World."]);
        assert_eq!(texts("Hello.\nWorld.\n"), ["Hello.", "World."]);
    }

    #[test]
    fn nothing_to_ask_decomposes_to_no_steps() {
        assert!(decompose("").steps.is_empty());
        assert!(decompose("   \n\t ").steps.is_empty());
    }

    #[test]
    fn bare_punctuation_is_not_blank_so_it_is_a_step() {
        // "..." has no words, but it is not blank either, and deciding
        // otherwise would silently drop a "?" a caller did type.
        assert_eq!(texts("..."), ["..."]);
        assert_eq!(texts("?!"), ["?!"]);
    }

    #[test]
    fn a_full_stop_inside_a_token_is_not_a_boundary() {
        assert_eq!(texts("Version 1.0 is out."), ["Version 1.0 is out."]);
        assert_eq!(texts("pi is 3.14"), ["pi is 3.14"]);
    }

    #[test]
    fn an_abbreviation_that_ends_a_token_does_split() {
        // Documented limit, asserted so it cannot change silently.
        assert_eq!(texts("Dr. Smith arrived."), ["Dr.", "Smith arrived."]);
    }

    #[test]
    fn no_sentence_ending_means_one_step() {
        assert_eq!(texts("no punctuation at all"), ["no punctuation at all"]);
    }

    #[test]
    fn the_same_input_always_gives_the_same_plan() {
        let input = "Alpha beta. Gamma?! Delta";
        assert_eq!(decompose(input), decompose(input));
    }

    #[tokio::test]
    async fn sentence_planner_delegates_to_decompose() {
        let planner = SentencePlanner;
        let plan = planner.plan("What is X? What is Y?").await;
        assert_eq!(plan, decompose("What is X? What is Y?"));
    }

    #[tokio::test]
    async fn llm_planner_parses_structured_steps_with_rationale() {
        let engine = Arc::new(StaticPlannerEngine {
            model_id: ModelId::new("test", "planner"),
            reply: r#"```json
[
  {"text": "Fetch weather for Lisbon", "rationale": "Need current temperature"},
  {"text": "Summarize findings", "rationale": "Present concise answer"}
]
```"#
                .to_string(),
        });
        let planner = LlmTaskPlanner::new(engine);
        let plan = planner.plan("Check Lisbon weather and summarize").await;
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.steps[0].text, "Fetch weather for Lisbon");
        assert_eq!(
            plan.steps[0].rationale.as_deref(),
            Some("Need current temperature")
        );
        assert_eq!(plan.steps[1].text, "Summarize findings");
    }

    #[tokio::test]
    async fn llm_planner_preserves_abbreviation_without_splitting() {
        let engine = Arc::new(StaticPlannerEngine {
            model_id: ModelId::new("test", "planner"),
            reply: r#"["Dr. Smith arrived."]"#.to_string(),
        });
        let planner = LlmTaskPlanner::new(engine);
        let plan = planner.plan("Dr. Smith arrived.").await;
        assert_eq!(plan.steps, vec![PlanStep::new("Dr. Smith arrived.")]);
    }

    #[tokio::test]
    async fn llm_planner_falls_back_to_single_step_on_parse_error() {
        let engine = Arc::new(StaticPlannerEngine {
            model_id: ModelId::new("test", "planner"),
            reply: "not valid json at all".to_string(),
        });
        let planner = LlmTaskPlanner::new(engine);
        let plan = planner.plan("Dr. Smith arrived.").await;
        assert_eq!(plan.steps, vec![PlanStep::new("Dr. Smith arrived.")]);
    }

    #[tokio::test]
    async fn llm_planner_returns_empty_plan_for_blank_input() {
        let engine = Arc::new(StaticPlannerEngine {
            model_id: ModelId::new("test", "planner"),
            reply: r#"["should not be used"]"#.to_string(),
        });
        let planner = LlmTaskPlanner::new(engine);
        assert!(planner.plan("   \n\t ").await.steps.is_empty());
    }
}
