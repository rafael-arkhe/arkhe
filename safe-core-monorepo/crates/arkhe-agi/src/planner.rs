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


use arkhe_core::{MemoryEntry, MemoryLayer};
use arkhe_inference::{
    ChatMessage, InferenceEngine, InferenceRequest, SamplingParams, ToolDefinition,
};
use arkhe_session_evaluator::CausalRelation;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use thiserror::Error;
use tracing::warn;

/// Default upper bound on the number of nodes permitted in a [`PlanGraph`].
pub const DEFAULT_MAX_PLAN_NODES: usize = 16;

/// Kind of work performed by a [`PlanNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanNodeKind {
    /// LLM reasoning or synthesis step.
    Reason,
    /// Tool invocation step (may run concurrently with other ready tool nodes
    /// and executes an iterative `ChatMessage::tool` loop).
    Tool,
    /// Targeted retrieval from layered [`arkhe_core::AgentMemory`].
    Retrieve,
    /// Explicit verification / audit pass over upstream node outputs.
    Verify,
}

/// One node in a [`PlanGraph`] DAG.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanNode {
    /// Unique identifier within the plan graph (e.g. `"fetch_a"`, `"synth"`).
    pub id: String,
    /// Cognitive operation kind for this node.
    pub kind: PlanNodeKind,
    /// Prompt, query, or instruction executed by this node.
    pub prompt: String,
    /// Optional explicit tool name for [`PlanNodeKind::Tool`] nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Optional JSON arguments for [`PlanNodeKind::Tool`] nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_arguments: Option<serde_json::Value>,
    /// Memory layers to query for [`PlanNodeKind::Retrieve`] (or pre-node retrieval).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_layers: Vec<MemoryLayer>,
    /// Arbitrary structured metadata attached to the node.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub metadata: HashMap<String, serde_json::Value>,
}

impl PlanNode {
    /// Creates a [`PlanNodeKind::Reason`] node.
    pub fn reason(id: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: PlanNodeKind::Reason,
            prompt: prompt.into(),
            tool_name: None,
            tool_arguments: None,
            memory_layers: Vec::new(),
            metadata: HashMap::new(),
        }
    }

    /// Creates a [`PlanNodeKind::Tool`] node with an optional explicit tool name and arguments.
    pub fn tool(
        id: impl Into<String>,
        prompt: impl Into<String>,
        tool_name: Option<String>,
        tool_arguments: Option<serde_json::Value>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: PlanNodeKind::Tool,
            prompt: prompt.into(),
            tool_name,
            tool_arguments,
            memory_layers: Vec::new(),
            metadata: HashMap::new(),
        }
    }

    /// Creates a [`PlanNodeKind::Retrieve`] node targeting specific memory layers.
    pub fn retrieve(
        id: impl Into<String>,
        prompt: impl Into<String>,
        layers: Vec<MemoryLayer>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: PlanNodeKind::Retrieve,
            prompt: prompt.into(),
            tool_name: None,
            tool_arguments: None,
            memory_layers: layers,
            metadata: HashMap::new(),
        }
    }

    /// Creates a [`PlanNodeKind::Verify`] node.
    pub fn verify(id: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: PlanNodeKind::Verify,
            prompt: prompt.into(),
            tool_name: None,
            tool_arguments: None,
            memory_layers: Vec::new(),
            metadata: HashMap::new(),
        }
    }
}

/// Directed dependency edge in a [`PlanGraph`]: `to` depends on `from`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanEdge {
    /// Upstream dependency node ID that must complete first.
    pub from: String,
    /// Downstream dependent node ID that consumes `from`'s output.
    pub to: String,
    /// Causal relation carried into [`arkhe_session_evaluator::CausalLink`].
    #[serde(default = "default_causal_relation")]
    pub relation: CausalRelation,
}

fn default_causal_relation() -> CausalRelation {
    CausalRelation::Premise
}

impl PlanEdge {
    /// Creates a dependency edge `from -> to` with [`CausalRelation::Premise`].
    pub fn depends_on(from: impl Into<String>, to: impl Into<String>) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            relation: CausalRelation::Premise,
        }
    }

    /// Sets an explicit [`CausalRelation`] on this edge.
    pub fn with_relation(mut self, relation: CausalRelation) -> Self {
        self.relation = relation;
        self
    }
}

/// Validation or compilation error for a [`PlanGraph`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The graph contains more nodes than the configured `max_nodes` cap.
    #[error("plan graph has {actual} nodes, exceeding cap of {max_nodes}")]
    TooManyNodes {
        /// Number of nodes present in the graph.
        actual: usize,
        /// Maximum permitted nodes.
        max_nodes: usize,
    },

    /// A node had an empty or whitespace-only ID.
    #[error("plan graph contains a node with an empty id")]
    EmptyNodeId,

    /// Two nodes shared the same ID.
    #[error("duplicate plan node id `{id}`")]
    DuplicateNodeId {
        /// The duplicated identifier.
        id: String,
    },

    /// An edge referenced a node ID that does not exist in `nodes`.
    #[error("plan edge `{from} -> {to}` references unknown node `{missing}`")]
    UnknownNode {
        /// Edge source.
        from: String,
        /// Edge target.
        to: String,
        /// The missing node ID.
        missing: String,
    },

    /// An edge pointed from a node to itself.
    #[error("plan graph contains a self-loop on node `{id}`")]
    SelfLoop {
        /// Node ID with a self-loop.
        id: String,
    },

    /// The graph contains a directed cycle and cannot be topologically ordered.
    #[error("plan graph contains a cycle involving node(s): {nodes}")]
    CycleDetected {
        /// Comma-separated list of node IDs still blocked in the cycle.
        nodes: String,
    },

    /// JSON plan emitted by the planner could not be deserialized.
    #[error("failed to parse structured plan graph JSON: {0}")]
    InvalidJson(String),

    /// Underlying inference engine error during planning.
    #[error("planner inference failed: {0}")]
    InferenceFailed(String),
}

/// Directed acyclic graph (DAG) representing a multi-step cognitive workflow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct PlanGraph {
    /// Optional high-level goal this graph solves.
    #[serde(default)]
    pub goal: String,
    /// Nodes in the DAG.
    #[serde(default)]
    pub nodes: Vec<PlanNode>,
    /// Directed dependency edges (`from` must finish before `to`).
    #[serde(default)]
    pub edges: Vec<PlanEdge>,
}

impl PlanGraph {
    /// Creates an empty [`PlanGraph`] for `goal`.
    pub fn new(goal: impl Into<String>) -> Self {
        Self {
            goal: goal.into(),
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }

    /// Deterministic single-node fallback graph for a single prompt.
    pub fn single_node(prompt: impl Into<String>) -> Self {
        let prompt = prompt.into();
        let trimmed = prompt.trim();
        if trimmed.is_empty() {
            return Self::new("");
        }
        Self {
            goal: trimmed.to_string(),
            nodes: vec![PlanNode::reason("node_0", trimmed)],
            edges: Vec::new(),
        }
    }

    /// Deterministic sentence-based chain fallback.
    ///
    /// A single sentence produces one `Reason` node; multiple sentences produce
    /// a linear chain of `Reason` nodes connected by [`CausalRelation::Refinement`]
    /// edges; blank input produces an empty graph.
    pub fn from_sentences(input: &str) -> Self {
        let legacy = decompose(input);
        if legacy.steps.is_empty() {
            return Self::new("");
        }
        let mut graph = Self::new(input.trim());
        for (idx, step) in legacy.steps.into_iter().enumerate() {
            let id = format!("node_{idx}");
            graph.nodes.push(PlanNode::reason(id.clone(), step.text));
            if idx > 0 {
                graph.edges.push(
                    PlanEdge::depends_on(format!("node_{}", idx - 1), id)
                        .with_relation(CausalRelation::Refinement),
                );
            }
        }
        graph
    }

    /// Appends a node to the graph and returns `&mut Self` for chaining.
    pub fn add_node(&mut self, node: PlanNode) -> &mut Self {
        self.nodes.push(node);
        self
    }

    /// Appends a dependency edge to the graph and returns `&mut Self` for chaining.
    pub fn add_edge(&mut self, edge: PlanEdge) -> &mut Self {
        self.edges.push(edge);
        self
    }

    /// Returns `true` if the graph contains no nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Looks up a node by ID.
    pub fn node(&self, id: &str) -> Option<&PlanNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Returns all incoming edges targeting `node_id`.
    pub fn incoming_edges(&self, node_id: &str) -> Vec<&PlanEdge> {
        self.edges.iter().filter(|e| e.to == node_id).collect()
    }

    /// Validates that the graph is acyclic, well-formed, and within `max_nodes`,
    /// returning a deterministic topological ordering of node IDs.
    pub fn validate(&self, max_nodes: usize) -> Result<Vec<String>, PlanError> {
        if self.nodes.len() > max_nodes {
            return Err(PlanError::TooManyNodes {
                actual: self.nodes.len(),
                max_nodes,
            });
        }

        let mut node_ids: HashSet<&str> = HashSet::with_capacity(self.nodes.len());
        let mut indegree: HashMap<&str, usize> = HashMap::with_capacity(self.nodes.len());
        let mut adjacency: HashMap<&str, Vec<&str>> = HashMap::with_capacity(self.nodes.len());

        for node in &self.nodes {
            if node.id.trim().is_empty() {
                return Err(PlanError::EmptyNodeId);
            }
            if !node_ids.insert(node.id.as_str()) {
                return Err(PlanError::DuplicateNodeId {
                    id: node.id.clone(),
                });
            }
            indegree.insert(node.id.as_str(), 0);
            adjacency.insert(node.id.as_str(), Vec::new());
        }

        for edge in &self.edges {
            if !node_ids.contains(edge.from.as_str()) {
                return Err(PlanError::UnknownNode {
                    from: edge.from.clone(),
                    to: edge.to.clone(),
                    missing: edge.from.clone(),
                });
            }
            if !node_ids.contains(edge.to.as_str()) {
                return Err(PlanError::UnknownNode {
                    from: edge.from.clone(),
                    to: edge.to.clone(),
                    missing: edge.to.clone(),
                });
            }
            if edge.from == edge.to {
                return Err(PlanError::SelfLoop {
                    id: edge.from.clone(),
                });
            }
            adjacency
                .entry(edge.from.as_str())
                .or_default()
                .push(edge.to.as_str());
            *indegree.entry(edge.to.as_str()).or_insert(0) += 1;
        }

        // Kahn's algorithm preserving declaration order among ready nodes.
        let mut queue: VecDeque<&str> = VecDeque::new();
        for node in &self.nodes {
            if indegree[node.id.as_str()] == 0 {
                queue.push_back(node.id.as_str());
            }
        }

        let mut order = Vec::with_capacity(self.nodes.len());
        while let Some(id) = queue.pop_front() {
            order.push(id.to_string());
            if let Some(neighbors) = adjacency.get(id) {
                for &next in neighbors {
                    let deg = indegree.get_mut(next).expect("validated node");
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(next);
                    }
                }
            }
        }

        if order.len() != self.nodes.len() {
            let blocked: Vec<&str> = self
                .nodes
                .iter()
                .filter(|n| indegree[n.id.as_str()] > 0)
                .map(|n| n.id.as_str())
                .collect();
            return Err(PlanError::CycleDetected {
                nodes: blocked.join(", "),
            });
        }

        Ok(order)
    }
}

/// LLM-backed DAG planner with deterministic single-node / sentence fallback.
pub struct GraphPlanner<I: InferenceEngine> {
    inference: Arc<I>,
    max_nodes: usize,
}

impl<I: InferenceEngine> GraphPlanner<I> {
    /// Creates a new `GraphPlanner` backed by `inference` and bounded by `max_nodes`.
    pub fn new(inference: Arc<I>, max_nodes: usize) -> Self {
        Self {
            inference,
            max_nodes: max_nodes.max(1),
        }
    }

    /// Returns the configured maximum number of nodes per plan.
    pub fn max_nodes(&self) -> usize {
        self.max_nodes
    }

    /// Compiles `goal` into a validated [`PlanGraph`].
    ///
    /// If the inference engine emits a JSON `PlanGraph`, it is parsed and
    /// strictly validated (cyclic or oversized JSON plans return `Err`).
    /// If the engine returns plain non-JSON text (e.g. `NullEngine`), falls back
    /// deterministically to [`PlanGraph::from_sentences`].
    pub async fn plan(
        &self,
        goal: &str,
        retrieved_memory: &[MemoryEntry],
        tools: &[ToolDefinition],
    ) -> Result<PlanGraph, PlanError> {
        if goal.trim().is_empty() {
            return Ok(PlanGraph::new(""));
        }

        let planner_prompt = build_planner_prompt(goal, retrieved_memory, tools, self.max_nodes);
        let request = InferenceRequest {
            messages: vec![
                ChatMessage::system(
                    "You are a DAG workflow planner. Respond with a valid JSON PlanGraph \
                     containing `goal`, `nodes` (`id`, `kind`: reason|tool|retrieve|verify, \
                     `prompt`, optional `tool_name`, `tool_arguments`), and `edges` (`from`, `to`).",
                ),
                ChatMessage::user(&planner_prompt),
            ],
            params: SamplingParams {
                temperature: 0.2,
                ..SamplingParams::default()
            },
            tools: Vec::new(),
            session_id: None,
        };

        let response = self
            .inference
            .complete(request)
            .await
            .map_err(|e| PlanError::InferenceFailed(e.to_string()))?;

        if let Some(json_str) = extract_json_object(&response.content) {
            let mut graph = parse_and_validate_json(json_str, self.max_nodes)?;
            if graph.goal.trim().is_empty() {
                graph.goal = goal.trim().to_string();
            }
            return Ok(graph);
        }

        // Deterministic fallback when the engine does not emit a structured JSON DAG.
        let fallback = PlanGraph::from_sentences(goal);
        fallback.validate(self.max_nodes)?;
        Ok(fallback)
    }

    /// Generates a bounded corrective [`PlanGraph`] after a node failure or
    /// low-score reflection feedback.
    pub async fn replan(
        &self,
        goal: &str,
        failure_context: &str,
        completed_outputs: &[(String, String)],
        tools: &[ToolDefinition],
    ) -> Result<PlanGraph, PlanError> {
        let mut context_lines = String::new();
        for (node_id, output) in completed_outputs {
            context_lines.push_str(&format!("- {node_id}: {output}\n"));
        }
        let tool_names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
        let prompt = format!(
            "Original goal: {goal}\n\
             Failure / reflection feedback: {failure_context}\n\
             Completed upstream nodes:\n{context_lines}\
             Available tools: {tool_names:?}\n\
             Produce a corrective JSON PlanGraph with at most {} nodes.",
            self.max_nodes
        );

        let request = InferenceRequest {
            messages: vec![
                ChatMessage::system(
                    "You are a DAG workflow replanner. Emit a revised acyclic JSON PlanGraph \
                     that resolves the failure or reflection feedback.",
                ),
                ChatMessage::user(&prompt),
            ],
            params: SamplingParams {
                temperature: 0.2,
                ..SamplingParams::default()
            },
            tools: Vec::new(),
            session_id: None,
        };

        let response = self
            .inference
            .complete(request)
            .await
            .map_err(|e| PlanError::InferenceFailed(e.to_string()))?;

        if let Some(json_str) = extract_json_object(&response.content) {
            let mut graph = parse_and_validate_json(json_str, self.max_nodes)?;
            if graph.goal.trim().is_empty() {
                graph.goal = goal.trim().to_string();
            }
            return Ok(graph);
        }

        // Deterministic single-node corrective fallback.
        let corrective_prompt = format!(
            "Corrective pass for goal `{goal}` addressing: {failure_context}. \
             Verifiquei que a revisão resolve o problema."
        );
        let fallback = PlanGraph::single_node(corrective_prompt);
        fallback.validate(self.max_nodes)?;
        Ok(fallback)
    }

    /// Parses raw JSON into a [`PlanGraph`] and validates it against cycles and `max_nodes`.
    pub fn parse_and_validate(&self, json: &str) -> Result<PlanGraph, PlanError> {
        parse_and_validate_json(json, self.max_nodes)
    }
}

/// Parses a JSON string as a [`PlanGraph`] and validates acyclicity and size cap.
pub fn parse_and_validate_json(json: &str, max_nodes: usize) -> Result<PlanGraph, PlanError> {
    let graph: PlanGraph =
        serde_json::from_str(json).map_err(|e| PlanError::InvalidJson(e.to_string()))?;
    graph.validate(max_nodes)?;
    Ok(graph)
}

fn build_planner_prompt(
    goal: &str,
    retrieved_memory: &[MemoryEntry],
    tools: &[ToolDefinition],
    max_nodes: usize,
) -> String {
    let mut prompt = format!("Goal: {goal}\nMax nodes: {max_nodes}\n");
    if !tools.is_empty() {
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
        prompt.push_str(&format!("Available tools: {}\n", names.join(", ")));
    }
    if !retrieved_memory.is_empty() {
        prompt.push_str("Relevant memory:\n");
        for entry in retrieved_memory {
            prompt.push_str(&format!(
                "- [{:?}] ({:.2}) {}\n",
                entry.layer, entry.score, entry.value
            ));
        }
    }
    prompt
}

/// Extracts a JSON object from either a raw JSON string or a fenced ```json block.
fn extract_json_object(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return Some(trimmed);
    }
    if let Some(start_fence) = trimmed.find("```json") {
        let rest = &trimmed[start_fence + 7..];
        if let Some(end_fence) = rest.find("```") {
            let candidate = rest[..end_fence].trim();
            if candidate.starts_with('{') && candidate.ends_with('}') {
                return Some(candidate);
            }
        }
    }
    None
}


/// Default system prompt used by [`LlmTaskPlanner`] to request a structured JSON plan.
const DEFAULT_PLANNER_PROMPT: &str = "You are a task planner. Decompose the user request into an ordered JSON array of executable steps. Respond ONLY with a JSON array of strings or objects of the form {\"text\": \"...\", \"rationale\": \"...\"}. Do not split sentences on abbreviations such as \"Dr.\".";

/// One step of a [`Plan`]: the text handed to `AgiCoordinator::process`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    /// The step's text with surrounding whitespace trimmed.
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

/// Legacy flat ordered decomposition of one input.
///
/// Kept for backward compatibility; new code should prefer [`PlanGraph`] and
/// [`GraphPlanner`].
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
/// Synchronous, total, and deterministic. Used as the deterministic fallback
/// by [`PlanGraph::from_sentences`].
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

fn ends_a_sentence(c: char) -> bool {
    matches!(c, '.' | '!' | '?')
}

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
    use arkhe_inference::{
        FinishReason, InferenceResponse, InferenceResult, ModelId, NullEngine, TokenUsage,
    };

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
        assert_eq!(texts("What is X? What is Y?"), ["What is X?", "What is Y?"]);
    }

    #[test]
    fn nothing_to_ask_decomposes_to_no_steps() {
        assert!(decompose("").steps.is_empty());
        assert!(decompose("   \n\t ").steps.is_empty());
    }

    #[test]
    fn plan_graph_validates_diamond_dag_topological_order() {
        let mut graph = PlanGraph::new("research");
        graph
            .add_node(PlanNode::tool(
                "fetch_a",
                "Fetch A",
                Some("fetch_url".into()),
                None,
            ))
            .add_node(PlanNode::tool(
                "fetch_b",
                "Fetch B",
                Some("fetch_url".into()),
                None,
            ))
            .add_node(PlanNode::reason("synth", "Synthesize A and B"))
            .add_edge(PlanEdge::depends_on("fetch_a", "synth"))
            .add_edge(PlanEdge::depends_on("fetch_b", "synth"));

        let order = graph.validate(10).unwrap();
        assert_eq!(order.len(), 3);
        assert_eq!(order[2], "synth");
    }

    #[test]
    fn plan_graph_rejects_cycles_and_self_loops() {
        let mut cyclic = PlanGraph::new("loop");
        cyclic
            .add_node(PlanNode::reason("a", "A"))
            .add_node(PlanNode::reason("b", "B"))
            .add_edge(PlanEdge::depends_on("a", "b"))
            .add_edge(PlanEdge::depends_on("b", "a"));

        assert!(matches!(
            cyclic.validate(10),
            Err(PlanError::CycleDetected { .. })
        ));

        let mut self_loop = PlanGraph::new("self");
        self_loop
            .add_node(PlanNode::reason("a", "A"))
            .add_edge(PlanEdge::depends_on("a", "a"));

        assert!(matches!(
            self_loop.validate(10),
            Err(PlanError::SelfLoop { .. })
        ));
    }

    #[test]
    fn plan_graph_rejects_oversized_graphs() {
        let mut graph = PlanGraph::new("big");
        for i in 0..5 {
            graph.add_node(PlanNode::reason(format!("n{i}"), "step"));
        }
        assert!(matches!(
            graph.validate(3),
            Err(PlanError::TooManyNodes {
                actual: 5,
                max_nodes: 3
            })
        ));
    }

    #[tokio::test]
    async fn graph_planner_falls_back_deterministically_for_null_engine() {
        let engine = Arc::new(NullEngine::new(ModelId::new("test", "null")));
        let planner = GraphPlanner::new(engine, 8);
        let graph = planner
            .plan("What is X? What is Y?", &[], &[])
            .await
            .unwrap();
        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].from, "node_0");
        assert_eq!(graph.edges[0].to, "node_1");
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
