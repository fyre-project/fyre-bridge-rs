//! Hardened zero-dependency `FYRE_WIRE_V1` deterministic little-endian binary codec
//! matching `crane-mock` `v0.3.0` (`src/wire.zig`) and `SPEC.md` §4.2 byte-for-byte.
//!
//! Security & hardening guarantees:
//! - Magic `0x46595201` (little-endian on-wire bytes `01 52 59 46`)
//! - Commit-wide [`DecodeBudget`]: max `64 MiB` frame, max `500,000` aggregate `SubtreeNode`s,
//!   max `100,000` ops, max `500,000` list items, max `32 MiB` string/bytes
//! - Mandatory pre-allocation remaining-byte check (`count * min_item_bytes <= remaining()`)
//!   BEFORE calling `Vec::with_capacity`
//! - Iterative pre-order `SubtreeNode` encoder & decoder (explicit `Vec` heap stack — zero
//!   recursion, verified at 2,000+ depth) + O(N) intra-subtree duplicate-ID rejection
//! - Strict UTF-8 validation (`std::str::from_utf8`) on all `str` fields (`WireError::InvalidUtf8`)
//!   while preserving raw arbitrary binary bytes on `opt_bytes` (`FontFacePayload.font_bytes`)
//! - Exact buffer consumption verification (`pos == data.len()` -> `WireError::TrailingBytes`)
//! - Strict unidirectional `InputEvent` tags `0..=6` ONLY (`tag >= 7` -> `WireError::InvalidTag`)

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use crate::geometry::FyreCssEnv;
use crate::profile::{FyreClientProfile, FyreColorScheme, FyreContrast};
use crate::types::{
    FyreConnectionState, FyreConsoleLevel, FyreConsoleMessage, FyreControlState,
    FyreControlStateSchema, FyreDevToolsInfo, FyreDevToolsOptions, FyreDialectManifest,
    FyreDialogKind, FyreDialogRequest, FyreDialogResponse, FyreElementDefinitionSpec,
    FyreFontDisplay, FyreFontFacePayload, FyreFontStyle, FyreImePhase, FyreInputEvent,
    FyreInteractionStates, FyreLifecyclePresentation, FyreLifecycleTemplate,
    FyreLifecycleTemplateKind, FyreNavigationKind, FyreNodeId, FyreNodeKind, FyrePresentationHint,
    FyreReachabilityState, FyreScrollAnchor, FyreSubtreeNode, FyreTabId, FyreUserPreferences,
    RenderCommit, RenderOp,
};

/// Normative `FYRE_WIRE_V1` magic header (`"FYR\x01"`, LE bytes `01 52 59 46`).
pub const WIRE_MAGIC: u32 = 0x4659_5201;
/// Hard frame size ceiling (64 MiB).
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Commit-wide aggregate `SubtreeNode` ceiling across all subtrees in a commit.
pub const MAX_TREE_NODES: usize = 500_000;
/// Maximum operations permitted in a single `RenderCommit`.
pub const MAX_COMMIT_OPS: usize = 100_000;
/// Maximum items in any single wire list.
pub const MAX_LIST_ITEMS: usize = 500_000;
/// Maximum byte length of any single `str` or `bytes` field (32 MiB).
pub const MAX_STRING_BYTES: usize = 32 * 1024 * 1024;

/// Minimum serialized wire byte size of a single `SubtreeNode`:
/// `u64(8) + u8(1) + str(4) + str(4) + kv(4) + cs(1) + u32(4) + opt_strlist(1) + u32(4) = 31`.
const MIN_SUBTREE_NODE_WIRE_BYTES: usize = 31;
/// Minimum serialized wire byte size of a single `ElementDefinitionSpec`:
/// `7 * u32(28) + 3 * u8(3) = 31`.
const MIN_ELEMENT_SPEC_WIRE_BYTES: usize = 31;
/// Minimum serialized wire byte size of a `FontFacePayload`:
/// `u64(8) + str(4) + u16(2) + u8(1) + u8(1) + opt_str(1) + opt_bytes(1) = 18`.
const MIN_FONT_FACE_WIRE_BYTES: usize = 18;

/// Interaction state bitmask constants matching `crane-mock/src/types.zig`.
pub mod zig_bits {
    pub const HOVER: u32 = 1 << 0;
    pub const ACTIVE: u32 = 1 << 1;
    pub const FOCUS: u32 = 1 << 2;
    pub const FOCUS_VISIBLE: u32 = 1 << 3;
    pub const DISABLED: u32 = 1 << 4;
    pub const CHECKED: u32 = 1 << 5;
}

#[must_use]
pub const fn zig_bits_to_fyre_states(bits: u32) -> FyreInteractionStates {
    FyreInteractionStates::from_bits_truncate(bits)
}

#[must_use]
pub const fn fyre_states_to_zig_bits(states: FyreInteractionStates) -> u32 {
    states.bits() as u32
}

/// Wire decode/encode failure reasons matching `crane-mock/src/wire.zig` `WireError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    UnexpectedEof,
    InvalidMagic,
    InvalidTag,
    InvalidUtf8,
    TrailingBytes,
    LimitExceeded,
    DuplicateNodeId(u64),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected end of FYRE_WIRE_V1 buffer"),
            Self::InvalidMagic => write!(f, "invalid FYRE_WIRE_V1 magic header (expected 0x46595201)"),
            Self::InvalidTag => write!(f, "invalid or forbidden FYRE_WIRE_V1 discriminant tag"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 sequence in FYRE_WIRE_V1 string field"),
            Self::TrailingBytes => write!(f, "unconsumed trailing bytes after FYRE_WIRE_V1 record"),
            Self::LimitExceeded => write!(f, "FYRE_WIRE_V1 decode budget or size limit exceeded"),
            Self::DuplicateNodeId(id) => {
                write!(f, "duplicate NodeID {id} detected within SubtreeNode")
            }
        }
    }
}

impl std::error::Error for WireError {}

/// Aggregate decode budget shared across commit / manifest / multi-subtree decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeBudget {
    pub max_bytes: usize,
    pub max_nodes: usize,
    pub max_ops: usize,
    pub nodes_used: usize,
    pub ops_used: usize,
}

impl Default for DecodeBudget {
    fn default() -> Self {
        Self {
            max_bytes: MAX_FRAME_BYTES,
            max_nodes: MAX_TREE_NODES,
            max_ops: MAX_COMMIT_OPS,
            nodes_used: 0,
            ops_used: 0,
        }
    }
}

impl DecodeBudget {
    /// Consumes 1 node from the aggregate commit-wide node budget.
    pub fn consume_node(&mut self) -> Result<(), WireError> {
        if self.nodes_used >= self.max_nodes {
            return Err(WireError::LimitExceeded);
        }
        self.nodes_used += 1;
        Ok(())
    }

    #[must_use]
    pub const fn remaining_nodes(&self) -> usize {
        self.max_nodes.saturating_sub(self.nodes_used)
    }

    /// Consumes `count` ops from the commit op budget.
    pub fn consume_ops(&mut self, count: usize) -> Result<(), WireError> {
        if count > self.max_ops || self.ops_used > self.max_ops - count {
            return Err(WireError::LimitExceeded);
        }
        self.ops_used += count;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireNodeKind {
    Document = 0,
    Element = 1,
    Text = 2,
    Comment = 3,
    DocumentType = 4,
    DocumentFragment = 5,
    Template = 6,
}

impl WireNodeKind {
    const fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Document),
            1 => Ok(Self::Element),
            2 => Ok(Self::Text),
            3 => Ok(Self::Comment),
            4 => Ok(Self::DocumentType),
            5 => Ok(Self::DocumentFragment),
            6 => Ok(Self::Template),
            _ => Err(WireError::InvalidTag),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum WireControlState {
    None,
    Text { value: String, selection_start: Option<i32>, selection_end: Option<i32> },
    Checked(bool),
    Selection(Vec<String>),
    Numeric { value: f64, min: Option<f64>, max: Option<f64>, step: Option<f64> },
    Date(String),
    MultiDate(Vec<String>),
    Color(String),
}

impl WireControlState {
    #[must_use]
    pub fn from_fyre(state: Option<&FyreControlState>) -> Self {
        match state {
            None | Some(FyreControlState::None) => Self::None,
            Some(FyreControlState::Text { value, selection_start, selection_end }) => Self::Text {
                value: value.clone(),
                selection_start: *selection_start,
                selection_end: *selection_end,
            },
            Some(FyreControlState::Checked(b)) => Self::Checked(*b),
            Some(FyreControlState::Selection(items)) => Self::Selection(items.clone()),
            Some(FyreControlState::Numeric { value, min, max, step }) => {
                Self::Numeric { value: *value, min: *min, max: *max, step: *step }
            }
            Some(FyreControlState::Date(s)) => Self::Date(s.clone()),
            Some(FyreControlState::MultiDate(items)) => Self::MultiDate(items.clone()),
            Some(FyreControlState::Color(s)) => Self::Color(s.clone()),
        }
    }

    #[must_use]
    pub fn to_fyre(&self) -> Option<FyreControlState> {
        match self {
            Self::None => None,
            Self::Text { value, selection_start, selection_end } => Some(FyreControlState::Text {
                value: value.clone(),
                selection_start: *selection_start,
                selection_end: *selection_end,
            }),
            Self::Checked(b) => Some(FyreControlState::Checked(*b)),
            Self::Selection(items) => Some(FyreControlState::Selection(items.clone())),
            Self::Numeric { value, min, max, step } => Some(FyreControlState::Numeric {
                value: *value,
                min: *min,
                max: *max,
                step: *step,
            }),
            Self::Date(s) => Some(FyreControlState::Date(s.clone())),
            Self::MultiDate(items) => Some(FyreControlState::MultiDate(items.clone())),
            Self::Color(s) => Some(FyreControlState::Color(s.clone())),
        }
    }

    #[must_use]
    pub fn to_fyre_explicit(&self) -> FyreControlState {
        self.to_fyre().unwrap_or(FyreControlState::None)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WireSubtreeNode {
    pub id: u64,
    pub kind: WireNodeKind,
    pub tag_name: String,
    pub text_value: String,
    pub attributes: Vec<(String, String)>,
    pub control_state: WireControlState,
    pub interaction_states: u32,
    pub resolved_style_statements: Option<Vec<String>>,
    pub children: Vec<WireSubtreeNode>,
}

impl WireSubtreeNode {
    /// Iteratively converts a [`FyreSubtreeNode`] into a [`WireSubtreeNode`] (safe at 2,000+ depth).
    #[must_use]
    pub fn from_fyre(root: &FyreSubtreeNode) -> Self {
        enum Task<'a> {
            Visit(&'a FyreSubtreeNode),
            Build(&'a FyreSubtreeNode, usize),
        }
        let mut stack = vec![Task::Visit(root)];
        let mut built: Vec<Self> = Vec::new();
        while let Some(task) = stack.pop() {
            match task {
                Task::Visit(node) => {
                    stack.push(Task::Build(node, node.children.len()));
                    for child in node.children.iter().rev() {
                        stack.push(Task::Visit(child));
                    }
                }
                Task::Build(node, count) => {
                    let children = built.split_off(built.len() - count);
                    let kind = match node.kind {
                        FyreNodeKind::Element if node.tag == "template" => WireNodeKind::Template,
                        FyreNodeKind::Element => WireNodeKind::Element,
                        FyreNodeKind::Text => WireNodeKind::Text,
                        FyreNodeKind::Fragment => WireNodeKind::DocumentFragment,
                    };
                    let mut attributes: Vec<(String, String)> =
                        node.attributes.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                    if let Some(ref inline) = node.inline_style
                        && !node.attributes.contains_key("style")
                    {
                        attributes.push(("style".to_owned(), inline.clone()));
                    }
                    built.push(Self {
                        id: node.id.0,
                        kind,
                        tag_name: node.tag.clone(),
                        text_value: node.text.clone(),
                        attributes,
                        control_state: WireControlState::from_fyre(node.control_state.as_ref()),
                        interaction_states: fyre_states_to_zig_bits(node.interaction_states),
                        resolved_style_statements: (!node.resolved_styles.is_empty())
                            .then(|| node.resolved_styles.clone()),
                        children,
                    });
                }
            }
        }
        built.pop().expect("root always yields one node")
    }

    /// Iteratively converts a [`WireSubtreeNode`] into a [`FyreSubtreeNode`] (safe at 2,000+ depth).
    #[must_use]
    pub fn to_fyre(&self) -> FyreSubtreeNode {
        enum Task<'a> {
            Visit(&'a WireSubtreeNode),
            Build(&'a WireSubtreeNode, usize),
        }
        let mut stack = vec![Task::Visit(self)];
        let mut built: Vec<FyreSubtreeNode> = Vec::new();
        while let Some(task) = stack.pop() {
            match task {
                Task::Visit(node) => {
                    let kept: Vec<&WireSubtreeNode> = node
                        .children
                        .iter()
                        .filter(|c| {
                            !matches!(c.kind, WireNodeKind::Comment | WireNodeKind::DocumentType)
                        })
                        .collect();
                    stack.push(Task::Build(node, kept.len()));
                    for child in kept.into_iter().rev() {
                        stack.push(Task::Visit(child));
                    }
                }
                Task::Build(node, count) => {
                    let children = built.split_off(built.len() - count);
                    let kind = match node.kind {
                        WireNodeKind::Element | WireNodeKind::Template => FyreNodeKind::Element,
                        WireNodeKind::Text => FyreNodeKind::Text,
                        _ => FyreNodeKind::Fragment,
                    };
                    let attributes: BTreeMap<String, String> =
                        node.attributes.iter().cloned().collect();
                    let inline_style = attributes.get("style").cloned();
                    let mut control_state = node.control_state.to_fyre();
                    if kind == FyreNodeKind::Element && control_state.is_none() {
                        control_state =
                            crate::vml_parser::infer_control_state(&node.tag_name, &attributes);
                    }
                    let mut interaction_states = zig_bits_to_fyre_states(node.interaction_states);
                    if kind == FyreNodeKind::Element {
                        interaction_states = interaction_states.union(
                            crate::vml_parser::infer_interaction_states(
                                &attributes,
                                control_state.as_ref(),
                            ),
                        );
                        if matches!(node.control_state, WireControlState::Checked(false))
                            && (node.interaction_states & zig_bits::CHECKED) == 0
                        {
                            interaction_states.remove(FyreInteractionStates::CHECKED);
                        }
                    }
                    built.push(FyreSubtreeNode {
                        id: FyreNodeId(node.id),
                        kind,
                        tag: node.tag_name.clone(),
                        text: node.text_value.clone(),
                        attributes,
                        children,
                        inline_style,
                        resolved_styles: node.resolved_style_statements.clone().unwrap_or_default(),
                        control_state,
                        interaction_states,
                    });
                }
            }
        }
        built.pop().expect("root always yields one node")
    }
}

/// All 13 normative `FYRE_WIRE_V1` `RenderOp` variants (`tag = 0..=12`).
#[derive(Debug, Clone, PartialEq)]
pub enum WireRenderOp {
    ResetDocument(WireSubtreeNode),
    InsertSubtree { parent_id: u64, previous_sibling_id: Option<u64>, node: WireSubtreeNode },
    RemoveNode(u64),
    SetAttribute { node_id: u64, name: String, value: String },
    RemoveAttribute { node_id: u64, name: String },
    SetText { node_id: u64, text: String },
    SetControlState { node_id: u64, state: WireControlState, acknowledged_edit_revision: u64 },
    SetFocus(Option<u64>),
    SetInteractionStates { node_id: u64, states: u32 },
    ScrollTo { node_id: u64, x: f64, y: f64, animated: bool },
    ScrollIntoView { node_id: u64, anchor: FyreScrollAnchor, animated: bool },
    SetResolvedStyles { node_id: u64, statements: Option<Vec<String>> },
    SetInternedStyles { node_id: u64, indices: Vec<u32> },
}

impl WireRenderOp {
    #[must_use]
    pub fn from_fyre(op: &RenderOp) -> Self {
        match op {
            RenderOp::ReplaceRoot { root } => Self::ResetDocument(WireSubtreeNode::from_fyre(root)),
            RenderOp::InsertSubtree { parent_id, previous_sibling_id, node } => {
                Self::InsertSubtree {
                    parent_id: parent_id.0,
                    previous_sibling_id: previous_sibling_id.map(|id| id.0),
                    node: WireSubtreeNode::from_fyre(node),
                }
            }
            RenderOp::RemoveNode { node_id } => Self::RemoveNode(node_id.0),
            RenderOp::SetAttribute { node_id, name, value } => {
                Self::SetAttribute { node_id: node_id.0, name: name.clone(), value: value.clone() }
            }
            RenderOp::RemoveAttribute { node_id, name } => {
                Self::RemoveAttribute { node_id: node_id.0, name: name.clone() }
            }
            RenderOp::SetText { node_id, text } => {
                Self::SetText { node_id: node_id.0, text: text.clone() }
            }
            RenderOp::SetControlState { node_id, state, acknowledged_edit_revision } => {
                Self::SetControlState {
                    node_id: node_id.0,
                    state: WireControlState::from_fyre(Some(state)),
                    acknowledged_edit_revision: *acknowledged_edit_revision,
                }
            }
            RenderOp::SetFocus { node_id } => Self::SetFocus(node_id.map(|id| id.0)),
            RenderOp::SetInteractionStates { node_id, states } => Self::SetInteractionStates {
                node_id: node_id.0,
                states: fyre_states_to_zig_bits(*states),
            },
            RenderOp::ScrollTo { node_id, x, y, animated } => {
                Self::ScrollTo { node_id: node_id.0, x: *x, y: *y, animated: *animated }
            }
            RenderOp::ScrollIntoView { node_id, anchor, animated } => {
                Self::ScrollIntoView { node_id: node_id.0, anchor: *anchor, animated: *animated }
            }
            RenderOp::SetResolvedStyles { node_id, statements } => {
                Self::SetResolvedStyles { node_id: node_id.0, statements: statements.clone() }
            }
            RenderOp::SetInternedStyles { node_id, style_indices } => Self::SetInternedStyles {
                node_id: node_id.0,
                indices: style_indices
                    .iter()
                    .map(|&i| u32::try_from(i).unwrap_or(u32::MAX))
                    .collect(),
            },
            RenderOp::ClearStyles { node_id } => {
                Self::SetResolvedStyles { node_id: node_id.0, statements: None }
            }
        }
    }

    #[must_use]
    pub fn to_fyre(&self) -> RenderOp {
        match self {
            Self::ResetDocument(root) => RenderOp::ReplaceRoot { root: root.to_fyre() },
            Self::InsertSubtree { parent_id, previous_sibling_id, node } => {
                RenderOp::InsertSubtree {
                    parent_id: FyreNodeId(*parent_id),
                    previous_sibling_id: previous_sibling_id.map(FyreNodeId),
                    node: node.to_fyre(),
                }
            }
            Self::RemoveNode(id) => RenderOp::RemoveNode { node_id: FyreNodeId(*id) },
            Self::SetAttribute { node_id, name, value } => RenderOp::SetAttribute {
                node_id: FyreNodeId(*node_id),
                name: name.clone(),
                value: value.clone(),
            },
            Self::RemoveAttribute { node_id, name } => RenderOp::RemoveAttribute {
                node_id: FyreNodeId(*node_id),
                name: name.clone(),
            },
            Self::SetText { node_id, text } => {
                RenderOp::SetText { node_id: FyreNodeId(*node_id), text: text.clone() }
            }
            Self::SetControlState { node_id, state, acknowledged_edit_revision } => {
                RenderOp::SetControlState {
                    node_id: FyreNodeId(*node_id),
                    state: state.to_fyre_explicit(),
                    acknowledged_edit_revision: *acknowledged_edit_revision,
                }
            }
            Self::SetFocus(id) => RenderOp::SetFocus { node_id: id.map(FyreNodeId) },
            Self::SetInteractionStates { node_id, states } => RenderOp::SetInteractionStates {
                node_id: FyreNodeId(*node_id),
                states: zig_bits_to_fyre_states(*states),
            },
            Self::ScrollTo { node_id, x, y, animated } => {
                RenderOp::ScrollTo { node_id: FyreNodeId(*node_id), x: *x, y: *y, animated: *animated }
            }
            Self::ScrollIntoView { node_id, anchor, animated } => RenderOp::ScrollIntoView {
                node_id: FyreNodeId(*node_id),
                anchor: *anchor,
                animated: *animated,
            },
            Self::SetResolvedStyles { node_id, statements } => RenderOp::SetResolvedStyles {
                node_id: FyreNodeId(*node_id),
                statements: statements.clone(),
            },
            Self::SetInternedStyles { node_id, indices } => RenderOp::SetInternedStyles {
                node_id: FyreNodeId(*node_id),
                style_indices: indices.iter().map(|&i| i as usize).collect(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WireRenderCommit {
    pub tab_id: u64,
    pub sequence: u64,
    pub timestamp_ns: u64,
    pub style_table: Vec<String>,
    pub ops: Vec<WireRenderOp>,
}

impl WireRenderCommit {
    #[must_use]
    pub fn from_fyre(commit: &RenderCommit) -> Self {
        Self {
            tab_id: commit.tab_id.0,
            sequence: commit.sequence,
            timestamp_ns: commit.timestamp_ns,
            style_table: commit.style_table.clone(),
            ops: commit.ops.iter().map(WireRenderOp::from_fyre).collect(),
        }
    }

    #[must_use]
    pub fn to_fyre(&self) -> RenderCommit {
        RenderCommit {
            tab_id: FyreTabId(self.tab_id),
            sequence: self.sequence,
            timestamp_ns: self.timestamp_ns,
            style_table: self.style_table.clone(),
            ops: self.ops.iter().map(WireRenderOp::to_fyre).collect(),
            diagnostics: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireNavigationEvent {
    pub tab_id: u64,
    pub kind: FyreNavigationKind,
    pub url: String,
    pub title: Option<String>,
    pub entry_index: i32,
    pub entry_key: String,
    pub presentation_hint: FyrePresentationHint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireNavigationFailure {
    pub tab_id: u64,
    pub url: String,
    pub message: String,
    pub status_code: Option<i32>,
    pub is_offline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireDialogRequest {
    pub id: u64,
    pub tab_id: u64,
    pub kind: u8,
    pub message: String,
    pub default_text: String,
}

impl WireDialogRequest {
    #[must_use]
    pub fn to_fyre(&self) -> FyreDialogRequest {
        let kind = match self.kind {
            0 => FyreDialogKind::Alert(self.message.clone()),
            1 => FyreDialogKind::Confirm(self.message.clone()),
            _ => FyreDialogKind::Prompt {
                message: self.message.clone(),
                default_text: self.default_text.clone(),
            },
        };
        FyreDialogRequest { id: self.id, tab_id: FyreTabId(self.tab_id), kind }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireDialogResponse {
    pub accepted: bool,
    pub text: Option<String>,
}

impl WireDialogResponse {
    #[must_use]
    pub fn from_fyre(resp: &FyreDialogResponse) -> Self {
        match resp {
            FyreDialogResponse::Accepted(text) => Self { accepted: true, text: text.clone() },
            FyreDialogResponse::Dismissed => Self { accepted: false, text: None },
        }
    }

    #[must_use]
    pub fn to_fyre(&self) -> FyreDialogResponse {
        if self.accepted {
            FyreDialogResponse::Accepted(self.text.clone())
        } else {
            FyreDialogResponse::Dismissed
        }
    }
}

/// Strictly unidirectional `FYRE_WIRE_V1` `InputEvent` variants (`tag = 0..=6` ONLY).
#[derive(Debug, Clone, PartialEq)]
pub enum WireInputEvent {
    Activate(u64),
    EditControl { node_id: u64, state: WireControlState, edit_revision: u64 },
    Key { node_id: Option<u64>, key: String, code: String, is_down: bool, modifiers: u32 },
    Ime { node_id: u64, phase: FyreImePhase, text: String },
    Focus(Option<u64>),
    Hover { node_id: u64, is_hovering: bool },
    CustomEvent { node_id: u64, name: String, detail_json: Option<String> },
}

impl WireInputEvent {
    #[must_use]
    pub fn from_fyre(ev: &FyreInputEvent) -> Self {
        match ev {
            FyreInputEvent::Activate { node_id } => Self::Activate(node_id.0),
            FyreInputEvent::EditControl { node_id, state, edit_revision } => Self::EditControl {
                node_id: node_id.0,
                state: WireControlState::from_fyre(Some(state)),
                edit_revision: *edit_revision,
            },
            FyreInputEvent::Key { node_id, key, code, is_down, modifiers } => Self::Key {
                node_id: node_id.map(|id| id.0),
                key: key.clone(),
                code: code.clone(),
                is_down: *is_down,
                modifiers: *modifiers,
            },
            FyreInputEvent::Ime { node_id, phase, text } => {
                Self::Ime { node_id: node_id.0, phase: *phase, text: text.clone() }
            }
            FyreInputEvent::Focus { node_id } => Self::Focus(node_id.map(|id| id.0)),
            FyreInputEvent::Hover { node_id, is_hovering } => {
                Self::Hover { node_id: node_id.0, is_hovering: *is_hovering }
            }
            FyreInputEvent::CustomEvent { node_id, name, detail_json } => Self::CustomEvent {
                node_id: node_id.0,
                name: name.clone(),
                detail_json: detail_json.clone(),
            },
        }
    }

    #[must_use]
    pub fn to_fyre(&self) -> FyreInputEvent {
        match self {
            Self::Activate(id) => FyreInputEvent::Activate { node_id: FyreNodeId(*id) },
            Self::EditControl { node_id, state, edit_revision } => FyreInputEvent::EditControl {
                node_id: FyreNodeId(*node_id),
                state: state.to_fyre_explicit(),
                edit_revision: *edit_revision,
            },
            Self::Key { node_id, key, code, is_down, modifiers } => FyreInputEvent::Key {
                node_id: node_id.map(FyreNodeId),
                key: key.clone(),
                code: code.clone(),
                is_down: *is_down,
                modifiers: *modifiers,
            },
            Self::Ime { node_id, phase, text } => FyreInputEvent::Ime {
                node_id: FyreNodeId(*node_id),
                phase: *phase,
                text: text.clone(),
            },
            Self::Focus(id) => FyreInputEvent::Focus { node_id: id.map(FyreNodeId) },
            Self::Hover { node_id, is_hovering } => FyreInputEvent::Hover {
                node_id: FyreNodeId(*node_id),
                is_hovering: *is_hovering,
            },
            Self::CustomEvent { node_id, name, detail_json } => FyreInputEvent::CustomEvent {
                node_id: FyreNodeId(*node_id),
                name: name.clone(),
                detail_json: detail_json.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireClientProfile {
    pub dialect: String,
    pub media_type: String,
    pub params: Vec<(String, String)>,
}

impl WireClientProfile {
    #[must_use]
    pub fn from_fyre(p: &FyreClientProfile) -> Self {
        p.to_wire_profile()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireDialectCapabilities {
    pub dialect: String,
    pub supported_elements: Vec<String>,
    pub supported_modifiers: Vec<String>,
    pub has_signature_probe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireVssDiagnostic {
    pub severity: u8,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireVssParsedSummary {
    pub total_rules: u32,
    pub font_faces: Vec<FyreFontFacePayload>,
    pub diagnostics: Vec<WireVssDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireVssStatement {
    Reset,
    Modifier(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireVssInlineStyle {
    pub custom_properties: Vec<(String, String)>,
    pub statements: Vec<WireVssStatement>,
    pub diagnostics: Vec<WireVssDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireVssStylesheetSource {
    pub url: String,
    pub content_type: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct WireVssResolveRequest {
    pub root: WireSubtreeNode,
    pub stylesheets: Vec<WireVssStylesheetSource>,
    pub registry: Vec<(String, WireVssStylesheetSource)>,
    pub inline_blocks: Vec<(Option<String>, String)>,
    pub viewport_width: f64,
    pub viewport_height: f64,
    pub scale_factor: f64,
    pub color_scheme: FyreColorScheme,
    pub reduced_motion: bool,
    pub high_contrast: bool,
    pub profile: Option<WireClientProfile>,
    pub capabilities: WireDialectCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireVssResolveResult {
    pub style_table: Vec<String>,
    pub node_style_indices: BTreeMap<u64, Vec<u32>>,
    pub font_faces: Vec<FyreFontFacePayload>,
    pub diagnostics: Vec<WireVssDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireTabHistory {
    pub current_index: i32,
    pub base_index: i32,
    pub urls: Vec<String>,
}

/// Decoded `CRANE_QUERY_SUMMARY` (`1`) response from `crane-mock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireHostSummary {
    pub is_started: bool,
    pub is_shutdown: bool,
    pub is_simulated_offline: bool,
    pub open_tab_count: u32,
    pub recorded_input_count: u32,
    pub recorded_nav_count: u32,
    pub recorded_dialog_count: u32,
    pub recorded_profile_count: u32,
    pub recorded_reachability_count: u32,
    pub recorded_prefs_count: u32,
    pub recorded_memory_count: u32,
    pub capability_id_count: u32,
    pub layout_update_count: u64,
    pub flush_storage_count: u64,
    pub resync_request_count: u64,
}

/// Decoded `CRANE_QUERY_RECORDED_NAVS` (`7`) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireRecordedNavAction {
    Navigate(String),
    Reload,
    GoHistory(i64),
}

/// Decoded `VMLParseResult` envelope returned by `crane_vml_parse_ex(..., extract_envelope=true)`.
#[derive(Debug, Clone, PartialEq)]
pub struct WireVmlEnvelopeResult {
    pub root: WireSubtreeNode,
    pub title: Option<String>,
    pub stylesheet_links: Vec<(String, Option<String>, Option<String>)>,
    pub inline_styles: Vec<(Option<String>, String)>,
    pub font_faces: Vec<FyreFontFacePayload>,
    pub lifecycle_templates: Vec<FyreLifecycleTemplate>,
}

// ============================================================================
// Little-Endian Binary Writer
// ============================================================================

#[derive(Default)]
pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::with_capacity(256) }
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_f64(&mut self, v: f64) {
        self.write_u64(v.to_bits());
    }

    fn write_len(&mut self, len: usize) {
        self.write_u32(u32::try_from(len).expect("wire length exceeds u32::MAX"));
    }

    pub fn write_str(&mut self, s: &str) {
        self.write_len(s.len());
        self.buf.extend_from_slice(s.as_bytes());
    }

    pub fn write_bytes(&mut self, b: &[u8]) {
        self.write_len(b.len());
        self.buf.extend_from_slice(b);
    }

    pub fn write_opt_str(&mut self, s: Option<&str>) {
        if let Some(v) = s {
            self.write_u8(1);
            self.write_str(v);
        } else {
            self.write_u8(0);
        }
    }

    pub fn write_opt_bytes(&mut self, b: Option<&[u8]>) {
        if let Some(v) = b {
            self.write_u8(1);
            self.write_bytes(v);
        } else {
            self.write_u8(0);
        }
    }

    pub fn write_opt_u64(&mut self, v: Option<u64>) {
        if let Some(x) = v {
            self.write_u8(1);
            self.write_u64(x);
        } else {
            self.write_u8(0);
        }
    }

    pub fn write_opt_i32(&mut self, v: Option<i32>) {
        if let Some(x) = v {
            self.write_u8(1);
            self.write_i32(x);
        } else {
            self.write_u8(0);
        }
    }

    pub fn write_opt_f64(&mut self, v: Option<f64>) {
        if let Some(x) = v {
            self.write_u8(1);
            self.write_f64(x);
        } else {
            self.write_u8(0);
        }
    }

    pub fn write_str_list(&mut self, items: &[String]) {
        self.write_len(items.len());
        for s in items {
            self.write_str(s);
        }
    }

    pub fn write_opt_str_list(&mut self, items: Option<&[String]>) {
        if let Some(list) = items {
            self.write_u8(1);
            self.write_str_list(list);
        } else {
            self.write_u8(0);
        }
    }

    pub fn write_kv_list(&mut self, items: &[(String, String)]) {
        self.write_len(items.len());
        for (k, v) in items {
            self.write_str(k);
            self.write_str(v);
        }
    }

    pub fn write_control_state(&mut self, cs: &WireControlState) {
        match cs {
            WireControlState::None => self.write_u8(0),
            WireControlState::Text { value, selection_start, selection_end } => {
                self.write_u8(1);
                self.write_str(value);
                self.write_opt_i32(*selection_start);
                self.write_opt_i32(*selection_end);
            }
            WireControlState::Checked(b) => {
                self.write_u8(2);
                self.write_bool(*b);
            }
            WireControlState::Selection(items) => {
                self.write_u8(3);
                self.write_str_list(items);
            }
            WireControlState::Numeric { value, min, max, step } => {
                self.write_u8(4);
                self.write_f64(*value);
                self.write_opt_f64(*min);
                self.write_opt_f64(*max);
                self.write_opt_f64(*step);
            }
            WireControlState::Date(s) => {
                self.write_u8(5);
                self.write_str(s);
            }
            WireControlState::MultiDate(items) => {
                self.write_u8(6);
                self.write_str_list(items);
            }
            WireControlState::Color(s) => {
                self.write_u8(7);
                self.write_str(s);
            }
        }
    }

    /// Iterative pre-order subtree encoding (zero recursion, safe at 2,000+ depth).
    pub fn write_subtree_node(&mut self, root: &WireSubtreeNode) {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            self.write_u64(n.id);
            self.write_u8(n.kind as u8);
            self.write_str(&n.tag_name);
            self.write_str(&n.text_value);
            self.write_kv_list(&n.attributes);
            self.write_control_state(&n.control_state);
            self.write_u32(n.interaction_states);
            self.write_opt_str_list(n.resolved_style_statements.as_deref());
            self.write_len(n.children.len());
            for child in n.children.iter().rev() {
                stack.push(child);
            }
        }
    }

    /// Validated iterative pre-order subtree encoding rejecting duplicate IDs / DAGs in O(N).
    pub fn write_subtree_node_checked(&mut self, root: &WireSubtreeNode) -> Result<(), WireError> {
        let mut seen = HashSet::new();
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.id != 0 && !seen.insert(n.id) {
                return Err(WireError::DuplicateNodeId(n.id));
            }
            for child in &n.children {
                stack.push(child);
            }
        }
        self.write_subtree_node(root);
        Ok(())
    }

    pub fn write_render_op(&mut self, op: &WireRenderOp) {
        match op {
            WireRenderOp::ResetDocument(r) => {
                self.write_u8(0);
                self.write_subtree_node(r);
            }
            WireRenderOp::InsertSubtree { parent_id, previous_sibling_id, node } => {
                self.write_u8(1);
                self.write_u64(*parent_id);
                self.write_opt_u64(*previous_sibling_id);
                self.write_subtree_node(node);
            }
            WireRenderOp::RemoveNode(id) => {
                self.write_u8(2);
                self.write_u64(*id);
            }
            WireRenderOp::SetAttribute { node_id, name, value } => {
                self.write_u8(3);
                self.write_u64(*node_id);
                self.write_str(name);
                self.write_str(value);
            }
            WireRenderOp::RemoveAttribute { node_id, name } => {
                self.write_u8(4);
                self.write_u64(*node_id);
                self.write_str(name);
            }
            WireRenderOp::SetText { node_id, text } => {
                self.write_u8(5);
                self.write_u64(*node_id);
                self.write_str(text);
            }
            WireRenderOp::SetControlState { node_id, state, acknowledged_edit_revision } => {
                self.write_u8(6);
                self.write_u64(*node_id);
                self.write_control_state(state);
                self.write_u64(*acknowledged_edit_revision);
            }
            WireRenderOp::SetFocus(id) => {
                self.write_u8(7);
                self.write_opt_u64(*id);
            }
            WireRenderOp::SetInteractionStates { node_id, states } => {
                self.write_u8(8);
                self.write_u64(*node_id);
                self.write_u32(*states);
            }
            WireRenderOp::ScrollTo { node_id, x, y, animated } => {
                self.write_u8(9);
                self.write_u64(*node_id);
                self.write_f64(*x);
                self.write_f64(*y);
                self.write_bool(*animated);
            }
            WireRenderOp::ScrollIntoView { node_id, anchor, animated } => {
                self.write_u8(10);
                self.write_u64(*node_id);
                self.write_u8(*anchor as u8);
                self.write_bool(*animated);
            }
            WireRenderOp::SetResolvedStyles { node_id, statements } => {
                self.write_u8(11);
                self.write_u64(*node_id);
                self.write_opt_str_list(statements.as_deref());
            }
            WireRenderOp::SetInternedStyles { node_id, indices } => {
                self.write_u8(12);
                self.write_u64(*node_id);
                self.write_len(indices.len());
                for &idx in indices {
                    self.write_u32(idx);
                }
            }
        }
    }

    pub fn write_render_commit(&mut self, commit: &WireRenderCommit) {
        self.write_u32(WIRE_MAGIC);
        self.write_u64(commit.tab_id);
        self.write_u64(commit.sequence);
        self.write_u64(commit.timestamp_ns);
        self.write_str_list(&commit.style_table);
        self.write_len(commit.ops.len());
        for op in &commit.ops {
            self.write_render_op(op);
        }
    }

    pub fn write_navigation_event(&mut self, ev: &WireNavigationEvent) {
        self.write_u64(ev.tab_id);
        self.write_u8(ev.kind as u8);
        self.write_str(&ev.url);
        self.write_opt_str(ev.title.as_deref());
        self.write_i32(ev.entry_index);
        self.write_str(&ev.entry_key);
        self.write_u8(ev.presentation_hint as u8);
    }

    /// Encodes `FontFacePayload` matching `crane-mock` `v0.3.0`:
    /// `node_id: u64`, `family: str`, `weight: u16`, `style: u8`, `display: u8`,
    /// `src_url: opt_str`, `font_bytes: opt_bytes`.
    pub fn write_font_face(&mut self, ff: &FyreFontFacePayload) {
        self.write_u64(ff.node_id.0);
        self.write_str(&ff.family);
        self.write_u16(ff.weight);
        self.write_u8(ff.style as u8);
        self.write_u8(ff.display as u8);
        self.write_opt_str(ff.src_url.as_deref());
        self.write_opt_bytes(ff.font_bytes.as_deref());
    }

    /// Encodes physical TRBL `CSSEnv` matching `crane-mock` `v0.3.0` (40 bytes).
    pub fn write_css_env(&mut self, env: &FyreCssEnv) {
        self.write_f64(env.safe_area_top);
        self.write_f64(env.safe_area_right);
        self.write_f64(env.safe_area_bottom);
        self.write_f64(env.safe_area_left);
        self.write_f64(env.keyboard_height);
    }

    pub fn write_client_profile(&mut self, p: &WireClientProfile) {
        self.write_str(&p.dialect);
        self.write_str(&p.media_type);
        self.write_kv_list(&p.params);
    }

    pub fn write_dialect_capabilities(&mut self, c: &WireDialectCapabilities) {
        self.write_str(&c.dialect);
        self.write_str_list(&c.supported_elements);
        self.write_str_list(&c.supported_modifiers);
        self.write_bool(c.has_signature_probe);
    }

    /// Encodes strictly unidirectional `InputEvent` tags `0..=6` (`crane-mock` `v0.3.0`).
    pub fn write_input_event(&mut self, ev: &WireInputEvent) {
        match ev {
            WireInputEvent::Activate(id) => {
                self.write_u8(0);
                self.write_u64(*id);
            }
            WireInputEvent::EditControl { node_id, state, edit_revision } => {
                self.write_u8(1);
                self.write_u64(*node_id);
                self.write_control_state(state);
                self.write_u64(*edit_revision);
            }
            WireInputEvent::Key { node_id, key, code, is_down, modifiers } => {
                self.write_u8(2);
                self.write_opt_u64(*node_id);
                self.write_str(key);
                self.write_str(code);
                self.write_bool(*is_down);
                self.write_u32(*modifiers);
            }
            WireInputEvent::Ime { node_id, phase, text } => {
                self.write_u8(3);
                self.write_u64(*node_id);
                self.write_u8(*phase as u8);
                self.write_str(text);
            }
            WireInputEvent::Focus(id) => {
                self.write_u8(4);
                self.write_opt_u64(*id);
            }
            WireInputEvent::Hover { node_id, is_hovering } => {
                self.write_u8(5);
                self.write_u64(*node_id);
                self.write_bool(*is_hovering);
            }
            WireInputEvent::CustomEvent { node_id, name, detail_json } => {
                self.write_u8(6);
                self.write_u64(*node_id);
                self.write_str(name);
                self.write_opt_str(detail_json.as_deref());
            }
        }
    }

    pub fn write_dialog_request(&mut self, req: &WireDialogRequest) {
        self.write_u64(req.id);
        self.write_u64(req.tab_id);
        self.write_u8(req.kind);
        self.write_str(&req.message);
        self.write_str(&req.default_text);
    }

    pub fn write_dialog_response(&mut self, resp: &WireDialogResponse) {
        self.write_bool(resp.accepted);
        self.write_opt_str(resp.text.as_deref());
    }

    pub fn write_navigation_failure(&mut self, fail: &WireNavigationFailure) {
        self.write_u64(fail.tab_id);
        self.write_str(&fail.url);
        self.write_str(&fail.message);
        self.write_opt_i32(fail.status_code);
        self.write_bool(fail.is_offline);
    }

    pub fn write_connection_state(&mut self, tab_id: u64, state: &FyreConnectionState) {
        match state {
            FyreConnectionState::Launch => self.write_u8(0),
            FyreConnectionState::Connecting => self.write_u8(1),
            FyreConnectionState::Connected => self.write_u8(2),
            FyreConnectionState::Disconnected { reason } => {
                self.write_u8(3);
                self.write_opt_str(reason.as_deref());
            }
            FyreConnectionState::Error { status_code, message, failed_url } => {
                self.write_u8(4);
                self.write_navigation_failure(&WireNavigationFailure {
                    tab_id,
                    url: failed_url.clone().unwrap_or_default(),
                    message: message.clone(),
                    status_code: status_code.map(i32::from),
                    is_offline: false,
                });
            }
        }
    }

    pub fn write_user_preferences(&mut self, prefs: &FyreUserPreferences) {
        self.write_u8(prefs.color_scheme.wire_u8());
        self.write_bool(prefs.reduced_motion);
        self.write_bool(prefs.high_contrast);
    }

    pub fn write_reachability(&mut self, r: &FyreReachabilityState) {
        self.write_bool(r.is_connected);
        self.write_bool(r.is_expensive);
        self.write_bool(r.is_constrained);
        self.write_str(&r.interface_kind);
    }

    pub fn write_element_definition_spec(&mut self, spec: &FyreElementDefinitionSpec) {
        self.write_str(&spec.tag_name);
        self.write_str_list(&spec.observed_attributes);
        self.write_bool(spec.form_associated);
        self.write_u8(spec.control_state_schema as u8);
        self.write_str(&spec.default_aria_role);
        self.write_str_list(&spec.template_slots);
        self.write_bool(spec.context_specific_modifiers);
        self.write_str_list(&spec.js_properties);
        self.write_str_list(&spec.js_methods);
        self.write_str_list(&spec.dispatched_events);
    }

    pub fn write_dialect_manifest(&mut self, m: &FyreDialectManifest) {
        self.write_u32(WIRE_MAGIC);
        self.write_str(&m.dialect);
        self.write_str(&m.content_type);
        self.write_str(&m.vss_media_type);
        self.write_len(m.elements.len());
        for el in &m.elements {
            self.write_element_definition_spec(el);
        }
        self.write_str_list(&m.modifiers);
        self.write_str_list(&m.native_functions);
        self.write_str_list(&m.capability_ids);
    }

    pub fn write_devtools_options(&mut self, opts: &FyreDevToolsOptions) {
        self.write_bool(opts.enabled);
        self.write_str(&opts.host);
        self.write_u16(opts.port);
        self.write_bool(opts.enable_mcp);
        self.write_u16(opts.mcp_port);
    }

    pub fn write_devtools_info(&mut self, info: &FyreDevToolsInfo) {
        self.write_bool(info.active);
        self.write_str(&info.inspector_url);
        self.write_str(&info.frontend_url);
        self.write_str(&info.mcp_url);
        self.write_u16(info.port);
    }

    pub fn write_vss_resolve_request(&mut self, req: &WireVssResolveRequest) {
        self.write_u32(WIRE_MAGIC);
        self.write_subtree_node(&req.root);
        self.write_len(req.stylesheets.len());
        for s in &req.stylesheets {
            self.write_str(&s.url);
            self.write_opt_str(s.content_type.as_deref());
            self.write_str(&s.body);
        }
        self.write_len(req.registry.len());
        for (k, s) in &req.registry {
            self.write_str(k);
            self.write_str(&s.url);
            self.write_opt_str(s.content_type.as_deref());
            self.write_str(&s.body);
        }
        self.write_len(req.inline_blocks.len());
        for (mt, body) in &req.inline_blocks {
            self.write_opt_str(mt.as_deref());
            self.write_str(body);
        }
        self.write_f64(req.viewport_width);
        self.write_f64(req.viewport_height);
        self.write_f64(req.scale_factor);
        self.write_u8(req.color_scheme.wire_u8());
        self.write_bool(req.reduced_motion);
        self.write_bool(req.high_contrast);
        if let Some(ref prof) = req.profile {
            self.write_u8(1);
            self.write_client_profile(prof);
        } else {
            self.write_u8(0);
        }
        self.write_dialect_capabilities(&req.capabilities);
    }
}

// ============================================================================
// Hardened Little-Endian Binary Reader
// ============================================================================

pub struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
    budget: DecodeBudget,
}

impl<'a> WireReader<'a> {
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            budget: DecodeBudget {
                max_bytes: MAX_FRAME_BYTES,
                max_nodes: MAX_TREE_NODES,
                max_ops: MAX_COMMIT_OPS,
                nodes_used: 0,
                ops_used: 0,
            },
        }
    }

    #[must_use]
    pub const fn with_budget(data: &'a [u8], budget: DecodeBudget) -> Self {
        Self { data, pos: 0, budget }
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    #[must_use]
    pub const fn budget(&self) -> &DecodeBudget {
        &self.budget
    }

    pub fn check_frame_budget(&self) -> Result<(), WireError> {
        if self.data.len() > self.budget.max_bytes {
            return Err(WireError::LimitExceeded);
        }
        Ok(())
    }

    pub fn ensure_exact_eof(&self) -> Result<(), WireError> {
        if self.pos != self.data.len() {
            return Err(WireError::TrailingBytes);
        }
        Ok(())
    }

    /// Pre-allocation bounds check matching `crane-mock/src/wire.zig` `checkListPrealloc`:
    /// MUST execute BEFORE any `Vec::with_capacity` call!
    pub fn check_list_prealloc(
        &self,
        count: usize,
        max_items: usize,
        min_item_wire_bytes: usize,
    ) -> Result<(), WireError> {
        if count > max_items {
            return Err(WireError::LimitExceeded);
        }
        if min_item_wire_bytes > 0 {
            let min_bytes = count
                .checked_mul(min_item_wire_bytes)
                .ok_or(WireError::UnexpectedEof)?;
            if min_bytes > self.remaining() {
                return Err(WireError::UnexpectedEof);
            }
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::UnexpectedEof)?;
        if end > self.data.len() {
            return Err(WireError::UnexpectedEof);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, WireError> {
        Ok(self.read_u8()? != 0)
    }

    pub fn read_u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_i32(&mut self) -> Result<i32, WireError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, WireError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    pub fn read_i64(&mut self) -> Result<i64, WireError> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    pub fn read_f64(&mut self) -> Result<f64, WireError> {
        Ok(f64::from_bits(self.read_u64()?))
    }

    fn read_checked_count(
        &mut self,
        max_items: usize,
        min_item_wire_bytes: usize,
    ) -> Result<usize, WireError> {
        let n = usize::try_from(self.read_u32()?).map_err(|_| WireError::LimitExceeded)?;
        self.check_list_prealloc(n, max_items, min_item_wire_bytes)?;
        Ok(n)
    }

    /// Reads raw binary bytes (`u32 len + len raw bytes`) WITHOUT UTF-8 validation.
    pub fn read_bytes(&mut self) -> Result<Vec<u8>, WireError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| WireError::LimitExceeded)?;
        if len > MAX_STRING_BYTES {
            return Err(WireError::LimitExceeded);
        }
        Ok(self.take(len)?.to_vec())
    }

    /// Reads optional raw binary bytes (`u8 present + optional bytes`) WITHOUT UTF-8 validation.
    pub fn read_opt_bytes(&mut self) -> Result<Option<Vec<u8>>, WireError> {
        if self.read_u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some(self.read_bytes()?))
        }
    }

    /// Reads a strictly UTF-8 validated string (`u32 len + UTF-8 bytes`).
    pub fn read_str(&mut self) -> Result<String, WireError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| WireError::LimitExceeded)?;
        if len > MAX_STRING_BYTES {
            return Err(WireError::LimitExceeded);
        }
        let slice = self.take(len)?;
        let s = std::str::from_utf8(slice).map_err(|_| WireError::InvalidUtf8)?;
        Ok(s.to_owned())
    }

    pub fn read_opt_str(&mut self) -> Result<Option<String>, WireError> {
        if self.read_u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some(self.read_str()?))
        }
    }

    pub fn read_opt_u64(&mut self) -> Result<Option<u64>, WireError> {
        if self.read_u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some(self.read_u64()?))
        }
    }

    pub fn read_opt_i32(&mut self) -> Result<Option<i32>, WireError> {
        if self.read_u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some(self.read_i32()?))
        }
    }

    pub fn read_opt_f64(&mut self) -> Result<Option<f64>, WireError> {
        if self.read_u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some(self.read_f64()?))
        }
    }

    pub fn read_str_list(&mut self) -> Result<Vec<String>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 4)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_str()?);
        }
        Ok(out)
    }

    pub fn read_opt_str_list(&mut self) -> Result<Option<Vec<String>>, WireError> {
        if self.read_u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some(self.read_str_list()?))
        }
    }

    pub fn read_kv_list(&mut self) -> Result<Vec<(String, String)>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 8)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let k = self.read_str()?;
            let v = self.read_str()?;
            out.push((k, v));
        }
        Ok(out)
    }

    pub fn read_control_state(&mut self) -> Result<WireControlState, WireError> {
        match self.read_u8()? {
            0 => Ok(WireControlState::None),
            1 => Ok(WireControlState::Text {
                value: self.read_str()?,
                selection_start: self.read_opt_i32()?,
                selection_end: self.read_opt_i32()?,
            }),
            2 => Ok(WireControlState::Checked(self.read_bool()?)),
            3 => Ok(WireControlState::Selection(self.read_str_list()?)),
            4 => Ok(WireControlState::Numeric {
                value: self.read_f64()?,
                min: self.read_opt_f64()?,
                max: self.read_opt_f64()?,
                step: self.read_opt_f64()?,
            }),
            5 => Ok(WireControlState::Date(self.read_str()?)),
            6 => Ok(WireControlState::MultiDate(self.read_str_list()?)),
            7 => Ok(WireControlState::Color(self.read_str()?)),
            _ => Err(WireError::InvalidTag),
        }
    }

    /// Iterative pre-order subtree decoder (zero recursion, verified at 2,000+ depth)
    /// enforcing commit-wide aggregate [`DecodeBudget`], pre-allocation remaining-byte check,
    /// and O(N) intra-subtree duplicate-ID / DAG rejection (`SPEC.md` §4.2 & §4.4).
    pub fn read_subtree_node(&mut self) -> Result<WireSubtreeNode, WireError> {
        self.check_frame_budget()?;

        struct Frame {
            node: WireSubtreeNode,
            expected: usize,
        }
        let mut stack: Vec<Frame> = Vec::new();
        let mut seen_ids: HashSet<u64> = HashSet::new();
        let mut pending_children = 0usize;

        loop {
            if !stack.is_empty() && pending_children > 0 {
                pending_children -= 1;
            }
            self.budget.consume_node()?;

            let id = self.read_u64()?;
            if id != 0 && !seen_ids.insert(id) {
                return Err(WireError::DuplicateNodeId(id));
            }
            let kind = WireNodeKind::from_u8(self.read_u8()?)?;
            let tag_name = self.read_str()?;
            let text_value = self.read_str()?;
            let attributes = self.read_kv_list()?;
            let control_state = self.read_control_state()?;
            let interaction_states = self.read_u32()?;
            let resolved_style_statements = self.read_opt_str_list()?;
            let child_count =
                usize::try_from(self.read_u32()?).map_err(|_| WireError::LimitExceeded)?;

            if child_count > 0 {
                let next_pending = pending_children
                    .checked_add(child_count)
                    .ok_or(WireError::LimitExceeded)?;
                self.check_list_prealloc(
                    next_pending,
                    self.budget.remaining_nodes(),
                    MIN_SUBTREE_NODE_WIRE_BYTES,
                )?;
                pending_children = next_pending;

                let node = WireSubtreeNode {
                    id,
                    kind,
                    tag_name,
                    text_value,
                    attributes,
                    control_state,
                    interaction_states,
                    resolved_style_statements,
                    children: Vec::with_capacity(child_count),
                };
                stack.push(Frame { node, expected: child_count });
                continue;
            }

            let mut completed = WireSubtreeNode {
                id,
                kind,
                tag_name,
                text_value,
                attributes,
                control_state,
                interaction_states,
                resolved_style_statements,
                children: Vec::new(),
            };
            loop {
                let Some(top) = stack.last_mut() else {
                    return Ok(completed);
                };
                top.node.children.push(completed);
                if top.node.children.len() < top.expected {
                    break;
                }
                completed = stack.pop().expect("checked non-empty").node;
            }
        }
    }

    pub fn read_render_op(&mut self) -> Result<WireRenderOp, WireError> {
        match self.read_u8()? {
            0 => Ok(WireRenderOp::ResetDocument(self.read_subtree_node()?)),
            1 => Ok(WireRenderOp::InsertSubtree {
                parent_id: self.read_u64()?,
                previous_sibling_id: self.read_opt_u64()?,
                node: self.read_subtree_node()?,
            }),
            2 => Ok(WireRenderOp::RemoveNode(self.read_u64()?)),
            3 => Ok(WireRenderOp::SetAttribute {
                node_id: self.read_u64()?,
                name: self.read_str()?,
                value: self.read_str()?,
            }),
            4 => Ok(WireRenderOp::RemoveAttribute {
                node_id: self.read_u64()?,
                name: self.read_str()?,
            }),
            5 => Ok(WireRenderOp::SetText { node_id: self.read_u64()?, text: self.read_str()? }),
            6 => Ok(WireRenderOp::SetControlState {
                node_id: self.read_u64()?,
                state: self.read_control_state()?,
                acknowledged_edit_revision: self.read_u64()?,
            }),
            7 => Ok(WireRenderOp::SetFocus(self.read_opt_u64()?)),
            8 => Ok(WireRenderOp::SetInteractionStates {
                node_id: self.read_u64()?,
                states: self.read_u32()?,
            }),
            9 => Ok(WireRenderOp::ScrollTo {
                node_id: self.read_u64()?,
                x: self.read_f64()?,
                y: self.read_f64()?,
                animated: self.read_bool()?,
            }),
            10 => {
                let node_id = self.read_u64()?;
                let anchor = FyreScrollAnchor::from_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
                let animated = self.read_bool()?;
                Ok(WireRenderOp::ScrollIntoView { node_id, anchor, animated })
            }
            11 => Ok(WireRenderOp::SetResolvedStyles {
                node_id: self.read_u64()?,
                statements: self.read_opt_str_list()?,
            }),
            12 => {
                let node_id = self.read_u64()?;
                let n = self.read_checked_count(MAX_LIST_ITEMS, 4)?;
                let mut indices = Vec::with_capacity(n);
                for _ in 0..n {
                    indices.push(self.read_u32()?);
                }
                Ok(WireRenderOp::SetInternedStyles { node_id, indices })
            }
            _ => Err(WireError::InvalidTag),
        }
    }

    /// Decodes a framed `RenderCommit` with magic check, commit-wide [`DecodeBudget`],
    /// pre-allocation validation, and exact buffer consumption check (`WireError::TrailingBytes`).
    pub fn read_render_commit(&mut self) -> Result<WireRenderCommit, WireError> {
        self.check_frame_budget()?;
        if self.read_u32()? != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        let tab_id = self.read_u64()?;
        let sequence = self.read_u64()?;
        let timestamp_ns = self.read_u64()?;
        let style_table = self.read_str_list()?;
        let op_count = usize::try_from(self.read_u32()?).map_err(|_| WireError::LimitExceeded)?;
        self.budget.consume_ops(op_count)?;
        self.check_list_prealloc(op_count, self.budget.max_ops, 2)?;
        let mut ops = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            ops.push(self.read_render_op()?);
        }
        self.ensure_exact_eof()?;
        Ok(WireRenderCommit { tab_id, sequence, timestamp_ns, style_table, ops })
    }

    /// Decodes strictly unidirectional `InputEvent` tags `0..=6` ONLY; rejects `tag >= 7`
    /// with [`WireError::InvalidTag`].
    pub fn read_input_event(&mut self) -> Result<WireInputEvent, WireError> {
        match self.read_u8()? {
            0 => Ok(WireInputEvent::Activate(self.read_u64()?)),
            1 => {
                let node_id = self.read_u64()?;
                let state = self.read_control_state()?;
                let edit_revision = if self.remaining() == 0 {
                    0
                } else {
                    self.read_u64()?
                };
                Ok(WireInputEvent::EditControl { node_id, state, edit_revision })
            }
            2 => Ok(WireInputEvent::Key {
                node_id: self.read_opt_u64()?,
                key: self.read_str()?,
                code: self.read_str()?,
                is_down: self.read_bool()?,
                modifiers: self.read_u32()?,
            }),
            3 => {
                let node_id = self.read_u64()?;
                let phase = FyreImePhase::from_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
                let text = self.read_str()?;
                Ok(WireInputEvent::Ime { node_id, phase, text })
            }
            4 => Ok(WireInputEvent::Focus(self.read_opt_u64()?)),
            5 => Ok(WireInputEvent::Hover {
                node_id: self.read_u64()?,
                is_hovering: self.read_bool()?,
            }),
            6 => Ok(WireInputEvent::CustomEvent {
                node_id: self.read_u64()?,
                name: self.read_str()?,
                detail_json: self.read_opt_str()?,
            }),
            _ => Err(WireError::InvalidTag),
        }
    }

    pub fn read_navigation_event(&mut self) -> Result<WireNavigationEvent, WireError> {
        let tab_id = self.read_u64()?;
        let kind = FyreNavigationKind::from_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
        let url = self.read_str()?;
        let title = self.read_opt_str()?;
        let entry_index = self.read_i32()?;
        let entry_key = self.read_str()?;
        let presentation_hint =
            FyrePresentationHint::from_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
        Ok(WireNavigationEvent {
            tab_id,
            kind,
            url,
            title,
            entry_index,
            entry_key,
            presentation_hint,
        })
    }

    pub fn read_navigation_failure(&mut self) -> Result<WireNavigationFailure, WireError> {
        Ok(WireNavigationFailure {
            tab_id: self.read_u64()?,
            url: self.read_str()?,
            message: self.read_str()?,
            status_code: self.read_opt_i32()?,
            is_offline: self.read_bool()?,
        })
    }

    pub fn read_dialog_request(&mut self) -> Result<WireDialogRequest, WireError> {
        let id = self.read_u64()?;
        let tab_id = self.read_u64()?;
        let kind = self.read_u8()?;
        if kind > 2 {
            return Err(WireError::InvalidTag);
        }
        let message = self.read_str()?;
        let default_text = self.read_str()?;
        Ok(WireDialogRequest { id, tab_id, kind, message, default_text })
    }

    pub fn read_dialog_response(&mut self) -> Result<WireDialogResponse, WireError> {
        Ok(WireDialogResponse {
            accepted: self.read_bool()?,
            text: self.read_opt_str()?,
        })
    }

    pub fn read_connection_state(&mut self) -> Result<FyreConnectionState, WireError> {
        match self.read_u8()? {
            0 => Ok(FyreConnectionState::Launch),
            1 => Ok(FyreConnectionState::Connecting),
            2 => Ok(FyreConnectionState::Connected),
            3 => Ok(FyreConnectionState::Disconnected { reason: self.read_opt_str()? }),
            4 => {
                let fail = self.read_navigation_failure()?;
                Ok(FyreConnectionState::Error {
                    status_code: fail.status_code.and_then(|c| u16::try_from(c).ok()),
                    message: fail.message,
                    failed_url: (!fail.url.is_empty()).then_some(fail.url),
                })
            }
            _ => Err(WireError::InvalidTag),
        }
    }

    pub fn read_console_event(&mut self) -> Result<FyreConsoleMessage, WireError> {
        let level = FyreConsoleLevel::from_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
        let message = self.read_str()?;
        Ok(FyreConsoleMessage { level, message })
    }

    /// Decodes `FontFacePayload` matching `crane-mock` `v0.3.0`:
    /// `node_id: u64`, `family: str`, `weight: u16`, `style: u8`, `display: u8`,
    /// `src_url: opt_str`, `font_bytes: opt_bytes` (raw binary, NOT UTF-8 validated).
    pub fn read_font_face(&mut self) -> Result<FyreFontFacePayload, WireError> {
        let node_id = FyreNodeId(self.read_u64()?);
        let family = self.read_str()?;
        let weight = self.read_u16()?;
        let style = FyreFontStyle::from_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
        let display = FyreFontDisplay::from_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
        let src_url = self.read_opt_str()?;
        let font_bytes = self.read_opt_bytes()?;
        Ok(FyreFontFacePayload {
            node_id,
            family,
            weight,
            style,
            display,
            src_url,
            font_bytes,
        })
    }

    /// Decodes physical TRBL `CSSEnv` (`crane-mock` `v0.3.0`, 40 bytes).
    pub fn read_css_env(&mut self) -> Result<FyreCssEnv, WireError> {
        Ok(FyreCssEnv {
            safe_area_top: self.read_f64()?,
            safe_area_right: self.read_f64()?,
            safe_area_bottom: self.read_f64()?,
            safe_area_left: self.read_f64()?,
            keyboard_height: self.read_f64()?,
        })
    }

    pub fn read_user_preferences(&mut self) -> Result<FyreUserPreferences, WireError> {
        let color_scheme =
            FyreColorScheme::from_wire_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
        let reduced_motion = self.read_bool()?;
        let high_contrast = self.read_bool()?;
        Ok(FyreUserPreferences { color_scheme, reduced_motion, high_contrast })
    }

    pub fn read_reachability(&mut self) -> Result<FyreReachabilityState, WireError> {
        Ok(FyreReachabilityState {
            is_connected: self.read_bool()?,
            is_expensive: self.read_bool()?,
            is_constrained: self.read_bool()?,
            interface_kind: self.read_str()?,
        })
    }

    pub fn read_element_definition_spec(&mut self) -> Result<FyreElementDefinitionSpec, WireError> {
        let tag_name = self.read_str()?;
        let observed_attributes = self.read_str_list()?;
        let form_associated = self.read_bool()?;
        let control_state_schema =
            FyreControlStateSchema::from_u8(self.read_u8()?).ok_or(WireError::InvalidTag)?;
        let default_aria_role = self.read_str()?;
        let template_slots = self.read_str_list()?;
        let context_specific_modifiers = self.read_bool()?;
        let js_properties = self.read_str_list()?;
        let js_methods = self.read_str_list()?;
        let dispatched_events = self.read_str_list()?;
        Ok(FyreElementDefinitionSpec {
            tag_name,
            observed_attributes,
            form_associated,
            control_state_schema,
            default_aria_role,
            template_slots,
            context_specific_modifiers,
            js_properties,
            js_methods,
            dispatched_events,
        })
    }

    /// Decodes a framed `DialectManifest` with magic check, pre-allocation check,
    /// and exact consumption check (`WireError::TrailingBytes`).
    pub fn read_dialect_manifest(&mut self) -> Result<FyreDialectManifest, WireError> {
        self.check_frame_budget()?;
        if self.read_u32()? != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        let dialect = self.read_str()?;
        let content_type = self.read_str()?;
        let vss_media_type = self.read_str()?;
        let elem_count = self.read_checked_count(MAX_LIST_ITEMS, MIN_ELEMENT_SPEC_WIRE_BYTES)?;
        let mut elements = Vec::with_capacity(elem_count);
        for _ in 0..elem_count {
            elements.push(self.read_element_definition_spec()?);
        }
        let modifiers = self.read_str_list()?;
        let native_functions = self.read_str_list()?;
        let capability_ids = self.read_str_list()?;
        self.ensure_exact_eof()?;
        Ok(FyreDialectManifest {
            dialect,
            content_type,
            vss_media_type,
            elements,
            modifiers,
            native_functions,
            capability_ids,
        })
    }

    pub fn read_devtools_options(&mut self) -> Result<FyreDevToolsOptions, WireError> {
        Ok(FyreDevToolsOptions {
            enabled: self.read_bool()?,
            host: self.read_str()?,
            port: self.read_u16()?,
            enable_mcp: self.read_bool()?,
            mcp_port: self.read_u16()?,
        })
    }

    pub fn read_devtools_info(&mut self) -> Result<FyreDevToolsInfo, WireError> {
        Ok(FyreDevToolsInfo {
            active: self.read_bool()?,
            inspector_url: self.read_str()?,
            frontend_url: self.read_str()?,
            mcp_url: self.read_str()?,
            port: self.read_u16()?,
        })
    }

    pub fn read_client_profile(&mut self) -> Result<WireClientProfile, WireError> {
        Ok(WireClientProfile {
            dialect: self.read_str()?,
            media_type: self.read_str()?,
            params: self.read_kv_list()?,
        })
    }

    pub fn read_envelope_result(&mut self) -> Result<WireVmlEnvelopeResult, WireError> {
        self.check_frame_budget()?;
        let root = self.read_subtree_node()?;
        let title = self.read_opt_str()?;
        let link_count = self.read_checked_count(MAX_LIST_ITEMS, 6)?;
        let mut stylesheet_links = Vec::with_capacity(link_count);
        for _ in 0..link_count {
            let href = self.read_str()?;
            let media_type = self.read_opt_str()?;
            let media_query = self.read_opt_str()?;
            stylesheet_links.push((href, media_type, media_query));
        }
        let inline_count = self.read_checked_count(MAX_LIST_ITEMS, 5)?;
        let mut inline_styles = Vec::with_capacity(inline_count);
        for _ in 0..inline_count {
            let media_type = self.read_opt_str()?;
            let body = self.read_str()?;
            inline_styles.push((media_type, body));
        }
        let font_faces = self.read_font_faces()?;
        let tpl_count = self.read_checked_count(MAX_LIST_ITEMS, 2 + MIN_SUBTREE_NODE_WIRE_BYTES)?;
        let mut lifecycle_templates = Vec::with_capacity(tpl_count);
        for _ in 0..tpl_count {
            let kind = match self.read_u8()? {
                0 => FyreLifecycleTemplateKind::Launch,
                1 => FyreLifecycleTemplateKind::Connecting,
                2 => FyreLifecycleTemplateKind::Disconnected,
                3 => FyreLifecycleTemplateKind::Error,
                _ => return Err(WireError::InvalidTag),
            };
            let presentation = match self.read_u8()? {
                0 => FyreLifecyclePresentation::Automatic,
                1 => FyreLifecyclePresentation::Overlay,
                2 => FyreLifecyclePresentation::Replace,
                _ => return Err(WireError::InvalidTag),
            };
            let node = self.read_subtree_node()?;
            lifecycle_templates.push(FyreLifecycleTemplate {
                kind,
                presentation,
                root: node.to_fyre(),
            });
        }
        Ok(WireVmlEnvelopeResult {
            root,
            title,
            stylesheet_links,
            inline_styles,
            font_faces,
            lifecycle_templates,
        })
    }

    pub fn read_envelope_root(&mut self) -> Result<WireSubtreeNode, WireError> {
        self.read_subtree_node()
    }

    fn read_font_faces(&mut self) -> Result<Vec<FyreFontFacePayload>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, MIN_FONT_FACE_WIRE_BYTES)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_font_face()?);
        }
        Ok(out)
    }

    fn read_vss_diagnostics(&mut self) -> Result<Vec<WireVssDiagnostic>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 5)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(WireVssDiagnostic { severity: self.read_u8()?, message: self.read_str()? });
        }
        Ok(out)
    }

    pub fn read_vss_parsed_summary(&mut self) -> Result<WireVssParsedSummary, WireError> {
        self.check_frame_budget()?;
        if self.read_u32()? != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        let _item_count = self.read_u32()?;
        let total_rules = self.read_u32()?;
        let font_faces = self.read_font_faces()?;
        let diagnostics = self.read_vss_diagnostics()?;
        Ok(WireVssParsedSummary { total_rules, font_faces, diagnostics })
    }

    pub fn read_vss_inline_style(&mut self) -> Result<WireVssInlineStyle, WireError> {
        self.check_frame_budget()?;
        if self.read_u32()? != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        let custom_properties = self.read_kv_list()?;
        let n = self.read_checked_count(MAX_LIST_ITEMS, 1)?;
        let mut statements = Vec::with_capacity(n);
        for _ in 0..n {
            match self.read_u8()? {
                0 => statements.push(WireVssStatement::Reset),
                1 => statements.push(WireVssStatement::Modifier(self.read_str()?)),
                _ => return Err(WireError::InvalidTag),
            }
        }
        let diagnostics = self.read_vss_diagnostics()?;
        Ok(WireVssInlineStyle { custom_properties, statements, diagnostics })
    }

    pub fn read_vss_resolve_result(&mut self) -> Result<WireVssResolveResult, WireError> {
        self.check_frame_budget()?;
        if self.read_u32()? != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        let style_table = self.read_str_list()?;
        let map_n = self.read_checked_count(MAX_LIST_ITEMS, 12)?;
        let mut node_style_indices = BTreeMap::new();
        for _ in 0..map_n {
            let nid = self.read_u64()?;
            let idx_n = self.read_checked_count(MAX_LIST_ITEMS, 4)?;
            let mut indices = Vec::with_capacity(idx_n);
            for _ in 0..idx_n {
                indices.push(self.read_u32()?);
            }
            node_style_indices.insert(nid, indices);
        }
        let font_faces = self.read_font_faces()?;
        let diagnostics = self.read_vss_diagnostics()?;
        Ok(WireVssResolveResult { style_table, node_style_indices, font_faces, diagnostics })
    }

    pub fn read_tab_history(&mut self) -> Result<WireTabHistory, WireError> {
        let current_index = self.read_i32()?;
        let base_index = self.read_i32()?;
        let urls = self.read_str_list()?;
        Ok(WireTabHistory { current_index, base_index, urls })
    }

    pub fn read_host_summary(&mut self) -> Result<WireHostSummary, WireError> {
        if self.read_u32()? != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        Ok(WireHostSummary {
            is_started: self.read_bool()?,
            is_shutdown: self.read_bool()?,
            is_simulated_offline: self.read_bool()?,
            open_tab_count: self.read_u32()?,
            recorded_input_count: self.read_u32()?,
            recorded_nav_count: self.read_u32()?,
            recorded_dialog_count: self.read_u32()?,
            recorded_profile_count: self.read_u32()?,
            recorded_reachability_count: self.read_u32()?,
            recorded_prefs_count: self.read_u32()?,
            recorded_memory_count: self.read_u32()?,
            capability_id_count: self.read_u32()?,
            layout_update_count: self.read_u64()?,
            flush_storage_count: self.read_u64()?,
            resync_request_count: self.read_u64()?,
        })
    }

    pub fn read_open_tabs(&mut self) -> Result<Vec<FyreTabId>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 8)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(FyreTabId(self.read_u64()?));
        }
        Ok(out)
    }

    pub fn read_recorded_inputs(&mut self) -> Result<Vec<(FyreTabId, FyreInputEvent)>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 10)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let tab_id = FyreTabId(self.read_u64()?);
            let ev = self.read_input_event()?.to_fyre();
            out.push((tab_id, ev));
        }
        Ok(out)
    }

    pub fn read_recorded_navs(
        &mut self,
    ) -> Result<Vec<(FyreTabId, WireRecordedNavAction)>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 9)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let tab_id = FyreTabId(self.read_u64()?);
            let action = match self.read_u8()? {
                0 => WireRecordedNavAction::Navigate(self.read_str()?),
                1 => WireRecordedNavAction::Reload,
                2 => WireRecordedNavAction::GoHistory(self.read_i64()?),
                _ => return Err(WireError::InvalidTag),
            };
            out.push((tab_id, action));
        }
        Ok(out)
    }

    pub fn read_recorded_dialogs(&mut self) -> Result<Vec<(u64, FyreDialogResponse)>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 10)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let request_id = self.read_u64()?;
            let resp = self.read_dialog_response()?.to_fyre();
            out.push((request_id, resp));
        }
        Ok(out)
    }

    pub fn read_recorded_profiles(&mut self) -> Result<Vec<WireClientProfile>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 12)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_client_profile()?);
        }
        Ok(out)
    }

    pub fn read_recorded_reachability(&mut self) -> Result<Vec<FyreReachabilityState>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 7)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_reachability()?);
        }
        Ok(out)
    }

    pub fn read_recorded_prefs(&mut self) -> Result<Vec<FyreUserPreferences>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 3)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_user_preferences()?);
        }
        Ok(out)
    }

    pub fn read_recorded_memory(&mut self) -> Result<Vec<u8>, WireError> {
        let n = self.read_checked_count(MAX_LIST_ITEMS, 1)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_u8()?);
        }
        Ok(out)
    }

    /// Reads an `InputEventBundle` framed as `u32 count + [u32 frame_len + InputEvent]`
    /// (matching `fyre-tck/fixtures/wire/input_events_all_7_tags.bin`).
    pub fn read_input_event_bundle(&mut self) -> Result<Vec<WireInputEvent>, WireError> {
        self.check_frame_budget()?;
        let count = self.read_checked_count(MAX_LIST_ITEMS, 6)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let frame_len =
                usize::try_from(self.read_u32()?).map_err(|_| WireError::LimitExceeded)?;
            let frame = self.take(frame_len)?;
            out.push(decode_wire_input_event(frame)?);
        }
        self.ensure_exact_eof()?;
        Ok(out)
    }
}

// ============================================================================
// Top-Level Encode / Decode Convenience Functions
// ============================================================================

/// Converts a [`FyreClientProfile`] into [`FyreUserPreferences`].
#[must_use]
pub fn prefs_from_profile(p: &FyreClientProfile) -> FyreUserPreferences {
    FyreUserPreferences {
        color_scheme: p.color_scheme,
        reduced_motion: p.reduced_motion,
        high_contrast: p.contrast == FyreContrast::Increased,
    }
}

#[must_use]
pub fn encode_client_profile(profile: &WireClientProfile) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_client_profile(profile);
    w.into_bytes()
}

pub fn decode_client_profile(bytes: &[u8]) -> Result<WireClientProfile, WireError> {
    let mut r = WireReader::new(bytes);
    let profile = r.read_client_profile()?;
    r.ensure_exact_eof()?;
    Ok(profile)
}

#[must_use]
pub fn encode_subtree_node(node: &WireSubtreeNode) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_subtree_node(node);
    w.into_bytes()
}

pub fn encode_subtree_node_checked(node: &WireSubtreeNode) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::new();
    w.write_subtree_node_checked(node)?;
    Ok(w.into_bytes())
}

pub fn decode_subtree_node(bytes: &[u8]) -> Result<WireSubtreeNode, WireError> {
    let mut r = WireReader::new(bytes);
    let node = r.read_subtree_node()?;
    r.ensure_exact_eof()?;
    Ok(node)
}

#[must_use]
pub fn encode_ops_list(ops: &[WireRenderOp]) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_len(ops.len());
    for op in ops {
        w.write_render_op(op);
    }
    w.into_bytes()
}

#[must_use]
pub fn encode_render_commit(commit: &RenderCommit) -> Vec<u8> {
    let wire = WireRenderCommit::from_fyre(commit);
    let mut w = WireWriter::new();
    w.write_render_commit(&wire);
    w.into_bytes()
}

pub fn decode_render_commit(bytes: &[u8]) -> Result<RenderCommit, WireError> {
    decode_render_commit_with_budget(bytes, DecodeBudget::default())
}

pub fn decode_render_commit_with_budget(
    bytes: &[u8],
    budget: DecodeBudget,
) -> Result<RenderCommit, WireError> {
    let mut r = WireReader::with_budget(bytes, budget);
    Ok(r.read_render_commit()?.to_fyre())
}

pub fn decode_wire_render_commit(bytes: &[u8]) -> Result<WireRenderCommit, WireError> {
    let mut r = WireReader::new(bytes);
    r.read_render_commit()
}

#[must_use]
pub fn encode_dialect_manifest(manifest: &FyreDialectManifest) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_dialect_manifest(manifest);
    w.into_bytes()
}

pub fn decode_dialect_manifest(bytes: &[u8]) -> Result<FyreDialectManifest, WireError> {
    let mut r = WireReader::new(bytes);
    r.read_dialect_manifest()
}

#[must_use]
pub fn encode_input_event(ev: &FyreInputEvent) -> Vec<u8> {
    let wire = WireInputEvent::from_fyre(ev);
    let mut w = WireWriter::new();
    w.write_input_event(&wire);
    w.into_bytes()
}

pub fn decode_wire_input_event(bytes: &[u8]) -> Result<WireInputEvent, WireError> {
    let mut r = WireReader::new(bytes);
    let ev = r.read_input_event()?;
    r.ensure_exact_eof()?;
    Ok(ev)
}

pub fn decode_input_event(bytes: &[u8]) -> Result<FyreInputEvent, WireError> {
    Ok(decode_wire_input_event(bytes)?.to_fyre())
}

pub fn decode_input_event_bundle(bytes: &[u8]) -> Result<Vec<FyreInputEvent>, WireError> {
    let mut r = WireReader::new(bytes);
    let events = r.read_input_event_bundle()?;
    Ok(events.into_iter().map(|e| e.to_fyre()).collect())
}

#[must_use]
pub fn encode_font_face(ff: &FyreFontFacePayload) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_font_face(ff);
    w.into_bytes()
}

pub fn decode_font_face(bytes: &[u8]) -> Result<FyreFontFacePayload, WireError> {
    let mut r = WireReader::new(bytes);
    let ff = r.read_font_face()?;
    r.ensure_exact_eof()?;
    Ok(ff)
}

#[must_use]
pub fn encode_css_env(env: &FyreCssEnv) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_css_env(env);
    w.into_bytes()
}

pub fn decode_css_env(bytes: &[u8]) -> Result<FyreCssEnv, WireError> {
    let mut r = WireReader::new(bytes);
    let env = r.read_css_env()?;
    r.ensure_exact_eof()?;
    Ok(env)
}
