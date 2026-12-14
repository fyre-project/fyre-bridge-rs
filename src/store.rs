//! Hardened, transactional, iterative [`NodeStore`] (`FyreNodeStore`) implementing
//! `SPEC.md` §4.4 commit sequencing (`u64::MAX -> 1` wraparound), atomic batch rollback,
//! live-ID collision & cycle rejection, and unidirectional [`FyreTextDraftState`] reconciliation.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::types::{
    FyreControlState, FyreDiagnostic, FyreInteractionStates, FyreNodeId, FyreNodeKind,
    FyreScrollAnchor, FyreSubtreeNode, RenderCommit, RenderOp, diag_codes,
};
use crate::wire::MAX_TREE_NODES;

/// Single live DOM node stored inside [`NodeStore`].
#[derive(Debug, Clone, PartialEq)]
pub struct FyreNode {
    pub id: FyreNodeId,
    pub kind: FyreNodeKind,
    pub tag: String,
    pub text: String,
    pub attributes: BTreeMap<String, String>,
    pub inline_style: Option<String>,
    pub resolved_styles: Vec<String>,
    pub control_state: Option<FyreControlState>,
    pub interaction_states: FyreInteractionStates,
    pub parent_id: Option<FyreNodeId>,
    pub child_ids: Vec<FyreNodeId>,
    pub acknowledged_edit_revision: u64,
}

impl FyreNode {
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }

    fn from_subtree_shallow(src: &FyreSubtreeNode, parent_id: Option<FyreNodeId>) -> Self {
        Self {
            id: src.id,
            kind: src.kind,
            tag: src.tag.clone(),
            text: src.text.clone(),
            attributes: src.attributes.clone(),
            inline_style: src.inline_style.clone(),
            resolved_styles: src.resolved_styles.clone(),
            control_state: src.control_state.clone(),
            interaction_states: src.interaction_states,
            parent_id,
            child_ids: src.children.iter().map(|c| c.id).collect(),
            acknowledged_edit_revision: 0,
        }
    }
}

/// Programmatic scroll command collected during [`NodeStore::apply_commit`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ScrollCommand {
    ScrollTo { node_id: FyreNodeId, x: f64, y: f64, animated: bool },
    ScrollIntoView { node_id: FyreNodeId, anchor: FyreScrollAnchor, animated: bool },
}

/// Summary of mutations applied by an accepted [`RenderCommit`].
#[derive(Debug, Clone, PartialEq)]
pub struct CommitDelta {
    pub sequence: u64,
    pub document_reset: bool,
    pub inserted_ids: Vec<FyreNodeId>,
    pub removed_ids: Vec<FyreNodeId>,
    pub mutated_ids: Vec<FyreNodeId>,
    pub focus_changed: Option<Option<FyreNodeId>>,
    pub scroll_commands: Vec<ScrollCommand>,
    pub diagnostics: Vec<FyreDiagnostic>,
}

/// Exact reason a [`RenderCommit`] was rejected without mutating live store state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitRejectReason {
    /// `commit.sequence == 0` is reserved/invalid (`SPEC.md` §4.4).
    ZeroSequence,
    /// Incoming sequence skipped ahead of `expected` (resync required).
    SequenceGap { expected: u64, got: u64 },
    /// Duplicate node ID detected within an incoming subtree or colliding with a live node.
    DuplicateNodeId(FyreNodeId),
    /// Incoming subtree references an existing ancestor/live node (cycle).
    CycleDetected(FyreNodeId),
    /// `InsertSubtree` parent node does not exist in live tree.
    MissingParent(FyreNodeId),
    /// `InsertSubtree` `previous_sibling_id` is not a child of `parent_id`.
    MissingPreviousSibling { parent_id: FyreNodeId, sibling_id: FyreNodeId },
    /// Live tree would exceed `MAX_TREE_NODES` (500,000).
    NodeLimitExceeded { limit: usize },
}

/// Result of attempting to apply a [`RenderCommit`] to [`NodeStore`].
#[derive(Debug, Clone, PartialEq)]
pub enum CommitOutcome {
    /// Commit validated and applied atomically.
    Applied(CommitDelta),
    /// Duplicate/stale commit (`sequence <= last_applied_sequence` with wraparound) ignored cleanly.
    IgnoredDuplicate { sequence: u64 },
    /// Commit failed validation or sequence checks; prior tree is 100% untouched and resync is signalled.
    Rejected {
        reason: CommitRejectReason,
        needs_resync: bool,
        diagnostic: FyreDiagnostic,
    },
}

impl CommitOutcome {
    #[must_use]
    pub const fn is_applied(&self) -> bool {
        matches!(self, Self::Applied(_))
    }

    #[must_use]
    pub const fn is_duplicate(&self) -> bool {
        matches!(self, Self::IgnoredDuplicate { .. })
    }

    #[must_use]
    pub const fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected { .. })
    }

    #[must_use]
    pub const fn needs_resync(&self) -> bool {
        matches!(self, Self::Rejected { needs_resync: true, .. })
    }
}

/// Computes the next expected non-zero commit sequence (`u64::MAX` wraps to `1`, NEVER `0`).
#[must_use]
pub const fn next_commit_sequence(last: u64) -> u64 {
    if last == u64::MAX { 1 } else { last + 1 }
}

/// Classifies an incoming commit sequence against `last_applied_sequence` on the non-zero
/// `1..=u64::MAX` ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceCheck {
    Valid,
    Duplicate,
    ZeroInvalid,
    Gap { expected: u64, got: u64 },
}

/// Pure sequence check enforcing `SPEC.md` §4.4 (`0` rejected, `u64::MAX -> 1` wraparound,
/// duplicate detection across wraparound, and gap detection).
#[must_use]
pub const fn classify_commit_sequence(last_applied: u64, incoming: u64) -> SequenceCheck {
    if incoming == 0 {
        return SequenceCheck::ZeroInvalid;
    }
    if last_applied == 0 {
        return SequenceCheck::Valid;
    }
    let expected = next_commit_sequence(last_applied);
    if incoming == expected {
        return SequenceCheck::Valid;
    }
    // Backward distance on the non-zero ring 1..=u64::MAX (period = u64::MAX).
    let back_dist = if incoming <= last_applied {
        last_applied - incoming
    } else {
        // Wrapped backwards: e.g., last=1, incoming=u64::MAX -> back_dist = 1 + (MAX - MAX) = 1.
        last_applied + (u64::MAX - incoming)
    };
    if back_dist < (u64::MAX / 2) {
        SequenceCheck::Duplicate
    } else {
        SequenceCheck::Gap { expected, got: incoming }
    }
}

enum UndoEntry {
    ReplaceAll {
        old_root: Option<FyreNodeId>,
        old_nodes: HashMap<FyreNodeId, FyreNode>,
        old_focus: Option<FyreNodeId>,
    },
    InsertSubtree {
        parent_id: FyreNodeId,
        inserted_root_id: FyreNodeId,
        inserted_ids: Vec<FyreNodeId>,
    },
    RemoveSubtree {
        parent_id: Option<FyreNodeId>,
        index_in_parent: Option<usize>,
        removed_root_id: FyreNodeId,
        removed_nodes: Vec<FyreNode>,
        old_root: Option<FyreNodeId>,
        old_focus: Option<FyreNodeId>,
    },
    SetAttribute {
        node_id: FyreNodeId,
        name: String,
        old_value: Option<String>,
        old_inline_style: Option<String>,
    },
    SetText {
        node_id: FyreNodeId,
        old_text: String,
    },
    SetControlState {
        node_id: FyreNodeId,
        old_state: Option<FyreControlState>,
        old_ack_rev: u64,
    },
    SetFocus {
        old_focus: Option<FyreNodeId>,
    },
    SetInteractionStates {
        node_id: FyreNodeId,
        old_states: FyreInteractionStates,
    },
    SetResolvedStyles {
        node_id: FyreNodeId,
        old_styles: Vec<String>,
    },
}

/// Hardened transactional document tree store (`SPEC.md` §4.1 & §4.4).
#[derive(Debug, Clone, Default)]
pub struct NodeStore {
    root_id: Option<FyreNodeId>,
    nodes: HashMap<FyreNodeId, FyreNode>,
    focused_node_id: Option<FyreNodeId>,
    last_applied_sequence: u64,
    needs_resync: bool,
}

/// Spec-aligned alias for [`NodeStore`].
pub type FyreNodeStore = NodeStore;

impl NodeStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn root_id(&self) -> Option<FyreNodeId> {
        self.root_id
    }

    #[must_use]
    pub const fn focused_node_id(&self) -> Option<FyreNodeId> {
        self.focused_node_id
    }

    #[must_use]
    pub const fn last_applied_sequence(&self) -> u64 {
        self.last_applied_sequence
    }

    #[must_use]
    pub const fn needs_resync(&self) -> bool {
        self.needs_resync
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    #[must_use]
    pub fn get(&self, id: FyreNodeId) -> Option<&FyreNode> {
        self.nodes.get(&id)
    }

    #[must_use]
    pub fn contains(&self, id: FyreNodeId) -> bool {
        self.nodes.contains_key(&id)
    }

    /// Explicitly seeds `last_applied_sequence` (e.g., for wraparound tests or snapshot hydration).
    pub fn set_last_applied_sequence(&mut self, seq: u64) {
        self.last_applied_sequence = seq;
    }

    /// Shrinks internal hash map capacity after major teardowns (`SPEC.md` §4.4.8 memory pressure).
    pub fn shrink_if_needed(&mut self) {
        if self.nodes.capacity() > self.nodes.len().saturating_mul(4).max(64) {
            self.nodes.shrink_to_fit();
        }
    }

    /// Materializes an immutable deep [`FyreSubtreeNode`] snapshot iteratively (safe at 2,000+ depth).
    #[must_use]
    pub fn snapshot(&self) -> Option<FyreSubtreeNode> {
        let root_id = self.root_id?;
        enum Task {
            Visit(FyreNodeId),
            Build(FyreNodeId, usize),
        }
        let mut stack = vec![Task::Visit(root_id)];
        let mut built: Vec<FyreSubtreeNode> = Vec::new();
        while let Some(task) = stack.pop() {
            match task {
                Task::Visit(id) => {
                    let node = self.nodes.get(&id)?;
                    stack.push(Task::Build(id, node.child_ids.len()));
                    for &child_id in node.child_ids.iter().rev() {
                        stack.push(Task::Visit(child_id));
                    }
                }
                Task::Build(id, count) => {
                    let node = self.nodes.get(&id)?;
                    let children = built.split_off(built.len() - count);
                    built.push(FyreSubtreeNode {
                        id: node.id,
                        kind: node.kind,
                        tag: node.tag.clone(),
                        text: node.text.clone(),
                        attributes: node.attributes.clone(),
                        children,
                        inline_style: node.inline_style.clone(),
                        resolved_styles: node.resolved_styles.clone(),
                        control_state: node.control_state.clone(),
                        interaction_states: node.interaction_states,
                    });
                }
            }
        }
        built.pop()
    }

    /// Applies `commit` with strict sequence validation and full atomic batch rollback on any error.
    ///
    /// - `sequence == 0`: rejected with `FYRE-BRIDGE-001` & `needs_resync = true`.
    /// - Duplicate `sequence <= last` (accounting for wraparound): returns [`CommitOutcome::IgnoredDuplicate`].
    /// - `u64::MAX -> 1`: accepted cleanly.
    /// - Sequence gap: rejected without mutating live tree, sets `needs_resync = true`.
    /// - Any failing op (e.g., `InsertSubtree` live-ID collision, ancestor cycle, intra-subtree
    ///   duplicate ID, missing parent/sibling, `> 500,000` nodes): rolls back EVERY prior op in the
    ///   batch so the DOM and `last_applied_sequence` remain 100% untouched.
    /// - Preserves engine sequences across `ResetDocument` (never arbitrarily resets to 0).
    pub fn apply_commit(&mut self, commit: &RenderCommit) -> CommitOutcome {
        match classify_commit_sequence(self.last_applied_sequence, commit.sequence) {
            SequenceCheck::ZeroInvalid => {
                self.needs_resync = true;
                return CommitOutcome::Rejected {
                    reason: CommitRejectReason::ZeroSequence,
                    needs_resync: true,
                    diagnostic: FyreDiagnostic::error(
                        diag_codes::BRIDGE_PROTOCOL,
                        "Rejected RenderCommit with reserved sequence 0; requesting resync.",
                    ),
                };
            }
            SequenceCheck::Duplicate => {
                return CommitOutcome::IgnoredDuplicate { sequence: commit.sequence };
            }
            SequenceCheck::Gap { expected, got } => {
                self.needs_resync = true;
                return CommitOutcome::Rejected {
                    reason: CommitRejectReason::SequenceGap { expected, got },
                    needs_resync: true,
                    diagnostic: FyreDiagnostic::error(
                        diag_codes::BRIDGE_PROTOCOL,
                        format!(
                            "RenderCommit sequence gap: expected {expected}, got {got}; requesting resync."
                        ),
                    ),
                };
            }
            SequenceCheck::Valid => {}
        }

        self.apply_commit_ops_transactional(commit)
    }

    /// Applies a host resync snapshot commit (`ResetDocument`) with any non-zero sequence,
    /// recovering from a prior sequence gap (`needs_resync == true`).
    pub fn apply_resync_commit(&mut self, commit: &RenderCommit) -> CommitOutcome {
        if commit.sequence == 0 {
            self.needs_resync = true;
            return CommitOutcome::Rejected {
                reason: CommitRejectReason::ZeroSequence,
                needs_resync: true,
                diagnostic: FyreDiagnostic::error(
                    diag_codes::BRIDGE_PROTOCOL,
                    "Rejected resync RenderCommit with reserved sequence 0.",
                ),
            };
        }
        self.apply_commit_ops_transactional(commit)
    }

    fn apply_commit_ops_transactional(&mut self, commit: &RenderCommit) -> CommitOutcome {
        let mut undo_log: Vec<UndoEntry> = Vec::with_capacity(commit.ops.len());
        let mut delta = CommitDelta {
            sequence: commit.sequence,
            document_reset: false,
            inserted_ids: Vec::new(),
            removed_ids: Vec::new(),
            mutated_ids: Vec::new(),
            focus_changed: None,
            scroll_commands: Vec::new(),
            diagnostics: Vec::new(),
        };

        for op in &commit.ops {
            if let Err(reason) = self.apply_single_op(op, &commit.style_table, &mut undo_log, &mut delta) {
                self.rollback(undo_log);
                self.needs_resync = true;
                let msg = format!("Atomic RenderCommit #{} failed and rolled back: {reason:?}", commit.sequence);
                return CommitOutcome::Rejected {
                    reason,
                    needs_resync: true,
                    diagnostic: FyreDiagnostic::error(diag_codes::BRIDGE_PROTOCOL, msg),
                };
            }
        }

        self.last_applied_sequence = commit.sequence;
        self.needs_resync = false;
        CommitOutcome::Applied(delta)
    }

    fn apply_single_op(
        &mut self,
        op: &RenderOp,
        style_table: &[String],
        undo_log: &mut Vec<UndoEntry>,
        delta: &mut CommitDelta,
    ) -> Result<(), CommitRejectReason> {
        match op {
            RenderOp::ReplaceRoot { root } => {
                // Validate full subtree iteratively BEFORE mutating anything.
                let mut seen = HashSet::new();
                let mut new_nodes = HashMap::new();
                let mut stack: Vec<(&FyreSubtreeNode, Option<FyreNodeId>)> = vec![(root, None)];
                while let Some((node, parent_id)) = stack.pop() {
                    if !seen.insert(node.id) {
                        return Err(CommitRejectReason::DuplicateNodeId(node.id));
                    }
                    if new_nodes.len() >= MAX_TREE_NODES {
                        return Err(CommitRejectReason::NodeLimitExceeded { limit: MAX_TREE_NODES });
                    }
                    new_nodes.insert(node.id, FyreNode::from_subtree_shallow(node, parent_id));
                    for child in node.children.iter().rev() {
                        stack.push((child, Some(node.id)));
                    }
                }
                let inserted_ids: Vec<FyreNodeId> = new_nodes.keys().copied().collect();
                let old_root = self.root_id.replace(root.id);
                let old_nodes = std::mem::replace(&mut self.nodes, new_nodes);
                let old_focus = self.focused_node_id;
                if let Some(foc) = self.focused_node_id
                    && !self.nodes.contains_key(&foc)
                {
                    self.focused_node_id = None;
                    delta.focus_changed = Some(None);
                }
                undo_log.push(UndoEntry::ReplaceAll { old_root, old_nodes, old_focus });
                delta.document_reset = true;
                delta.inserted_ids.extend(inserted_ids);
                Ok(())
            }
            RenderOp::InsertSubtree { parent_id, previous_sibling_id, node } => {
                let insert_pos = {
                    let parent = self
                        .nodes
                        .get(parent_id)
                        .ok_or(CommitRejectReason::MissingParent(*parent_id))?;
                    if let Some(prev_id) = previous_sibling_id {
                        let idx = parent
                            .child_ids
                            .iter()
                            .position(|&c| c == *prev_id)
                            .ok_or(CommitRejectReason::MissingPreviousSibling {
                                parent_id: *parent_id,
                                sibling_id: *prev_id,
                            })?;
                        idx + 1
                    } else {
                        0
                    }
                };

                // Collect ancestors of `parent_id` for clear CycleDetected vs DuplicateNodeId diagnosis.
                let mut ancestors = HashSet::new();
                let mut anc = Some(*parent_id);
                while let Some(cur) = anc {
                    if !ancestors.insert(cur) {
                        break;
                    }
                    anc = self.nodes.get(&cur).and_then(|n| n.parent_id);
                }

                // Validate incoming subtree iteratively BEFORE mutating live map.
                let mut seen_in_subtree = HashSet::new();
                let mut staged: Vec<FyreNode> = Vec::new();
                let mut stack: Vec<(&FyreSubtreeNode, Option<FyreNodeId>)> =
                    vec![(node, Some(*parent_id))];
                while let Some((cur, p_id)) = stack.pop() {
                    if !seen_in_subtree.insert(cur.id) {
                        return Err(CommitRejectReason::DuplicateNodeId(cur.id));
                    }
                    if ancestors.contains(&cur.id) {
                        return Err(CommitRejectReason::CycleDetected(cur.id));
                    }
                    if self.nodes.contains_key(&cur.id) {
                        return Err(CommitRejectReason::DuplicateNodeId(cur.id));
                    }
                    if self.nodes.len() + staged.len() >= MAX_TREE_NODES {
                        return Err(CommitRejectReason::NodeLimitExceeded { limit: MAX_TREE_NODES });
                    }
                    staged.push(FyreNode::from_subtree_shallow(cur, p_id));
                    for child in cur.children.iter().rev() {
                        stack.push((child, Some(cur.id)));
                    }
                }

                let inserted_ids: Vec<FyreNodeId> = staged.iter().map(|n| n.id).collect();
                for n in staged {
                    self.nodes.insert(n.id, n);
                }
                if let Some(parent) = self.nodes.get_mut(parent_id) {
                    parent.child_ids.insert(insert_pos, node.id);
                }
                undo_log.push(UndoEntry::InsertSubtree {
                    parent_id: *parent_id,
                    inserted_root_id: node.id,
                    inserted_ids: inserted_ids.clone(),
                });
                delta.inserted_ids.extend(inserted_ids);
                Ok(())
            }
            RenderOp::RemoveNode { node_id } => {
                let Some(parent_id) = self.nodes.get(node_id).map(|n| n.parent_id) else {
                    return Ok(());
                };
                let index_in_parent = parent_id.and_then(|pid| {
                    self.nodes
                        .get_mut(&pid)
                        .and_then(|p| {
                            p.child_ids.iter().position(|&c| c == *node_id).inspect(|&idx| {
                                p.child_ids.remove(idx);
                            })
                        })
                });
                let old_root = self.root_id;
                let old_focus = self.focused_node_id;
                if self.root_id == Some(*node_id) {
                    self.root_id = None;
                }
                // Iteratively evict entire descendant subtree.
                let mut to_remove = vec![*node_id];
                let mut removed_nodes = Vec::new();
                while let Some(id) = to_remove.pop() {
                    if let Some(removed) = self.nodes.remove(&id) {
                        for &c in &removed.child_ids {
                            to_remove.push(c);
                        }
                        if self.focused_node_id == Some(id) {
                            self.focused_node_id = None;
                            delta.focus_changed = Some(None);
                        }
                        delta.removed_ids.push(id);
                        removed_nodes.push(removed);
                    }
                }
                undo_log.push(UndoEntry::RemoveSubtree {
                    parent_id,
                    index_in_parent,
                    removed_root_id: *node_id,
                    removed_nodes,
                    old_root,
                    old_focus,
                });
                Ok(())
            }
            RenderOp::SetAttribute { node_id, name, value } => {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    let old_value = node.attributes.insert(name.clone(), value.clone());
                    let old_inline_style = node.inline_style.clone();
                    if name == "style" {
                        node.inline_style = Some(value.clone());
                    }
                    undo_log.push(UndoEntry::SetAttribute {
                        node_id: *node_id,
                        name: name.clone(),
                        old_value,
                        old_inline_style,
                    });
                    delta.mutated_ids.push(*node_id);
                }
                Ok(())
            }
            RenderOp::RemoveAttribute { node_id, name } => {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    let old_value = node.attributes.remove(name);
                    let old_inline_style = node.inline_style.clone();
                    if name == "style" {
                        node.inline_style = None;
                    }
                    undo_log.push(UndoEntry::SetAttribute {
                        node_id: *node_id,
                        name: name.clone(),
                        old_value,
                        old_inline_style,
                    });
                    delta.mutated_ids.push(*node_id);
                }
                Ok(())
            }
            RenderOp::SetText { node_id, text } => {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    let old_text = std::mem::replace(&mut node.text, text.clone());
                    undo_log.push(UndoEntry::SetText { node_id: *node_id, old_text });
                    delta.mutated_ids.push(*node_id);
                }
                Ok(())
            }
            RenderOp::SetControlState { node_id, state, acknowledged_edit_revision } => {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    let next_state = match state {
                        FyreControlState::None => None,
                        other => Some(other.clone()),
                    };
                    let old_state = std::mem::replace(&mut node.control_state, next_state);
                    let old_ack_rev =
                        std::mem::replace(&mut node.acknowledged_edit_revision, *acknowledged_edit_revision);
                    undo_log.push(UndoEntry::SetControlState {
                        node_id: *node_id,
                        old_state,
                        old_ack_rev,
                    });
                    delta.mutated_ids.push(*node_id);
                }
                Ok(())
            }
            RenderOp::SetFocus { node_id } => {
                let target = node_id.filter(|id| self.nodes.contains_key(id));
                let old_focus = std::mem::replace(&mut self.focused_node_id, target);
                undo_log.push(UndoEntry::SetFocus { old_focus });
                delta.focus_changed = Some(target);
                Ok(())
            }
            RenderOp::SetInteractionStates { node_id, states } => {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    let old_states = std::mem::replace(&mut node.interaction_states, *states);
                    undo_log.push(UndoEntry::SetInteractionStates {
                        node_id: *node_id,
                        old_states,
                    });
                    delta.mutated_ids.push(*node_id);
                }
                Ok(())
            }
            RenderOp::ScrollTo { node_id, x, y, animated } => {
                let safe_x = if x.is_finite() { *x } else { 0.0 };
                let safe_y = if y.is_finite() { *y } else { 0.0 };
                delta.scroll_commands.push(ScrollCommand::ScrollTo {
                    node_id: *node_id,
                    x: safe_x,
                    y: safe_y,
                    animated: *animated,
                });
                Ok(())
            }
            RenderOp::ScrollIntoView { node_id, anchor, animated } => {
                delta.scroll_commands.push(ScrollCommand::ScrollIntoView {
                    node_id: *node_id,
                    anchor: *anchor,
                    animated: *animated,
                });
                Ok(())
            }
            RenderOp::SetResolvedStyles { node_id, statements } => {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    let old_styles = std::mem::replace(
                        &mut node.resolved_styles,
                        statements.clone().unwrap_or_default(),
                    );
                    undo_log.push(UndoEntry::SetResolvedStyles { node_id: *node_id, old_styles });
                    delta.mutated_ids.push(*node_id);
                }
                Ok(())
            }
            RenderOp::SetInternedStyles { node_id, style_indices } => {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    let mut resolved = Vec::with_capacity(style_indices.len());
                    for &idx in style_indices {
                        if let Some(stmt) = style_table.get(idx) {
                            resolved.push(stmt.clone());
                        } else {
                            delta.diagnostics.push(
                                FyreDiagnostic::error(
                                    diag_codes::BRIDGE_PROTOCOL,
                                    format!(
                                        "Out-of-bounds style_table index {idx} (table len {})",
                                        style_table.len()
                                    ),
                                )
                                .with_node(*node_id),
                            );
                        }
                    }
                    let old_styles = std::mem::replace(&mut node.resolved_styles, resolved);
                    undo_log.push(UndoEntry::SetResolvedStyles { node_id: *node_id, old_styles });
                    delta.mutated_ids.push(*node_id);
                }
                Ok(())
            }
            RenderOp::ClearStyles { node_id } => {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    let old_styles = std::mem::take(&mut node.resolved_styles);
                    undo_log.push(UndoEntry::SetResolvedStyles { node_id: *node_id, old_styles });
                    delta.mutated_ids.push(*node_id);
                }
                Ok(())
            }
        }
    }

    fn rollback(&mut self, undo_log: Vec<UndoEntry>) {
        for entry in undo_log.into_iter().rev() {
            match entry {
                UndoEntry::ReplaceAll { old_root, old_nodes, old_focus } => {
                    self.root_id = old_root;
                    self.nodes = old_nodes;
                    self.focused_node_id = old_focus;
                }
                UndoEntry::InsertSubtree { parent_id, inserted_root_id, inserted_ids } => {
                    if let Some(parent) = self.nodes.get_mut(&parent_id) {
                        parent.child_ids.retain(|&c| c != inserted_root_id);
                    }
                    for id in inserted_ids {
                        self.nodes.remove(&id);
                    }
                }
                UndoEntry::RemoveSubtree {
                    parent_id,
                    index_in_parent,
                    removed_root_id,
                    removed_nodes,
                    old_root,
                    old_focus,
                } => {
                    for n in removed_nodes {
                        self.nodes.insert(n.id, n);
                    }
                    if let (Some(pid), Some(idx)) = (parent_id, index_in_parent)
                        && let Some(parent) = self.nodes.get_mut(&pid)
                    {
                        let safe_idx = idx.min(parent.child_ids.len());
                        parent.child_ids.insert(safe_idx, removed_root_id);
                    }
                    self.root_id = old_root;
                    self.focused_node_id = old_focus;
                }
                UndoEntry::SetAttribute { node_id, name, old_value, old_inline_style } => {
                    if let Some(node) = self.nodes.get_mut(&node_id) {
                        if let Some(val) = old_value {
                            node.attributes.insert(name, val);
                        } else {
                            node.attributes.remove(&name);
                        }
                        node.inline_style = old_inline_style;
                    }
                }
                UndoEntry::SetText { node_id, old_text } => {
                    if let Some(node) = self.nodes.get_mut(&node_id) {
                        node.text = old_text;
                    }
                }
                UndoEntry::SetControlState { node_id, old_state, old_ack_rev } => {
                    if let Some(node) = self.nodes.get_mut(&node_id) {
                        node.control_state = old_state;
                        node.acknowledged_edit_revision = old_ack_rev;
                    }
                }
                UndoEntry::SetFocus { old_focus } => {
                    self.focused_node_id = old_focus;
                }
                UndoEntry::SetInteractionStates { node_id, old_states } => {
                    if let Some(node) = self.nodes.get_mut(&node_id) {
                        node.interaction_states = old_states;
                    }
                }
                UndoEntry::SetResolvedStyles { node_id, old_styles } => {
                    if let Some(node) = self.nodes.get_mut(&node_id) {
                        node.resolved_styles = old_styles;
                    }
                }
            }
        }
    }
}

// ============================================================================
// Unidirectional Text Editing & `edit_revision` Reconciliation (`SPEC.md` §4.4)
// ============================================================================

/// Action recommended when an incoming `RenderOp::SetControlState` arrives for an edited text control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftReconcileAction {
    /// Apply the authoritative server value and selection immediately (`ack == 0` or server transform).
    ApplyAuthoritative,
    /// Ignore stale echo (`0 < ack < local_edit_revision`); keep local text, cursor, and IME intact.
    IgnoreStaleEcho,
    /// Echo matches latest local draft (or IME is actively composing); preserve native cursor & IME.
    PreserveCursorAndIme,
}

/// Per-node unidirectional text draft tracker (`SPEC.md` §4.4.5).
///
/// Tracks monotonic `local_edit_revision`, UTF-16 code-unit selection range, and active IME
/// composition so native text fields never jump the cursor or clobber in-flight typing while
/// strictly honoring authoritative server overrides (`acknowledged_edit_revision == 0`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FyreTextDraftState {
    pub local_edit_revision: u64,
    pub draft_text: String,
    pub selection_start_utf16: Option<i32>,
    pub selection_end_utf16: Option<i32>,
    pub ime_active: bool,
}

impl FyreTextDraftState {
    #[must_use]
    pub fn new(initial_text: impl Into<String>) -> Self {
        Self {
            local_edit_revision: 0,
            draft_text: initial_text.into(),
            selection_start_utf16: None,
            selection_end_utf16: None,
            ime_active: false,
        }
    }

    /// Records a local user edit, returning the new strictly monotonic `edit_revision` to attach
    /// to [`crate::types::FyreInputEvent::EditControl`].
    pub fn record_local_edit(
        &mut self,
        new_text: impl Into<String>,
        selection_start_utf16: Option<i32>,
        selection_end_utf16: Option<i32>,
    ) -> u64 {
        self.local_edit_revision = next_commit_sequence(self.local_edit_revision);
        self.draft_text = new_text.into();
        self.selection_start_utf16 = selection_start_utf16;
        self.selection_end_utf16 = selection_end_utf16;
        self.local_edit_revision
    }

    /// Updates cursor/selection without incrementing `local_edit_revision` or emitting `EditControl`.
    pub fn update_selection_only(&mut self, start_utf16: Option<i32>, end_utf16: Option<i32>) {
        self.selection_start_utf16 = start_utf16;
        self.selection_end_utf16 = end_utf16;
    }

    /// Reconciles an incoming `RenderOp::SetControlState` against local editing state (`SPEC.md` §4.4.5).
    pub fn reconcile_server_state(
        &mut self,
        state: &FyreControlState,
        acknowledged_edit_revision: u64,
    ) -> DraftReconcileAction {
        let FyreControlState::Text { value, selection_start, selection_end } = state else {
            return DraftReconcileAction::ApplyAuthoritative;
        };

        if acknowledged_edit_revision == 0 {
            self.draft_text.clone_from(value);
            self.selection_start_utf16 = *selection_start;
            self.selection_end_utf16 = *selection_end;
            self.ime_active = false;
            return DraftReconcileAction::ApplyAuthoritative;
        }

        if acknowledged_edit_revision < self.local_edit_revision {
            return DraftReconcileAction::IgnoreStaleEcho;
        }

        if self.ime_active || value == &self.draft_text {
            return DraftReconcileAction::PreserveCursorAndIme;
        }

        self.draft_text.clone_from(value);
        self.selection_start_utf16 = *selection_start;
        self.selection_end_utf16 = *selection_end;
        DraftReconcileAction::ApplyAuthoritative
    }
}

/// Converts a UTF-8 byte offset inside `text` into a UTF-16 code-unit offset (`SPEC.md` §4.2).
#[must_use]
pub fn utf8_byte_offset_to_utf16(text: &str, byte_offset: usize) -> i32 {
    let clamped = byte_offset.min(text.len());
    let mut safe_end = clamped;
    while safe_end > 0 && !text.is_char_boundary(safe_end) {
        safe_end -= 1;
    }
    let units: usize = text[..safe_end].chars().map(char::len_utf16).sum();
    i32::try_from(units).unwrap_or(i32::MAX)
}

/// Converts a UTF-16 code-unit offset inside `text` into the nearest UTF-8 char-boundary byte offset.
#[must_use]
pub fn utf16_offset_to_utf8_byte(text: &str, utf16_offset: i32) -> usize {
    if utf16_offset <= 0 {
        return 0;
    }
    let target = utf16_offset as usize;
    let mut acc = 0usize;
    for (byte_idx, ch) in text.char_indices() {
        if acc >= target {
            return byte_idx;
        }
        acc += ch.len_utf16();
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::FyreTabId;

    #[test]
    fn deep_2000_node_store_apply_snapshot_and_remove_without_recursion() {
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut cur = FyreSubtreeNode::text(FyreNodeId(2001), "leaf-2000");
                for i in (1u64..=2000).rev() {
                    cur = FyreSubtreeNode::element(FyreNodeId(i), "Box").with_children(vec![cur]);
                }
                let mut store = NodeStore::new();
                let c1 = RenderCommit {
                    tab_id: FyreTabId(1),
                    sequence: 1,
                    timestamp_ns: 0,
                    style_table: Vec::new(),
                    ops: vec![RenderOp::ReplaceRoot { root: cur }],
                    diagnostics: Vec::new(),
                };
                assert!(store.apply_commit(&c1).is_applied());
                assert_eq!(store.node_count(), 2001);
                let snap = store.snapshot().expect("snapshot");
                assert_eq!(snap.node_count(), 2001);
                assert_eq!(snap.text_content(), "leaf-2000");

                // Rollback a RemoveNode followed by a failing InsertSubtree!
                let bad = RenderCommit {
                    tab_id: FyreTabId(1),
                    sequence: 2,
                    timestamp_ns: 0,
                    style_table: Vec::new(),
                    ops: vec![
                        RenderOp::RemoveNode { node_id: FyreNodeId(2) },
                        RenderOp::InsertSubtree {
                            parent_id: FyreNodeId(999_999),
                            previous_sibling_id: None,
                            node: FyreSubtreeNode::text(FyreNodeId(3000), "x"),
                        },
                    ],
                    diagnostics: Vec::new(),
                };
                assert!(store.apply_commit(&bad).is_rejected());
                assert_eq!(store.node_count(), 2001, "RemoveNode must roll back cleanly");
                assert!(store.contains(FyreNodeId(2001)));

                // Cleanly remove entire 2000-node child chain iteratively
                let c2 = RenderCommit {
                    tab_id: FyreTabId(1),
                    sequence: 2,
                    timestamp_ns: 0,
                    style_table: Vec::new(),
                    ops: vec![RenderOp::RemoveNode { node_id: FyreNodeId(2) }],
                    diagnostics: Vec::new(),
                };
                assert!(store.apply_commit(&c2).is_applied());
                assert_eq!(store.node_count(), 1);
                store.shrink_if_needed();
            })
            .expect("spawn thread");
        handle.join().expect("2000-deep store thread must succeed");
    }
}
