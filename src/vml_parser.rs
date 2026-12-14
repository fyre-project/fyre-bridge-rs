//! Dialect-agnostic strict case-preserving VML 2.1 XML parser and serializer with XXE/DTD
//! security guards, delegating parsing and serialization to `crane-mock` `v0.3.0`.

use std::collections::BTreeMap;
use std::fmt;

use crate::ffi;
use crate::profile::is_valid_dialect_token;
use crate::types::{
    FyreControlState, FyreDiagnostic, FyreFontDisplay, FyreFontFacePayload, FyreFontStyle,
    FyreInteractionStates, FyreLifecyclePresentation, FyreLifecycleTemplate,
    FyreLifecycleTemplateKind, FyreNodeId, FyreNodeKind, FyreSubtreeNode,
};
use crate::wire::{WireNodeKind, WireReader, WireSubtreeNode, encode_subtree_node};

/// Maximum XML element nesting depth permitted by [`LocalVmlParser`].
pub const MAX_VML_NESTING_DEPTH: usize = 512;

/// Error returned when VML markup cannot be parsed securely or cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmlParseError {
    EmptyInput,
    DisallowedDtd { line: usize, column: usize, detail: String },
    XmlError { detail: String, position: u64 },
    UnclosedTag { tag: String },
    MismatchedTag { expected: String, found: String },
    MissingRootElement,
    MaxDepthExceeded { limit: usize },
}

impl fmt::Display for VmlParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "VML input is empty"),
            Self::DisallowedDtd { line, column, detail } => {
                write!(
                    f,
                    "Disallowed XML DTD or declaration at line {line}, column {column}: {detail}"
                )
            }
            Self::XmlError { detail, position } => {
                write!(f, "VML XML parse error at byte {position}: {detail}")
            }
            Self::UnclosedTag { tag } => write!(f, "Unclosed VML element <{tag}>"),
            Self::MismatchedTag { expected, found } => {
                write!(f, "Mismatched VML closing tag: expected </{expected}>, found </{found}>")
            }
            Self::MissingRootElement => write!(f, "VML document did not contain a root element"),
            Self::MaxDepthExceeded { limit } => {
                write!(f, "VML element nesting depth exceeded limit ({limit})")
            }
        }
    }
}

impl std::error::Error for VmlParseError {}

/// External stylesheet `<link>` declaration extracted from `<head>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmlStylesheetLink {
    pub rel: String,
    pub href: String,
    pub content_type: Option<String>,
    pub media: Option<String>,
}

/// Inline `<style>` block extracted from `<head>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmlInlineStyleSheet {
    pub content_type: Option<String>,
    pub media: Option<String>,
    pub css: String,
}

/// `<meta>` entry extracted from `<head>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmlMetaTag {
    pub name: Option<String>,
    pub content: Option<String>,
    pub attributes: BTreeMap<String, String>,
}

/// Structured `<head>` metadata extracted from a `<vml>` document.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VmlHeadMetadata {
    pub title: Option<String>,
    pub stylesheet_links: Vec<VmlStylesheetLink>,
    pub inline_styles: Vec<VmlInlineStyleSheet>,
    pub meta: Vec<VmlMetaTag>,
    pub lifecycle_templates: Vec<FyreLifecycleTemplate>,
    pub font_faces: Vec<FyreFontFacePayload>,
}

/// Result of parsing a VML 2.1 document or view fragment.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedVmlDocument {
    pub doctype: Option<String>,
    pub is_fragment: bool,
    pub head: VmlHeadMetadata,
    pub root: FyreSubtreeNode,
    pub document_root: FyreSubtreeNode,
    pub next_node_id: FyreNodeId,
    pub diagnostics: Vec<FyreDiagnostic>,
}

/// Strict case-preserving XML parser and serializer for Fyre VML 2.1 (`text/<dialect>+vml`),
/// backed by the shared Zig `crane-mock` `v0.3.0` engine.
pub struct LocalVmlParser;

impl LocalVmlParser {
    /// Parses a VML document or fragment starting at `FyreNodeId(1)` (any valid dialect doctype).
    pub fn parse(vml: &str) -> Result<ParsedVmlDocument, VmlParseError> {
        Self::parse_for_dialect(vml, None, FyreNodeId(1))
    }

    /// Parses a VML document or fragment with an explicit starting node ID.
    pub fn parse_with_start_id(
        vml: &str,
        start_id: FyreNodeId,
    ) -> Result<ParsedVmlDocument, VmlParseError> {
        Self::parse_for_dialect(vml, None, start_id)
    }

    /// Parses a VML document or fragment, optionally enforcing an exact `expected_dialect` doctype.
    pub fn parse_for_dialect(
        vml: &str,
        expected_dialect: Option<&str>,
        start_id: FyreNodeId,
    ) -> Result<ParsedVmlDocument, VmlParseError> {
        if vml.trim().is_empty() {
            return Err(VmlParseError::EmptyInput);
        }

        let doctype = extract_and_validate_doctype(vml, expected_dialect)?;

        let mut next_id = if start_id.0 == 0 { 1 } else { start_id.0 };
        let allocate_id = |id_counter: &mut u64| -> FyreNodeId {
            let id = FyreNodeId(*id_counter);
            *id_counter = id_counter.saturating_add(1);
            id
        };

        let parsed_raw = ffi::vml_parse_ex(vml, &mut next_id, false);
        let wire_doc = match parsed_raw {
            Ok(bytes) => {
                let mut reader = WireReader::new(bytes.as_slice());
                reader.read_subtree_node().map_err(|e| VmlParseError::XmlError {
                    detail: format!("Failed to decode crane-mock VML wire payload: {e}"),
                    position: 0,
                })?
            }
            Err(raw_err) => {
                if raw_err.message.contains("Malformed XML") {
                    let mut frag_next = next_id;
                    if let Ok(env_bytes) = ffi::vml_parse_ex(vml, &mut frag_next, true) {
                        let mut reader = WireReader::new(env_bytes.as_slice());
                        if let Ok(env_root) = reader.read_envelope_root()
                            && env_root.kind == WireNodeKind::Element
                            && env_root.tag_name == "Group"
                            && env_root.children.len() > 1
                        {
                            let children: Vec<FyreSubtreeNode> =
                                env_root.children.iter().map(WireSubtreeNode::to_fyre).collect();
                            enforce_depth_limit(&children, 1)?;
                            next_id = frag_next;
                            let root = FyreSubtreeNode::fragment(FyreNodeId(env_root.id), children);
                            return Ok(ParsedVmlDocument {
                                doctype,
                                is_fragment: true,
                                head: VmlHeadMetadata::default(),
                                document_root: root.clone(),
                                root,
                                next_node_id: FyreNodeId(next_id),
                                diagnostics: Vec::new(),
                            });
                        }
                    }
                }
                return Err(classify_ffi_error(vml, raw_err));
            }
        };

        let mut top_level: Vec<FyreSubtreeNode> = wire_doc
            .children
            .iter()
            .filter(|c| !matches!(c.kind, WireNodeKind::Comment | WireNodeKind::DocumentType))
            .map(WireSubtreeNode::to_fyre)
            .collect();

        enforce_depth_limit(&top_level, 0)?;

        let has_element = top_level.iter().any(|n| n.kind == FyreNodeKind::Element);
        if !has_element {
            return Err(VmlParseError::MissingRootElement);
        }

        let mut diagnostics = Vec::new();
        let is_vml_envelope = top_level.len() == 1
            && top_level[0].kind == FyreNodeKind::Element
            && (top_level[0].tag == "vml" || top_level[0].tag == "html");

        if is_vml_envelope {
            let document_root = top_level.pop().expect("checked len == 1");
            let mut head = VmlHeadMetadata::default();
            let mut body_node: Option<FyreSubtreeNode> = None;
            let mut fallback_view_children: Vec<FyreSubtreeNode> = Vec::new();

            for child in &document_root.children {
                if child.kind == FyreNodeKind::Element && child.tag == "head" {
                    extract_head_metadata(child, &mut head, &mut diagnostics, &mut next_id);
                } else if child.kind == FyreNodeKind::Element && child.tag == "body" {
                    body_node = Some(child.clone());
                } else if child.kind == FyreNodeKind::Element {
                    fallback_view_children.push(child.clone());
                }
            }

            let root = if let Some(body) = body_node {
                body
            } else if fallback_view_children.len() == 1 {
                fallback_view_children.pop().expect("checked len == 1")
            } else if !fallback_view_children.is_empty() {
                FyreSubtreeNode::fragment(allocate_id(&mut next_id), fallback_view_children)
            } else {
                FyreSubtreeNode::fragment(allocate_id(&mut next_id), Vec::new())
            };

            Ok(ParsedVmlDocument {
                doctype,
                is_fragment: false,
                head,
                root,
                document_root,
                next_node_id: FyreNodeId(next_id),
                diagnostics,
            })
        } else {
            let root = if top_level.len() == 1 {
                top_level.pop().expect("checked len == 1")
            } else {
                FyreSubtreeNode::fragment(allocate_id(&mut next_id), top_level)
            };
            let document_root = root.clone();
            Ok(ParsedVmlDocument {
                doctype,
                is_fragment: true,
                head: VmlHeadMetadata::default(),
                root,
                document_root,
                next_node_id: FyreNodeId(next_id),
                diagnostics,
            })
        }
    }

    /// Iteratively serializes a [`FyreSubtreeNode`] back to XML/VML via `crane_vml_serialize`.
    pub fn serialize(node: &FyreSubtreeNode) -> Result<String, VmlParseError> {
        let wire = WireSubtreeNode::from_fyre(node);
        let bytes = encode_subtree_node(&wire);
        ffi::vml_serialize(&bytes).map_err(|status| VmlParseError::XmlError {
            detail: format!("crane_vml_serialize failed with status {status}"),
            position: 0,
        })
    }
}

fn enforce_depth_limit(roots: &[FyreSubtreeNode], base_depth: usize) -> Result<(), VmlParseError> {
    let mut stack: Vec<(&FyreSubtreeNode, usize)> =
        roots.iter().map(|n| (n, base_depth + 1)).collect();
    while let Some((node, depth)) = stack.pop() {
        if node.kind == FyreNodeKind::Element && depth > MAX_VML_NESTING_DEPTH {
            return Err(VmlParseError::MaxDepthExceeded { limit: MAX_VML_NESTING_DEPTH });
        }
        let next_depth = if node.kind == FyreNodeKind::Element { depth + 1 } else { depth };
        for child in &node.children {
            stack.push((child, next_depth));
        }
    }
    Ok(())
}

fn classify_ffi_error(vml: &str, err: ffi::VmlFfiError) -> VmlParseError {
    if err.message.contains("Empty VML") {
        return VmlParseError::EmptyInput;
    }
    if err.message.contains("security violation") {
        return VmlParseError::DisallowedDtd {
            line: err.line.max(1) as usize,
            column: err.col.max(1) as usize,
            detail: err.message,
        };
    }
    if err.message.contains("nesting depth limit") {
        return VmlParseError::MaxDepthExceeded { limit: MAX_VML_NESTING_DEPTH };
    }
    if err.message.contains("Malformed XML") {
        let stripped = strip_xml_prolog_and_comments(vml);
        if stripped.is_empty() {
            return VmlParseError::MissingRootElement;
        }
        if let Some(unclosed) = find_unclosed_root_tag(stripped) {
            return VmlParseError::UnclosedTag { tag: unclosed };
        }
    }
    let pos = line_col_to_byte_offset(vml, err.line, err.col);
    VmlParseError::XmlError { detail: err.message, position: pos }
}

fn strip_xml_prolog_and_comments(vml: &str) -> &str {
    let mut s = vml.strip_prefix('\u{FEFF}').unwrap_or(vml).trim();
    loop {
        if let Some(rest) = s.strip_prefix("<!--") {
            let Some(end) = rest.find("-->") else { return "" };
            s = rest[end + 3..].trim();
        } else if let Some(rest) = s.strip_prefix("<?") {
            let Some(end) = rest.find("?>") else { return "" };
            s = rest[end + 2..].trim();
        } else if s.len() >= 9 && s[..9].eq_ignore_ascii_case("<!doctype") {
            let Some(end) = s.find('>') else { return "" };
            s = s[end + 1..].trim();
        } else {
            break;
        }
    }
    s
}

fn find_unclosed_root_tag(stripped: &str) -> Option<String> {
    if !stripped.starts_with('<') || stripped.contains("</") {
        return None;
    }
    let close_bracket = stripped.find('>')?;
    let inside = stripped[1..close_bracket].trim();
    if inside.ends_with('/') || inside.is_empty() {
        return None;
    }
    let tag = inside
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()?;
    (!tag.is_empty()).then(|| tag.to_owned())
}

fn line_col_to_byte_offset(src: &str, target_line: u32, target_col: u32) -> u64 {
    let mut line = 1u32;
    let mut col = 1u32;
    for (idx, b) in src.bytes().enumerate() {
        if line == target_line && col >= target_col {
            return idx as u64;
        }
        if b == b'\n' {
            if line == target_line {
                return idx as u64;
            }
            line = line.saturating_add(1);
            col = 1;
        } else {
            col = col.saturating_add(1);
        }
    }
    src.len() as u64
}

fn extract_and_validate_doctype(
    vml: &str,
    expected_dialect: Option<&str>,
) -> Result<Option<String>, VmlParseError> {
    let s = vml.strip_prefix('\u{FEFF}').unwrap_or(vml);
    let bytes = s.as_bytes();
    let len = bytes.len();
    let (mut i, mut line, mut col) = (0usize, 1usize, 1usize);

    while i < len {
        if bytes[i].is_ascii_whitespace() {
            advance_pos(bytes, &mut i, &mut line, &mut col);
            continue;
        }
        if s[i..].starts_with("<?") {
            let Some(end) = s[i + 2..].find("?>") else { break };
            let target = i + 2 + end + 2;
            while i < target {
                advance_pos(bytes, &mut i, &mut line, &mut col);
            }
            continue;
        }
        if s[i..].starts_with("<!--") {
            let Some(end) = s[i + 4..].find("-->") else { break };
            let target = i + 4 + end + 3;
            while i < target {
                advance_pos(bytes, &mut i, &mut line, &mut col);
            }
            continue;
        }
        if s.len().saturating_sub(i) >= 9 && s[i..i + 9].eq_ignore_ascii_case("<!doctype") {
            let (start_line, start_col) = (line, col);
            let Some(rel_gt) = s[i..].find('>') else {
                return Err(VmlParseError::DisallowedDtd {
                    line: start_line,
                    column: start_col,
                    detail: "Unterminated DOCTYPE declaration.".to_owned(),
                });
            };
            let inner = s[i + 9..i + rel_gt].trim();
            let lower = inner.to_ascii_lowercase();
            if lower == "vml" {
                return Ok(Some("vml".to_owned()));
            }
            if let Some(dialect_part) = lower.strip_suffix("+vml")
                && is_valid_dialect_token(dialect_part)
            {
                if let Some(expected) = expected_dialect
                    && !expected.eq_ignore_ascii_case(dialect_part)
                {
                    return Err(VmlParseError::DisallowedDtd {
                        line: start_line,
                        column: start_col,
                        detail: format!(
                            "DOCTYPE '{lower}' does not match active dialect '{expected}'."
                        ),
                    });
                }
                return Ok(Some(lower));
            }
            return Err(VmlParseError::DisallowedDtd {
                line: start_line,
                column: start_col,
                detail: "Only a single subset-free leading <!doctype <dialect>+vml> or <!doctype vml> is permitted.".to_owned(),
            });
        }
        break;
    }

    Ok(None)
}

fn advance_pos(bytes: &[u8], i: &mut usize, line: &mut usize, col: &mut usize) {
    if bytes[*i] == b'\n' {
        *line += 1;
        *col = 1;
    } else {
        *col += 1;
    }
    *i += 1;
}

pub(crate) fn extract_head_metadata(
    head_node: &FyreSubtreeNode,
    head: &mut VmlHeadMetadata,
    diagnostics: &mut Vec<FyreDiagnostic>,
    next_id: &mut u64,
) {
    for child in &head_node.children {
        if child.kind != FyreNodeKind::Element {
            continue;
        }
        // VML 2.1 §5.3: Direct child of `<head>` carrying `template="launch|connecting|loading|disconnected|offline|error|not-found"`
        if let Some(raw_tpl) = child.attr("template")
            && let Some(kind) = FyreLifecycleTemplateKind::from_name(raw_tpl)
        {
            let presentation = child
                .attr("presentation")
                .and_then(FyreLifecyclePresentation::from_name)
                .unwrap_or(FyreLifecyclePresentation::Automatic);
            head.lifecycle_templates.push(FyreLifecycleTemplate {
                kind,
                presentation,
                root: child.clone(),
            });
            continue;
        }
        match child.tag.as_str() {
            "title" => {
                head.title = Some(child.text_content());
            }
            "link" => {
                let rel = child.attr("rel").unwrap_or_default().to_owned();
                let href = child.attr("href").unwrap_or_default().to_owned();
                let is_stylesheet = rel
                    .split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("stylesheet"));
                if is_stylesheet && !href.is_empty() {
                    head.stylesheet_links.push(VmlStylesheetLink {
                        rel,
                        href,
                        content_type: child.attr("type").map(str::to_owned),
                        media: child.attr("media").map(str::to_owned),
                    });
                }
            }
            "style" => {
                head.inline_styles.push(VmlInlineStyleSheet {
                    content_type: child.attr("type").map(str::to_owned),
                    media: child.attr("media").map(str::to_owned),
                    css: child.text_content(),
                });
            }
            "meta" => {
                head.meta.push(VmlMetaTag {
                    name: child.attr("name").map(str::to_owned),
                    content: child.attr("content").map(str::to_owned),
                    attributes: child.attributes.clone(),
                });
            }
            "FontFace" => {
                if let Some(family) = child.attr("family").filter(|s| !s.trim().is_empty()) {
                    let weight = child
                        .attr("weight")
                        .and_then(|v| v.trim().parse::<u16>().ok())
                        .unwrap_or(400);
                    let style = child
                        .attr("style")
                        .or_else(|| child.attr("fontStyle"))
                        .map_or(FyreFontStyle::Normal, FyreFontStyle::from_name);
                    let display = child
                        .attr("display")
                        .or_else(|| child.attr("fontDisplay"))
                        .map_or(FyreFontDisplay::Swap, FyreFontDisplay::from_name);
                    head.font_faces.push(FyreFontFacePayload {
                        node_id: child.id,
                        family: family.to_owned(),
                        weight,
                        style,
                        display,
                        src_url: child
                            .attr("src")
                            .or_else(|| child.attr("url"))
                            .map(str::to_owned),
                        font_bytes: None,
                    });
                }
            }
            "template" => {
                let Some(raw_name) = child.attr("name") else {
                    diagnostics.push(
                        FyreDiagnostic::warning(
                            "vml.template-missing-name",
                            "Ignoring <template> in <head> without a 'name' attribute.",
                        )
                        .with_node(child.id),
                    );
                    continue;
                };
                let Some(kind) = FyreLifecycleTemplateKind::from_name(raw_name) else {
                    diagnostics.push(
                        FyreDiagnostic::info(
                            "vml.template-unknown-name",
                            format!("Ignoring unrecognized lifecycle <template name=\"{raw_name}\">."),
                        )
                        .with_node(child.id),
                    );
                    continue;
                };
                let presentation = child
                    .attr("presentation")
                    .and_then(FyreLifecyclePresentation::from_name)
                    .unwrap_or(FyreLifecyclePresentation::Automatic);
                let element_children: Vec<FyreSubtreeNode> = child
                    .children
                    .iter()
                    .filter(|c| c.kind == FyreNodeKind::Element)
                    .cloned()
                    .collect();
                let root = if element_children.len() == 1 {
                    element_children.into_iter().next().expect("len == 1")
                } else {
                    let id = FyreNodeId(*next_id);
                    *next_id = next_id.saturating_add(1);
                    FyreSubtreeNode::fragment(id, child.children.clone())
                };
                head.lifecycle_templates
                    .push(FyreLifecycleTemplate { kind, presentation, root });
            }
            _ => {}
        }
    }
}

/// Parses a presence boolean VML attribute value (`""`, `"true"`, `"1"`, `"yes"`, `"on"` => `true`).
#[must_use]
pub fn parse_bool_attr(raw: &str) -> bool {
    !matches!(raw.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no" | "off")
}

/// Infers initial [`FyreControlState`] for standard form control element tags across Fyre dialects.
#[must_use]
pub fn infer_control_state(
    tag: &str,
    attributes: &BTreeMap<String, String>,
) -> Option<FyreControlState> {
    match tag {
        "TextField" | "SecureField" | "TextEditor" | "TextInput" | "Entry" | "PasswordEntry"
        | "SearchEntry" => {
            let val = attributes
                .get("value")
                .or_else(|| attributes.get("text"))
                .cloned()
                .unwrap_or_default();
            let sel_start = attributes
                .get("selectionStart")
                .or_else(|| attributes.get("selection-start"))
                .and_then(|v| v.trim().parse::<i32>().ok());
            let sel_end = attributes
                .get("selectionEnd")
                .or_else(|| attributes.get("selection-end"))
                .and_then(|v| v.trim().parse::<i32>().ok());
            Some(FyreControlState::text_with_selection(val, sel_start, sel_end))
        }
        "Checkbox" | "CheckButton" | "Toggle" | "Switch" | "Radio" | "DisclosureGroup"
        | "Expander" => {
            let checked = attributes
                .get("checked")
                .or_else(|| attributes.get("isOn"))
                .or_else(|| attributes.get("active"))
                .or_else(|| attributes.get("isExpanded"))
                .or_else(|| attributes.get("selected"))
                .or_else(|| attributes.get("aria-checked"))
                .or_else(|| attributes.get("aria-expanded"))
                .map(|v| parse_bool_attr(v))
                .unwrap_or(false);
            Some(FyreControlState::Checked(checked))
        }
        "Slider" | "Scale" | "SpinButton" | "Stepper" | "ProgressView" | "ProgressBar"
        | "Gauge" => {
            let value = attributes
                .get("value")
                .or_else(|| attributes.get("aria-valuenow"))
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite())
                .unwrap_or(0.0);
            let min = attributes
                .get("min")
                .or_else(|| attributes.get("aria-valuemin"))
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite());
            let max = attributes
                .get("max")
                .or_else(|| attributes.get("aria-valuemax"))
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite());
            let step = attributes
                .get("step")
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v > 0.0);
            Some(FyreControlState::number_with_bounds(value, min, max, step))
        }
        "Picker" | "PickList" | "DropDown" | "ComboRow" | "Select" | "TabView" => {
            let sel = attributes
                .get("selection")
                .or_else(|| attributes.get("selected"))
                .or_else(|| attributes.get("value"))
                .cloned()
                .unwrap_or_default();
            Some(FyreControlState::single_selection(sel))
        }
        "DatePicker" => {
            let val = attributes.get("value").cloned().unwrap_or_default();
            Some(FyreControlState::Date(val))
        }
        "ColorPicker" => {
            let val = attributes.get("value").cloned().unwrap_or_default();
            Some(FyreControlState::Color(val))
        }
        "List" | "UniformList" | "ListView" | "Table" => attributes
            .get("selection")
            .or_else(|| attributes.get("selected"))
            .map(|s| FyreControlState::single_selection(s.clone())),
        _ => None,
    }
}

/// Infers initial [`FyreInteractionStates`] from element attributes and inferred control state.
#[must_use]
pub fn infer_interaction_states(
    attributes: &BTreeMap<String, String>,
    control_state: Option<&FyreControlState>,
) -> FyreInteractionStates {
    let mut states = FyreInteractionStates::NONE;
    if let Some(disabled) = attributes.get("disabled")
        && parse_bool_attr(disabled)
    {
        states.insert(FyreInteractionStates::DISABLED);
    }
    if let Some(focused) = attributes.get("focused")
        && parse_bool_attr(focused)
    {
        states.insert(FyreInteractionStates::FOCUS);
    }
    if let Some(hover) = attributes.get("hover")
        && parse_bool_attr(hover)
    {
        states.insert(FyreInteractionStates::HOVER);
    }
    if let Some(active) = attributes.get("active")
        && parse_bool_attr(active)
    {
        states.insert(FyreInteractionStates::ACTIVE);
    }
    let is_checked = matches!(control_state, Some(FyreControlState::Checked(true)))
        || attributes
            .get("checked")
            .map(|v| parse_bool_attr(v))
            .unwrap_or(false)
        || attributes
            .get("isOn")
            .map(|v| parse_bool_attr(v))
            .unwrap_or(false);
    if is_checked {
        states.insert(FyreInteractionStates::CHECKED);
    }
    states
}
