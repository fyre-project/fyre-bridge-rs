//! Dialect-agnostic VSS 1.1 Core (`text/<dialect>+vss` & `text/vss`) parser, cascade engine,
//! and interned style differ delegating to `crane-mock` `v0.3.0`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, RwLock};

use crate::VSS_GENERIC_MEDIA_TYPE;
use crate::ffi;
use crate::profile::{FyreClientProfile, FyreContrast};
use crate::types::{
    FyreDiagnostic, FyreFontFacePayload, FyreNodeId, FyreNodeKind, FyreSubtreeNode, RenderOp,
};
use crate::wire::{
    WireClientProfile, WireDialectCapabilities, WireReader, WireSubtreeNode, WireVssDiagnostic,
    WireVssResolveRequest, WireVssStatement, WireVssStylesheetSource, WireWriter,
};

/// Maximum UTF-8 byte length permitted for a single VSS stylesheet.
pub const MAX_STYLESHEET_BYTES: usize = 512_000;
/// Maximum CSS nesting / at-rule depth.
pub const MAX_NESTING_DEPTH: usize = 64;
/// Maximum recursive `@import` chain depth.
pub const MAX_IMPORT_DEPTH: usize = 8;
/// Maximum recursive `var()` / `attr()` substitution depth.
pub const MAX_VAR_EXPANSION_DEPTH: usize = 32;
/// Maximum expanded UTF-8 byte length for a single resolved modifier statement.
pub const MAX_VAR_EXPANDED_BYTES: usize = 4_096;

/// Lock-free `@supports (<modifier-call>)` signature probe callback (`SPEC.md` §6.4).
pub type SignatureProbe = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Callback loader type used by [`LocalVssEngine::compile`] to resolve `@import` URLs.
pub type VssImportLoader<'a> = dyn Fn(&str) -> Option<VssLoadedStylesheet> + 'a;

/// Capability manifest describing the VML elements, modifiers, and features supported
/// by the active renderer, used to evaluate `@supports (...)` queries with memoization.
#[derive(Clone)]
pub struct FyreDialectCapabilities {
    pub dialect: String,
    pub supported_elements: HashSet<String>,
    pub supported_modifiers: HashSet<String>,
    pub supported_features: HashSet<String>,
    signature_probe: Option<SignatureProbe>,
    supports_cache: Arc<RwLock<HashMap<String, bool>>>,
}

impl std::fmt::Debug for FyreDialectCapabilities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FyreDialectCapabilities")
            .field("dialect", &self.dialect)
            .field("supported_elements", &self.supported_elements.len())
            .field("supported_modifiers", &self.supported_modifiers.len())
            .field("supported_features", &self.supported_features.len())
            .finish()
    }
}

impl Default for FyreDialectCapabilities {
    fn default() -> Self {
        Self::empty("fyre")
    }
}

impl FyreDialectCapabilities {
    #[must_use]
    pub fn empty(dialect: impl Into<String>) -> Self {
        Self {
            dialect: dialect.into().trim().to_ascii_lowercase(),
            supported_elements: HashSet::new(),
            supported_modifiers: HashSet::new(),
            supported_features: HashSet::new(),
            signature_probe: None,
            supports_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn new(
        dialect: impl Into<String>,
        elements: impl IntoIterator<Item = impl Into<String>>,
        modifiers: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            dialect: dialect.into().trim().to_ascii_lowercase(),
            supported_elements: elements.into_iter().map(Into::into).collect(),
            supported_modifiers: modifiers.into_iter().map(Into::into).collect(),
            supported_features: HashSet::new(),
            signature_probe: None,
            supports_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn with_element(mut self, tag: impl Into<String>) -> Self {
        self.supported_elements.insert(tag.into());
        self.clear_cache();
        self
    }

    #[must_use]
    pub fn with_modifier(mut self, modifier: impl Into<String>) -> Self {
        self.supported_modifiers.insert(modifier.into());
        self.clear_cache();
        self
    }

    #[must_use]
    pub fn with_feature(mut self, feature: impl Into<String>) -> Self {
        self.supported_features.insert(feature.into());
        self.clear_cache();
        self
    }

    #[must_use]
    pub fn with_signature_probe(
        mut self,
        probe: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.signature_probe = Some(Arc::new(probe));
        self.clear_cache();
        self
    }

    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.supports_cache.write() {
            guard.clear();
        }
    }

    #[must_use]
    pub fn cached_probe_count(&self) -> usize {
        self.supports_cache.read().map(|g| g.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn probe_signature_memoized(&self, stmt: &str) -> bool {
        self.memoize(&format!("sig:{stmt}"), || {
            if let Some(ref probe) = self.signature_probe {
                probe(stmt)
            } else {
                let trimmed = stmt.trim().trim_start_matches('.');
                let base = trimmed.split('(').next().unwrap_or(trimmed).trim();
                self.supported_modifiers.contains(base) || self.supported_features.contains(base)
            }
        })
    }

    #[must_use]
    pub fn has_signature_probe(&self) -> bool {
        self.signature_probe.is_some()
    }

    pub(crate) fn to_wire(&self) -> WireDialectCapabilities {
        let mut supported_elements: Vec<String> = self.supported_elements.iter().cloned().collect();
        supported_elements.sort();
        let mut supported_modifiers: Vec<String> = self
            .supported_modifiers
            .iter()
            .chain(self.supported_features.iter())
            .cloned()
            .collect();
        supported_modifiers.sort();
        supported_modifiers.dedup();
        WireDialectCapabilities {
            dialect: self.dialect.clone(),
            supported_elements,
            supported_modifiers,
            has_signature_probe: self.signature_probe.is_some(),
        }
    }

    pub(crate) fn memoized_probe_arc(&self) -> Option<SignatureProbe> {
        let probe = self.signature_probe.as_ref()?.clone();
        let cache = Arc::clone(&self.supports_cache);
        Some(Arc::new(move |stmt: &str| {
            let key = format!("sig:{stmt}");
            if let Ok(guard) = cache.read()
                && let Some(&cached) = guard.get(&key)
            {
                return cached;
            }
            let val = probe(stmt);
            if let Ok(mut guard) = cache.write() {
                guard.insert(key, val);
            }
            val
        }))
    }

    fn memoize(&self, key: &str, compute: impl FnOnce() -> bool) -> bool {
        if let Ok(guard) = self.supports_cache.read()
            && let Some(&cached) = guard.get(key)
        {
            return cached;
        }
        let value = compute();
        if let Ok(mut guard) = self.supports_cache.write() {
            guard.insert(key.to_owned(), value);
        }
        value
    }
}

/// A custom property declaration (`--token: value;`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VssCustomProperty {
    pub name: String,
    pub value: String,
}

/// Ordered statement inside a VSS rule or inline `style="..."` attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VssRuleStatement {
    Reset,
    Modifier(String),
}

/// Output of [`LocalVssParser::parse_stylesheet`].
#[derive(Debug, Clone, Default)]
pub struct VssParsedStylesheet {
    pub total_rules: u32,
    pub font_faces: Vec<FyreFontFacePayload>,
    pub diagnostics: Vec<FyreDiagnostic>,
}

/// Output of [`LocalVssParser::parse_inline_style`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VssInlineStyle {
    pub custom_properties: Vec<VssCustomProperty>,
    pub statements: Vec<VssRuleStatement>,
    pub diagnostics: Vec<FyreDiagnostic>,
}

/// Source stylesheet passed into [`LocalVssEngine::compile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VssStylesheetSource {
    pub css: String,
    pub url: Option<String>,
    pub content_type: Option<String>,
}

impl VssStylesheetSource {
    #[must_use]
    pub fn new(css: impl Into<String>) -> Self {
        Self { css: css.into(), url: None, content_type: None }
    }

    #[must_use]
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    #[must_use]
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }
}

/// Result returned by an external `@import` loader callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VssLoadedStylesheet {
    pub css: String,
    pub content_type: Option<String>,
}

/// Immutable compiled stylesheet bundle backed by `crane-mock`.
#[derive(Debug, Clone, Default)]
pub struct VssCompiledStylesheetSet {
    pub active_dialect: String,
    pub total_rules: usize,
    pub font_faces: Vec<FyreFontFacePayload>,
    pub diagnostics: Vec<FyreDiagnostic>,
    wire_sources: Vec<WireVssStylesheetSource>,
    wire_registry: BTreeMap<String, WireVssStylesheetSource>,
}

/// Output of a full VSS resolution pass over a DOM subtree.
#[derive(Debug, Clone, Default)]
pub struct VssResolutionResult {
    pub resolved_by_node: BTreeMap<FyreNodeId, Vec<String>>,
    pub font_faces: Vec<FyreFontFacePayload>,
    pub diagnostics: Vec<FyreDiagnostic>,
}

/// Minimal interned diff output ready to include in an atomic [`crate::types::RenderCommit`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VssInternedDiff {
    pub style_table: Vec<String>,
    pub ops: Vec<RenderOp>,
}

impl VssInternedDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// VSS 1.1 Core stylesheet & inline style parser backed by `crane-mock` `v0.3.0`.
pub struct LocalVssParser;

impl LocalVssParser {
    #[must_use]
    pub fn strip_comments(src: &str) -> String {
        ffi::vss_strip_comments(src).unwrap_or_else(|_| src.to_owned())
    }

    #[must_use]
    pub fn resolve_url(raw_url: &str, base_url: &str, allow_data: bool) -> Option<String> {
        ffi::vss_resolve_url_ex(raw_url, base_url, allow_data)
    }

    #[must_use]
    pub fn parse_stylesheet(src: &str) -> VssParsedStylesheet {
        let Ok(bytes) = ffi::vss_parse(src, "") else {
            return VssParsedStylesheet::default();
        };
        let Ok(summary) = WireReader::new(bytes.as_slice()).read_vss_parsed_summary() else {
            return VssParsedStylesheet::default();
        };
        VssParsedStylesheet {
            total_rules: summary.total_rules,
            font_faces: summary.font_faces,
            diagnostics: summary.diagnostics.iter().map(map_wire_diagnostic).collect(),
        }
    }

    #[must_use]
    pub fn parse_inline_style(raw: &str) -> VssInlineStyle {
        let Ok(bytes) = ffi::vss_parse_inline_style(raw) else {
            return VssInlineStyle::default();
        };
        let Ok(wire) = WireReader::new(bytes.as_slice()).read_vss_inline_style() else {
            return VssInlineStyle::default();
        };
        VssInlineStyle {
            custom_properties: wire
                .custom_properties
                .into_iter()
                .map(|(name, value)| VssCustomProperty { name, value })
                .collect(),
            statements: wire
                .statements
                .into_iter()
                .map(|st| match st {
                    WireVssStatement::Reset => VssRuleStatement::Reset,
                    WireVssStatement::Modifier(m) => VssRuleStatement::Modifier(m),
                })
                .collect(),
            diagnostics: wire.diagnostics.iter().map(map_wire_diagnostic).collect(),
        }
    }
}

/// Framework-agnostic VSS 1.1 Core compiler, cascade evaluator, and style differ backed by `crane-mock`.
pub struct LocalVssEngine;

impl LocalVssEngine {
    #[must_use]
    pub fn is_content_type_compatible(content_type: Option<&str>, active_dialect: &str) -> bool {
        let Some(raw) = content_type else { return true };
        let media = raw.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if media.is_empty() || media == VSS_GENERIC_MEDIA_TYPE || media == "text/css" {
            return true;
        }
        let d = active_dialect.trim().to_ascii_lowercase();
        media == format!("text/{d}+vss") || media == format!("application/{d}+vss")
    }

    #[must_use]
    pub fn compile(
        sources: &[VssStylesheetSource],
        active_dialect: &str,
        loader: Option<&VssImportLoader<'_>>,
    ) -> VssCompiledStylesheetSet {
        let dialect = active_dialect.trim().to_ascii_lowercase();
        let mut diagnostics = Vec::new();
        let mut font_faces = Vec::new();
        let mut wire_sources = Vec::new();
        let mut wire_registry: BTreeMap<String, WireVssStylesheetSource> = BTreeMap::new();
        let mut total_rules = 0usize;

        for source in sources {
            if !Self::is_content_type_compatible(source.content_type.as_deref(), &dialect) {
                diagnostics.push(FyreDiagnostic::info(
                    "vss.dialect-mismatch",
                    format!(
                        "Skipping stylesheet '{}' with foreign dialect Content-Type '{}'.",
                        source.url.as_deref().unwrap_or("<inline>"),
                        source.content_type.as_deref().unwrap_or("")
                    ),
                ));
                continue;
            }
            let base_url = source.url.as_deref().unwrap_or("");
            let mut active_imports = HashSet::new();
            if !base_url.is_empty() {
                let key = ffi::vss_resolve_url_ex(base_url, "", false)
                    .unwrap_or_else(|| base_url.to_owned());
                active_imports.insert(key);
            }
            inspect_and_collect_imports(
                &source.css,
                base_url,
                &dialect,
                loader,
                0,
                &mut active_imports,
                &mut wire_registry,
                &mut total_rules,
                &mut font_faces,
                &mut diagnostics,
            );
            wire_sources.push(WireVssStylesheetSource {
                url: base_url.to_owned(),
                content_type: source.content_type.clone(),
                body: source.css.clone(),
            });
        }

        VssCompiledStylesheetSet {
            active_dialect: dialect,
            total_rules,
            font_faces,
            diagnostics,
            wire_sources,
            wire_registry,
        }
    }

    #[must_use]
    pub fn resolve(
        tree: &FyreSubtreeNode,
        stylesheets: &VssCompiledStylesheetSet,
        profile: &FyreClientProfile,
        capabilities: &FyreDialectCapabilities,
    ) -> VssResolutionResult {
        let wire_root = WireSubtreeNode::from_fyre(tree);
        let mut wire_caps = capabilities.to_wire();
        if !stylesheets.active_dialect.is_empty() {
            wire_caps.dialect.clone_from(&stylesheets.active_dialect);
        }

        let req = WireVssResolveRequest {
            root: wire_root,
            stylesheets: stylesheets.wire_sources.clone(),
            registry: stylesheets
                .wire_registry
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            inline_blocks: Vec::new(),
            viewport_width: f64::from(profile.width),
            viewport_height: f64::from(profile.height),
            scale_factor: profile.scale,
            color_scheme: profile.color_scheme,
            reduced_motion: profile.reduced_motion,
            high_contrast: profile.contrast == FyreContrast::Increased,
            profile: Some(WireClientProfile::from_fyre(profile)),
            capabilities: wire_caps,
        };
        let mut writer = WireWriter::new();
        writer.write_vss_resolve_request(&req);
        let req_bytes = writer.into_bytes();

        let probe_closure = |stmt: &str| capabilities.probe_signature_memoized(stmt);
        let probe_opt: Option<&dyn Fn(&str) -> bool> =
            capabilities.has_signature_probe().then_some(&probe_closure);

        let mut resolved_by_node = BTreeMap::new();
        populate_renderable_element_keys(tree, &mut resolved_by_node);

        let Ok(out_bytes) = ffi::vss_resolve(&req_bytes, probe_opt) else {
            return VssResolutionResult {
                resolved_by_node,
                font_faces: Vec::new(),
                diagnostics: Vec::new(),
            };
        };
        let Ok(wire_res) = WireReader::new(out_bytes.as_slice()).read_vss_resolve_result() else {
            return VssResolutionResult {
                resolved_by_node,
                font_faces: Vec::new(),
                diagnostics: Vec::new(),
            };
        };
        for (raw_id, indices) in &wire_res.node_style_indices {
            let stmts = indices
                .iter()
                .filter_map(|&idx| wire_res.style_table.get(idx as usize).cloned())
                .collect();
            resolved_by_node.insert(FyreNodeId(*raw_id), stmts);
        }
        VssResolutionResult {
            resolved_by_node,
            font_faces: wire_res.font_faces,
            diagnostics: wire_res.diagnostics.iter().map(map_wire_diagnostic).collect(),
        }
    }

    #[must_use]
    pub fn apply_and_diff(
        root: &mut FyreSubtreeNode,
        previous_styles: &BTreeMap<FyreNodeId, Vec<String>>,
        resolution: &VssResolutionResult,
    ) -> VssInternedDiff {
        apply_resolved_to_tree(root, &resolution.resolved_by_node);
        let mut style_table: Vec<String> = Vec::new();
        let mut intern_map: HashMap<String, usize> = HashMap::new();
        let mut ops: Vec<RenderOp> = Vec::new();

        for (&node_id, next_stmts) in &resolution.resolved_by_node {
            let prev = previous_styles.get(&node_id).map(Vec::as_slice).unwrap_or(&[]);
            if prev == next_stmts.as_slice() {
                continue;
            }
            if next_stmts.is_empty() {
                ops.push(RenderOp::ClearStyles { node_id });
            } else {
                let style_indices = next_stmts
                    .iter()
                    .map(|stmt| {
                        if let Some(&idx) = intern_map.get(stmt) {
                            idx
                        } else {
                            let idx = style_table.len();
                            style_table.push(stmt.clone());
                            intern_map.insert(stmt.clone(), idx);
                            idx
                        }
                    })
                    .collect();
                ops.push(RenderOp::SetInternedStyles { node_id, style_indices });
            }
        }
        for (&node_id, prev_stmts) in previous_styles {
            if !prev_stmts.is_empty() && !resolution.resolved_by_node.contains_key(&node_id) {
                ops.push(RenderOp::ClearStyles { node_id });
            }
        }
        VssInternedDiff { style_table, ops }
    }
}

fn populate_renderable_element_keys(
    root: &FyreSubtreeNode,
    out: &mut BTreeMap<FyreNodeId, Vec<String>>,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind == FyreNodeKind::Element
            && !matches!(
                node.tag.as_str(),
                "head" | "title" | "link" | "style" | "meta" | "script" | "template"
            )
        {
            out.entry(node.id).or_default();
        }
        for child in node.children.iter().rev() {
            stack.push(child);
        }
    }
}

fn apply_resolved_to_tree(
    root: &mut FyreSubtreeNode,
    resolved: &BTreeMap<FyreNodeId, Vec<String>>,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if let Some(stmts) = resolved.get(&node.id) {
            node.resolved_styles.clone_from(stmts);
        }
        for child in &mut node.children {
            stack.push(child);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_and_collect_imports(
    css: &str,
    base_url: &str,
    active_dialect: &str,
    loader: Option<&VssImportLoader<'_>>,
    depth: usize,
    active_imports: &mut HashSet<String>,
    wire_registry: &mut BTreeMap<String, WireVssStylesheetSource>,
    total_rules: &mut usize,
    font_faces: &mut Vec<FyreFontFacePayload>,
    diagnostics: &mut Vec<FyreDiagnostic>,
) {
    if let Ok(bytes) = ffi::vss_parse(css, base_url)
        && let Ok(summary) = WireReader::new(bytes.as_slice()).read_vss_parsed_summary()
    {
        *total_rules += summary.total_rules as usize;
        font_faces.extend(summary.font_faces);
        for d in &summary.diagnostics {
            if !d.message.contains("@import with invalid URL") {
                diagnostics.push(map_wire_diagnostic(d));
            }
        }
    }

    let stripped = LocalVssParser::strip_comments(css);
    for raw_url in extract_leading_import_urls(&stripped) {
        let Some(resolved_url) = ffi::vss_resolve_url_ex(&raw_url, base_url, false) else {
            diagnostics.push(FyreDiagnostic::warning(
                "vss.blocked-import-scheme",
                format!("Blocked disallowed or invalid @import URL '{raw_url}'."),
            ));
            continue;
        };
        if depth + 1 > MAX_IMPORT_DEPTH {
            diagnostics.push(FyreDiagnostic::warning(
                "vss.import-depth-exceeded",
                format!(
                    "Exceeded maximum @import depth ({MAX_IMPORT_DEPTH}) importing '{resolved_url}'."
                ),
            ));
            continue;
        }
        if !active_imports.insert(resolved_url.clone()) {
            diagnostics.push(FyreDiagnostic::warning(
                "vss.import-cycle",
                format!("Detected cyclic @import referencing '{resolved_url}'."),
            ));
            continue;
        }
        if let Some(loader_fn) = loader
            && let Some(loaded) = loader_fn(&resolved_url)
        {
            if !LocalVssEngine::is_content_type_compatible(
                loaded.content_type.as_deref(),
                active_dialect,
            ) {
                diagnostics.push(FyreDiagnostic::info(
                    "vss.dialect-mismatch",
                    format!(
                        "Skipping imported stylesheet '{resolved_url}' with foreign dialect Content-Type '{}'.",
                        loaded.content_type.as_deref().unwrap_or("")
                    ),
                ));
            } else {
                wire_registry.insert(
                    resolved_url.clone(),
                    WireVssStylesheetSource {
                        url: resolved_url.clone(),
                        content_type: loaded.content_type.clone(),
                        body: loaded.css.clone(),
                    },
                );
                inspect_and_collect_imports(
                    &loaded.css,
                    &resolved_url,
                    active_dialect,
                    loader,
                    depth + 1,
                    active_imports,
                    wire_registry,
                    total_rules,
                    font_faces,
                    diagnostics,
                );
            }
        }
        active_imports.remove(&resolved_url);
    }
}

fn extract_leading_import_urls(stripped_css: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let bytes = stripped_css.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'@' {
            break;
        }
        let start = i;
        let mut end = len;
        let mut is_block = false;
        while i < len {
            let b = bytes[i];
            if b == b'"' || b == b'\'' {
                i = skip_quoted(bytes, i);
                continue;
            }
            if b == b';' {
                end = i;
                i += 1;
                break;
            }
            if b == b'{' {
                is_block = true;
                break;
            }
            i += 1;
        }
        if is_block {
            break;
        }
        let stmt = stripped_css[start..end].trim();
        if stmt.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("@import")) {
            if let Some(url) = extract_import_target(stmt[7..].trim()) {
                urls.push(url);
            }
        } else if !stmt.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("@layer"))
            && !stmt.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("@charset"))
        {
            break;
        }
    }
    urls
}

fn extract_import_target(rest: &str) -> Option<String> {
    let bytes = rest.as_bytes();
    if bytes.first().is_some_and(|&b| b == b'"' || b == b'\'') {
        let end = skip_quoted(bytes, 0);
        return (end >= 2).then(|| unquote_css_string(&rest[..end]));
    }
    if bytes.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(b"url("))
        && let Some(close) = find_matching_paren(bytes, 3)
    {
        return Some(unquote_css_string(rest[4..close].trim()));
    }
    None
}

fn skip_quoted(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn find_matching_paren(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_quoted(bytes, i);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn unquote_css_string(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        let mut out = String::with_capacity(raw.len() - 2);
        let mut chars = raw[1..raw.len() - 1].chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        raw.to_owned()
    }
}

pub(crate) fn map_wire_diagnostic(d: &WireVssDiagnostic) -> FyreDiagnostic {
    let msg = &d.message;
    if msg.contains("foreign dialect") {
        return FyreDiagnostic::info("vss.dialect-mismatch", msg.clone());
    }
    let code = if msg.contains("maximum size limit") {
        "vss.stylesheet-too-large"
    } else if msg.contains("nesting depth") {
        "vss.max-nesting-depth"
    } else if msg.contains("@import cycle") || msg.contains("cyclic @import") {
        "vss.import-cycle"
    } else if msg.contains("maximum @import depth") {
        "vss.import-depth-exceeded"
    } else if msg.contains("@import with invalid URL") {
        "vss.blocked-import-scheme"
    } else if msg.contains("var()") {
        "vss.var-expansion-limit"
    } else {
        "vss.parse-warning"
    };
    match d.severity {
        0 => FyreDiagnostic::info(code, msg.clone()),
        2 => FyreDiagnostic::error(code, msg.clone()),
        _ => FyreDiagnostic::warning(code, msg.clone()),
    }
}
