//! Shared, hardened, zero-dependency Layer-1 Rust bridge crate (`fyre-bridge` `v0.3.0`)
//! implementing Fyre `client-spec` v1.2.0, VML 2.1.0, VSS 1.1.0, and `FYRE_WIRE_V1` (`0x46595201`)
//! backed by the shared Zig `crane-mock` `v0.3.0` static library.
//!
//! Designed to replace duplicated per-client `crates/fyre-bridge` copies across all Rust Fyre
//! clients (`fyre-ratatui`, `fyre-gtk`, `fyre-iced`, `fyre-gpui`) while strictly maintaining
//! **zero external runtime crate dependencies** (Rust `std` + vendored `libcrane_mock.a` only).
//!
//! ### Hardened Guarantees
//! - **Strict Unidirectional Data Flow:** `FyreInputEvent` supports wire tags `0..=6` ONLY; any
//!   tag `>= 7` is unconditionally rejected with [`WireError::InvalidTag`].
//! - **Zero-Unwind, Stacked-Borrows-Clean FFI:** Every `unsafe extern "C"` trampoline is wrapped
//!   in [`std::panic::catch_unwind`], `EventSink` is shared via `Arc::into_raw`/`Arc::from_raw`,
//!   and both [`CraneHostHandle`] and [`GeometrySnapshot`] use `RwLock` lifecycle quiescence.
//! - **Bounded Iterative `FYRE_WIRE_V1` Codec:** Explicit heap-stack traversal (verified at
//!   2,000+ depth), commit-wide [`DecodeBudget`], mandatory pre-allocation remaining-byte checks,
//!   strict UTF-8 validation on `str` fields, raw binary preservation on `font_bytes`, and exact
//!   EOF consumption verification.
//! - **Transactional [`NodeStore`]:** Non-zero commit sequencing with `u64::MAX -> 1` wraparound,
//!   atomic undo-log rollback, live-ID collision & cycle rejection, and unidirectional
//!   [`FyreTextDraftState`] reconciliation.
//! - **Origin-Keyed Lifecycle Templates & Security Utilities:** Strictly origin-partitioned
//!   Tier-1 & Tier-2 [`FyreLifecycleTemplateStore`] (32-origin LRU), per-context [`sanitize_url`],
//!   font extension allowlist, and debug-only [`devtools_guard`].

/// Shared dialect-agnostic VSS token sheet MIME media type (`SPEC.md` §2.1).
pub const VSS_GENERIC_MEDIA_TYPE: &str = "text/vss";

/// Returns the canonical primary VML 2.1 MIME media type for `dialect` (`text/<dialect>+vml`).
#[must_use]
pub fn vml_media_type(dialect: &str) -> String {
    format!("text/{}+vml", dialect.trim().to_ascii_lowercase())
}

/// Returns the canonical primary VSS 1.1 MIME media type for `dialect` (`text/<dialect>+vss`).
#[must_use]
pub fn vss_media_type(dialect: &str) -> String {
    format!("text/{}+vss", dialect.trim().to_ascii_lowercase())
}

pub mod capability;
pub(crate) mod ffi;
pub mod geometry;
pub mod json;
pub mod mock_host;
pub mod profile;
pub mod security;
pub mod sha256;
pub mod store;
pub mod types;
pub mod vml_parser;
pub mod vss;
pub mod wire;

/// Returns the version string reported by the linked shared Zig `crane-mock` static library.
#[must_use]
pub fn crane_mock_version() -> &'static str {
    ffi::mock_version()
}

/// Converts a `FYRE_WIRE_V1` buffer of kind `wire_kind` into canonical JSON via `crane_wire_to_json`.
pub fn wire_to_json(wire_kind: u32, wire: &[u8]) -> Result<String, std::ffi::c_int> {
    ffi::wire_to_json(wire_kind, wire)
}

/// `crane_mock_status` FFI status codes (`include/crane_mock.h`).
pub mod status {
    pub use crate::ffi::{
        CRANE_MOCK_ERR_INTERNAL, CRANE_MOCK_ERR_INVALID_ARGUMENT,
        CRANE_MOCK_ERR_NAVIGATION_FAILED, CRANE_MOCK_ERR_NO_SUCH_TAB,
        CRANE_MOCK_ERR_OUT_OF_MEMORY, CRANE_MOCK_ERR_PARSE_FAILED, CRANE_MOCK_ERR_SHUTDOWN,
        CRANE_MOCK_OK,
    };
}

/// `CRANE_WIRE_KIND_*` constants for [`wire_to_json`].
pub mod wire_kind {
    pub use crate::ffi::{
        CRANE_WIRE_KIND_CLIENT_PROFILE, CRANE_WIRE_KIND_DIALECT_MANIFEST,
        CRANE_WIRE_KIND_INPUT_EVENT, CRANE_WIRE_KIND_NAVIGATION_EVENT,
        CRANE_WIRE_KIND_RENDER_COMMIT, CRANE_WIRE_KIND_SUBTREE_NODE,
    };
}

pub use capability::{FyreCapabilityProvider, FyreCapabilityRegistry, capability_ids};
pub use ffi::{
    CRANE_MOCK_ABI_VERSION, CRANE_MOCK_ERR_INTERNAL, CRANE_MOCK_ERR_INVALID_ARGUMENT,
    CRANE_MOCK_ERR_NAVIGATION_FAILED, CRANE_MOCK_ERR_NO_SUCH_TAB, CRANE_MOCK_ERR_OUT_OF_MEMORY,
    CRANE_MOCK_ERR_PARSE_FAILED, CRANE_MOCK_ERR_SHUTDOWN, CRANE_MOCK_OK, CRANE_MOCK_WIRE_MAGIC,
    CRANE_MOCK_WIRE_VERSION,
};
pub use geometry::{
    CssEnv, FyreCssEnv, FyreRect, FyreScrollMetrics, FyreViewportMetrics, GeometrySnapshot,
};
pub use json::{JsonValue, map_to_json, write_json_string};
pub use mock_host::{
    CapabilityHookFn, CraneHostHandle, DialogHookFn, FyreHost, FyreHostEvent, FyreRouteResponse,
    InputHookFn, LocalVmlMockHost, MAX_HISTORY_DELTA, NativeFunctionHookFn, ProfileHookFn,
    ProgrammaticMockHost,
};
pub use profile::{
    FyreClientProfile, FyreColorDepth, FyreColorScheme, FyreCompositor, FyreContrast,
    FyreGpuBackend, FyreInputModality, FyreLayoutDirection, FyreTarget, is_valid_dialect_token,
    parse_accept_header, parse_colorfgbg, parse_osc11_rgb_response, resolve_color_scheme_with_osc11,
};
#[cfg(debug_assertions)]
pub use security::devtools_guard;
pub use security::{
    ALLOWED_FONT_EXTENSIONS, FontContainerKind, FyreDeepLinkConfiguration, FyreDeepLinkRouter,
    FyreRestorableSessionState, MAX_RESTORABLE_SESSION_BYTES, RESTORABLE_SESSION_SCHEMA_VERSION,
    UrlContext, UrlSanitizeError, detect_font_container, is_allowed_font_extension,
    sanitize_font_extension, sanitize_url,
};
pub use sha256::{sha256, sha256_bytes, sha256_hex};
pub use store::{
    CommitDelta, CommitOutcome, CommitRejectReason, DraftReconcileAction, FyreNode, FyreNodeStore,
    FyreTextDraftState, NodeStore, ScrollCommand, SequenceCheck, classify_commit_sequence,
    next_commit_sequence, utf8_byte_offset_to_utf16, utf16_offset_to_utf8_byte,
};
pub use types::{
    DiagnosticObserver, FontFacePayload, FyreConnectionState, FyreConsoleLevel, FyreConsoleMessage,
    FyreControlState, FyreControlStateSchema, FyreDevToolsInfo, FyreDevToolsOptions,
    FyreDiagnostic, FyreDiagnosticCategory, FyreDiagnosticLog, FyreDiagnosticObserver,
    FyreDiagnosticSeverity, FyreDialectManifest, FyreDialogKind, FyreDialogRequest,
    FyreDialogResponse, FyreElementDefinitionSpec, FyreFontDisplay, FyreFontFacePayload,
    FyreFontStyle, FyreImePhase, FyreInputEvent, FyreInteractionStates, FyreLifecyclePresentation,
    FyreLifecycleTemplate, FyreLifecycleTemplateKind, FyreLifecycleTemplateStore,
    FyreLifecycleTemplateTier, FyreMemoryPressureLevel, FyreNavigationEvent, FyreNavigationFailure,
    FyreNavigationKind, FyreNodeId, FyreNodeKind, FyrePresentationHint, FyreReachabilityState,
    FyreScrollAnchor, FyreSubtreeNode, FyreTabId, FyreUserPreferences,
    LIFECYCLE_CACHE_SCHEMA_VERSION, LifecycleTemplateStore, MAX_DIAGNOSTIC_DEDUPE_KEYS,
    MAX_LIFECYCLE_CACHE_BYTES_PER_ORIGIN, MAX_LIFECYCLE_CACHED_ORIGINS, RESERVED_ENVELOPE_TAGS,
    RenderCommit, RenderOp, canonical_origin, diag_codes, is_reserved_envelope_tag, key_modifiers,
    validate_custom_event_json, validate_dialect_tag_name,
};
pub use vml_parser::{
    LocalVmlParser, MAX_VML_NESTING_DEPTH, ParsedVmlDocument, VmlHeadMetadata,
    VmlInlineStyleSheet, VmlMetaTag, VmlParseError, VmlStylesheetLink, infer_control_state,
    infer_interaction_states, parse_bool_attr,
};
pub use vss::{
    FyreDialectCapabilities, LocalVssEngine, LocalVssParser, MAX_IMPORT_DEPTH, MAX_NESTING_DEPTH,
    MAX_STYLESHEET_BYTES, MAX_VAR_EXPANDED_BYTES, MAX_VAR_EXPANSION_DEPTH, SignatureProbe,
    VssCompiledStylesheetSet, VssCustomProperty, VssImportLoader, VssInlineStyle, VssInternedDiff,
    VssLoadedStylesheet, VssParsedStylesheet, VssResolutionResult, VssRuleStatement,
    VssStylesheetSource,
};
pub use wire::{
    DecodeBudget, MAX_COMMIT_OPS, MAX_FRAME_BYTES, MAX_LIST_ITEMS, MAX_STRING_BYTES,
    MAX_TREE_NODES, WIRE_MAGIC, WireClientProfile, WireControlState, WireDialectCapabilities,
    WireDialogRequest, WireDialogResponse, WireError, WireHostSummary, WireInputEvent,
    WireNavigationEvent, WireNavigationFailure, WireNodeKind, WireReader, WireRecordedNavAction,
    WireRenderCommit, WireRenderOp, WireSubtreeNode, WireTabHistory, WireVmlEnvelopeResult,
    WireVssDiagnostic, WireVssInlineStyle, WireVssParsedSummary, WireVssResolveRequest,
    WireVssResolveResult, WireVssStatement, WireVssStylesheetSource, WireWriter,
    decode_client_profile, decode_css_env, decode_dialect_manifest, decode_font_face,
    decode_input_event, decode_input_event_bundle, decode_render_commit,
    decode_render_commit_with_budget, decode_subtree_node, decode_wire_input_event,
    decode_wire_render_commit, encode_client_profile, encode_css_env, encode_dialect_manifest,
    encode_font_face, encode_input_event, encode_ops_list, encode_render_commit,
    encode_subtree_node, encode_subtree_node_checked, prefs_from_profile,
};
