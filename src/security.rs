//! Security utilities enforced across all Fyre clients (`SPEC.md` §4.4, §5.3, §10.1, §11.3):
//!
//! - Per-context URL allowlist & injection sanitizer ([`sanitize_url`], [`UrlContext`])
//! - Font file extension allowlist & SFNT/WOFF magic-byte detection
//! - Deep-link router & bounded 64 KiB restorable session state
//! - Debug-only hardened DevTools/MCP guard (`#[cfg(debug_assertions)] pub mod devtools_guard`)

use std::collections::BTreeMap;
use std::fmt;

use crate::json::JsonValue;
use crate::types::{FyreDiagnostic, diag_codes};

/// Hard cap for serialized [`FyreRestorableSessionState`] (64 KiB per `SPEC.md` §4.4).
pub const MAX_RESTORABLE_SESSION_BYTES: usize = 64 * 1024;
/// On-disk JSON schema version for [`FyreRestorableSessionState`].
pub const RESTORABLE_SESSION_SCHEMA_VERSION: u32 = 1;

/// Canonical allowlisted font filename extensions (`fyre-tck/fixtures/security/url_and_injection.json`).
pub const ALLOWED_FONT_EXTENSIONS: [&str; 4] = ["ttf", "otf", "woff2", "ttc"];

/// Usage context governing per-context URL scheme and path policies (`SPEC.md` §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UrlContext {
    /// Tab navigation (`http`, `https`, `fyre`, relative `/path`).
    Navigation,
    /// `<Link>` element destination (`http`, `https`, `mailto`, `tel`, relative `/path`).
    Link,
    /// `<ShareLink>` / `fyre.share` URL (`http`, `https` ONLY).
    Share,
    /// `<AsyncImage>` / `FyreImageLoader` (`http`, `https`, relative `/path`, safe raster `data:image/*`).
    Image,
    /// `<FontFace>` / `@font-face` / `FyreFontRegistry` (`http`, `https`, relative `/path`, safe `data:font/*`).
    Font,
    /// Incoming OS Universal Link / App Link / custom scheme (`http`, `https`, `fyre` — no userinfo, no relative).
    DeepLink,
}

impl UrlContext {
    /// Parses a TCK fixture context token (`"navigation"`, `"link"`, `"share"`, `"image"`, `"font"`, `"deep_link"`).
    #[must_use]
    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "navigation" => Some(Self::Navigation),
            "link" => Some(Self::Link),
            "share" => Some(Self::Share),
            "image" => Some(Self::Image),
            "font" => Some(Self::Font),
            "deep_link" | "deeplink" | "deep-link" => Some(Self::DeepLink),
            _ => None,
        }
    }
}

/// Reason a URL was rejected by [`sanitize_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlSanitizeError {
    Empty,
    ControlCharacter,
    PercentEncodedControlOrBackslash,
    BackslashNotAllowed,
    ProtocolRelativeNotAllowed,
    MalformedScheme,
    DisallowedScheme(String),
    DisallowedDataMime(String),
    PathTraversal,
    MissingAuthority,
    UserinfoNotAllowed,
    RelativeNotAllowedInContext,
}

impl fmt::Display for UrlSanitizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "URL is empty"),
            Self::ControlCharacter => write!(f, "URL contains forbidden ASCII control or NUL byte"),
            Self::PercentEncodedControlOrBackslash => {
                write!(f, "URL contains forbidden percent-encoded control byte, NUL, or backslash")
            }
            Self::BackslashNotAllowed => write!(f, "URL contains forbidden backslash"),
            Self::ProtocolRelativeNotAllowed => {
                write!(f, "protocol-relative URL ('//...') is forbidden")
            }
            Self::MalformedScheme => write!(f, "URL scheme is malformed or missing"),
            Self::DisallowedScheme(s) => write!(f, "URL scheme '{s}:' is disallowed in this context"),
            Self::DisallowedDataMime(m) => {
                write!(f, "data: URL media type '{m}' is disallowed in this context")
            }
            Self::PathTraversal => write!(f, "URL contains forbidden dot-segment path traversal"),
            Self::MissingAuthority => write!(f, "URL is missing a host/authority component"),
            Self::UserinfoNotAllowed => write!(f, "URL userinfo ('user:pass@') is forbidden"),
            Self::RelativeNotAllowedInContext => {
                write!(f, "relative URL path is disallowed in this context")
            }
        }
    }
}

impl std::error::Error for UrlSanitizeError {}

impl UrlSanitizeError {
    /// Converts this rejection into a structured `FYRE-ATTR-001` diagnostic.
    #[must_use]
    pub fn to_diagnostic(&self, raw_url: &str) -> FyreDiagnostic {
        FyreDiagnostic::warning(
            diag_codes::ATTR_SANITIZED,
            format!("Rejected unsafe URL '{raw_url}': {self}"),
        )
    }
}

/// Validates and sanitizes `raw_url` for the specified [`UrlContext`] per `SPEC.md` §5.3 & §4.4.
///
/// Unconditionally rejects control/NUL bytes, percent-encoded CRLF/NUL/backslash, backslashes,
/// protocol-relative URLs (`//...`), dot-segment traversal (`..`, `%2e%2e`), `javascript:`,
/// `vbscript:`, `file:`, `intent:`, `content:`, `data:text/html`, `data:image/svg+xml`, and
/// userinfo credentials (`user:pass@`).
pub fn sanitize_url(raw_url: &str, context: UrlContext) -> Result<String, UrlSanitizeError> {
    // Reject any raw ASCII control character (including \r, \n, \0, \t, 0x7F) anywhere in input.
    if raw_url.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(UrlSanitizeError::ControlCharacter);
    }

    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(UrlSanitizeError::Empty);
    }

    if trimmed.contains('\\') {
        return Err(UrlSanitizeError::BackslashNotAllowed);
    }

    // Reject percent-encoded control bytes (%00..%1F, %7F) and percent-encoded backslash (%5C).
    if contains_forbidden_percent_escape(trimmed) {
        return Err(UrlSanitizeError::PercentEncodedControlOrBackslash);
    }

    // Reject protocol-relative bypasses (`//evil.example/phish`).
    if trimmed.starts_with("//") {
        return Err(UrlSanitizeError::ProtocolRelativeNotAllowed);
    }

    // Reject malformed leading colon (`:javascript:alert(1)`).
    if trimmed.starts_with(':') {
        return Err(UrlSanitizeError::MalformedScheme);
    }

    // Relative absolute-path route (`/relative/route`).
    if trimmed.starts_with('/') {
        if has_dot_segment_traversal(trimmed) {
            return Err(UrlSanitizeError::PathTraversal);
        }
        return match context {
            UrlContext::Navigation | UrlContext::Link | UrlContext::Image | UrlContext::Font => {
                Ok(trimmed.to_owned())
            }
            UrlContext::Share | UrlContext::DeepLink => {
                Err(UrlSanitizeError::RelativeNotAllowedInContext)
            }
        };
    }

    // Must carry a valid RFC 3986 scheme before any `/`, `?`, or `#`.
    let Some(colon_idx) = trimmed.find(':') else {
        return Err(UrlSanitizeError::MalformedScheme);
    };
    let raw_scheme = &trimmed[..colon_idx];
    if raw_scheme.is_empty() || !is_valid_scheme(raw_scheme) {
        return Err(UrlSanitizeError::MalformedScheme);
    }
    let scheme = raw_scheme.to_ascii_lowercase();
    let rest = &trimmed[colon_idx + 1..];

    match scheme.as_str() {
        "http" | "https" => {
            validate_hierarchical_authority_and_path(rest)?;
            Ok(trimmed.to_owned())
        }
        "fyre" => {
            validate_hierarchical_authority_and_path(rest)?;
            match context {
                UrlContext::Navigation | UrlContext::DeepLink => Ok(trimmed.to_owned()),
                UrlContext::Link | UrlContext::Share | UrlContext::Image | UrlContext::Font => {
                    Err(UrlSanitizeError::DisallowedScheme(scheme))
                }
            }
        }
        "mailto" | "tel" => {
            if rest.trim().is_empty() {
                return Err(UrlSanitizeError::MissingAuthority);
            }
            match context {
                UrlContext::Link => Ok(trimmed.to_owned()),
                UrlContext::Navigation
                | UrlContext::Share
                | UrlContext::Image
                | UrlContext::Font
                | UrlContext::DeepLink => Err(UrlSanitizeError::DisallowedScheme(scheme)),
            }
        }
        "data" => validate_data_url(trimmed, rest, context),
        _ => Err(UrlSanitizeError::DisallowedScheme(scheme)),
    }
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn contains_forbidden_percent_escape(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || decoded == 0x7F || decoded == b'\\' {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    false
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_hierarchical_authority_and_path(rest: &str) -> Result<(), UrlSanitizeError> {
    let Some(after_slashes) = rest.strip_prefix("//") else {
        return Err(UrlSanitizeError::MissingAuthority);
    };
    let (authority, path_and_more) = match after_slashes.find(['/', '?', '#']) {
        Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
        None => (after_slashes, ""),
    };
    if authority.is_empty() {
        return Err(UrlSanitizeError::MissingAuthority);
    }
    if authority.contains('@') {
        return Err(UrlSanitizeError::UserinfoNotAllowed);
    }
    if has_dot_segment_traversal(path_and_more) {
        return Err(UrlSanitizeError::PathTraversal);
    }
    Ok(())
}

fn has_dot_segment_traversal(path_and_more: &str) -> bool {
    let path_only = path_and_more.split(['?', '#']).next().unwrap_or("");
    for seg in path_only.split('/') {
        let decoded = percent_decode_ascii_dots(seg);
        if decoded == "." || decoded == ".." {
            return true;
        }
    }
    false
}

fn percent_decode_ascii_dots(seg: &str) -> String {
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let b = (hi << 4) | lo;
            if b.is_ascii() {
                out.push(b as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn validate_data_url(
    full_url: &str,
    rest: &str,
    context: UrlContext,
) -> Result<String, UrlSanitizeError> {
    let Some((meta, _payload)) = rest.split_once(',') else {
        return Err(UrlSanitizeError::DisallowedDataMime("<missing comma>".to_owned()));
    };
    let mime = meta
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    match context {
        UrlContext::Image => {
            // Strictly allow safe raster image formats only; NEVER SVG (`image/svg+xml`) or HTML.
            if matches!(
                mime.as_str(),
                "image/png"
                    | "image/jpeg"
                    | "image/jpg"
                    | "image/gif"
                    | "image/webp"
                    | "image/avif"
                    | "image/bmp"
                    | "image/x-icon"
                    | "image/ico"
            ) {
                Ok(full_url.to_owned())
            } else {
                Err(UrlSanitizeError::DisallowedDataMime(mime))
            }
        }
        UrlContext::Font => {
            if matches!(
                mime.as_str(),
                "font/ttf"
                    | "font/otf"
                    | "font/woff2"
                    | "font/woff"
                    | "font/sfnt"
                    | "font/collection"
                    | "application/font-sfnt"
                    | "application/x-font-ttf"
                    | "application/x-font-otf"
            ) {
                Ok(full_url.to_owned())
            } else {
                Err(UrlSanitizeError::DisallowedDataMime(mime))
            }
        }
        UrlContext::Navigation
        | UrlContext::Link
        | UrlContext::Share
        | UrlContext::DeepLink => Err(UrlSanitizeError::DisallowedScheme("data".to_owned())),
    }
}

/// Returns `true` iff `ext` is strictly one of the allowlisted font file extensions
/// (`ttf`, `otf`, `woff2`, `ttc`) with zero path separators, dots, NUL bytes, or extra suffixes.
#[must_use]
pub fn is_allowed_font_extension(ext: &str) -> bool {
    sanitize_font_extension(ext).is_some()
}

/// Validates and canonicalizes a font file extension against [`ALLOWED_FONT_EXTENSIONS`].
///
/// Rejects path traversal (`../`, `..\\`), NUL bytes, compound extensions (`ttf.exe`),
/// executable/script/HTML/SVG extensions, and empty strings.
#[must_use]
pub fn sanitize_font_extension(ext: &str) -> Option<&'static str> {
    if ext.is_empty()
        || ext.bytes().any(|b| !b.is_ascii_alphanumeric())
    {
        return None;
    }
    match ext.to_ascii_lowercase().as_str() {
        "ttf" => Some("ttf"),
        "otf" => Some("otf"),
        "woff2" => Some("woff2"),
        "ttc" => Some("ttc"),
        _ => None,
    }
}

/// Recognized binary font container format derived from magic header bytes (`SPEC.md` §10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FontContainerKind {
    /// TrueType SFNT (`00 01 00 00` or `true`).
    Ttf,
    /// OpenType CFF SFNT (`OTTO`).
    Otf,
    /// TrueType Collection (`ttcf`).
    Ttc,
    /// WOFF 1.0 compressed container (`wOFF` — requires decoding before native SFNT registration).
    Woff,
    /// WOFF 2.0 compressed container (`wOF2` — requires decoding before native SFNT registration).
    Woff2,
}

impl FontContainerKind {
    /// Canonical safe file extension for this container format.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Ttf => "ttf",
            Self::Otf => "otf",
            Self::Ttc => "ttc",
            Self::Woff => "woff",
            Self::Woff2 => "woff2",
        }
    }

    /// Returns `true` for raw SFNT containers directly registerable with CoreText/Typeface/QFontDatabase.
    #[must_use]
    pub const fn is_raw_sfnt(self) -> bool {
        matches!(self, Self::Ttf | Self::Otf | Self::Ttc)
    }
}

/// Inspects the leading 4 magic bytes of raw font data to derive its container type safely
/// without trusting untrusted URL path suffixes (`SPEC.md` §10.1).
#[must_use]
pub fn detect_font_container(bytes: &[u8]) -> Option<FontContainerKind> {
    let magic = bytes.get(..4)?;
    match magic {
        [0x00, 0x01, 0x00, 0x00] | b"true" => Some(FontContainerKind::Ttf),
        b"OTTO" => Some(FontContainerKind::Otf),
        b"ttcf" => Some(FontContainerKind::Ttc),
        b"wOFF" => Some(FontContainerKind::Woff),
        b"wOF2" => Some(FontContainerKind::Woff2),
        _ => None,
    }
}

// ============================================================================
// Deep-Link Sanitization & Bounded Restorable Session State (§4.4)
// ============================================================================

/// Security policy for validating incoming Universal Links, App Links, and custom URL schemes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FyreDeepLinkConfiguration {
    pub allowed_schemes: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub custom_scheme_to_origin: BTreeMap<String, String>,
}

impl Default for FyreDeepLinkConfiguration {
    fn default() -> Self {
        Self {
            allowed_schemes: vec!["https".to_owned(), "http".to_owned()],
            allowed_hosts: Vec::new(),
            custom_scheme_to_origin: BTreeMap::new(),
        }
    }
}

impl FyreDeepLinkConfiguration {
    /// Resolves and sanitizes an incoming deep-link URL, rejecting unsafe schemes,
    /// control/null bytes, backslashes, dot-segments, userinfo, and port overrides (`FYRE-NAV-003`).
    pub fn resolve(&self, raw_url: &str) -> Result<String, Box<FyreDiagnostic>> {
        if raw_url.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\') {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected deep link with control byte, NUL, or backslash: '{raw_url}'"),
            )));
        }
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                "Deep link URL is empty",
            )));
        }
        if contains_forbidden_percent_escape(trimmed) {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!(
                    "Rejected deep link with percent-encoded control byte or backslash: '{trimmed}'"
                ),
            )));
        }
        if trimmed.starts_with("//") {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected protocol-relative deep link: '{trimmed}'"),
            )));
        }

        let Some((raw_scheme, rest)) = trimmed.split_once(':') else {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected deep link missing scheme: '{trimmed}'"),
            )));
        };
        if !is_valid_scheme(raw_scheme) {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected deep link with malformed scheme: '{trimmed}'"),
            )));
        }
        let scheme = raw_scheme.to_ascii_lowercase();
        if matches!(
            scheme.as_str(),
            "javascript" | "vbscript" | "data" | "file" | "intent" | "content"
        ) {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected forbidden deep-link scheme '{scheme}:'"),
            )));
        }

        let candidate = if let Some(origin) = self.custom_scheme_to_origin.get(&scheme) {
            let after_slashes = rest.strip_prefix("//").unwrap_or(rest);
            let authority_part = after_slashes.split('/').next().unwrap_or("");
            if authority_part.contains('@') || authority_part.contains(':') {
                return Err(Box::new(FyreDiagnostic::warning(
                    diag_codes::NAV_ERROR,
                    format!(
                        "Rejected custom-scheme deep link with userinfo or port override: '{trimmed}'"
                    ),
                )));
            }
            let normalized_path = after_slashes.trim_start_matches('/');
            format!("{}/{}", origin.trim_end_matches('/'), normalized_path)
        } else {
            if !self
                .allowed_schemes
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&scheme))
            {
                return Err(Box::new(FyreDiagnostic::warning(
                    diag_codes::NAV_ERROR,
                    format!("Rejected disallowed deep-link scheme '{scheme}'"),
                )));
            }
            trimmed.to_owned()
        };

        let Some((_, after_scheme)) = candidate.split_once("://") else {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected malformed deep link '{candidate}'"),
            )));
        };
        let (authority, path_and_more) = match after_scheme.find(['/', '?', '#']) {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected deep link with empty authority or userinfo: '{candidate}'"),
            )));
        }
        let host = extract_host_from_authority(authority).to_ascii_lowercase();
        if !self.allowed_hosts.is_empty()
            && !self
                .allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&host))
        {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected deep link host '{host}' outside allowedHosts"),
            )));
        }
        if has_dot_segment_traversal(path_and_more) {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Rejected deep link containing dot-segment traversal: '{candidate}'"),
            )));
        }
        Ok(candidate)
    }
}

fn extract_host_from_authority(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &authority[..=end + 1];
    }
    authority.split(':').next().unwrap_or(authority)
}

/// Deep-link router validating incoming URLs before navigation.
#[derive(Debug, Clone, Default)]
pub struct FyreDeepLinkRouter {
    pub config: FyreDeepLinkConfiguration,
}

impl FyreDeepLinkRouter {
    #[must_use]
    pub const fn new(config: FyreDeepLinkConfiguration) -> Self {
        Self { config }
    }

    pub fn resolve(&self, raw_url: &str) -> Result<String, Box<FyreDiagnostic>> {
        self.config.resolve(raw_url)
    }
}

/// Bounded restorable session state (`<= 64 KiB`, `schemaVersion = 1`, `http`/`https` allowlist).
#[derive(Debug, Clone, PartialEq)]
pub struct FyreRestorableSessionState {
    pub schema_version: u32,
    pub url: String,
    pub title: Option<String>,
    pub scroll_offsets: BTreeMap<String, (f64, f64)>,
}

impl FyreRestorableSessionState {
    #[must_use]
    pub fn new(url: impl Into<String>, title: Option<String>) -> Self {
        Self {
            schema_version: RESTORABLE_SESSION_SCHEMA_VERSION,
            url: url.into(),
            title,
            scroll_offsets: BTreeMap::new(),
        }
    }

    /// Serializes session state to JSON, enforcing the hard 64 KiB cap (`FYRE-NAV-003`).
    pub fn to_json(&self) -> Result<String, Box<FyreDiagnostic>> {
        let mut root = BTreeMap::new();
        root.insert(
            "schemaVersion".to_owned(),
            JsonValue::Number(f64::from(self.schema_version)),
        );
        root.insert("url".to_owned(), JsonValue::String(self.url.clone()));
        if let Some(ref title) = self.title {
            root.insert("title".to_owned(), JsonValue::String(title.clone()));
        }
        let mut offsets = BTreeMap::new();
        for (k, (x, y)) in &self.scroll_offsets {
            if x.is_finite() && y.is_finite() {
                offsets.insert(
                    k.clone(),
                    JsonValue::Array(vec![JsonValue::Number(*x), JsonValue::Number(*y)]),
                );
            }
        }
        root.insert("scrollOffsets".to_owned(), JsonValue::Object(offsets));
        let encoded = JsonValue::Object(root).to_json_string();
        if encoded.len() > MAX_RESTORABLE_SESSION_BYTES {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!(
                    "FyreRestorableSessionState exceeded 64 KiB limit ({} bytes)",
                    encoded.len()
                ),
            )));
        }
        Ok(encoded)
    }

    /// Restores and validates session state from JSON (`<= 64 KiB`, schema check, `http`/`https` only).
    pub fn from_json(raw: &str) -> Result<Self, Box<FyreDiagnostic>> {
        if raw.len() > MAX_RESTORABLE_SESSION_BYTES {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!(
                    "Rejected oversized FyreRestorableSessionState ({} bytes > 64 KiB)",
                    raw.len()
                ),
            )));
        }
        let parsed = JsonValue::parse(raw).map_err(|err| {
            Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Corrupt FyreRestorableSessionState JSON: {err}"),
            ))
        })?;
        let version = parsed.get("schemaVersion").and_then(JsonValue::as_u64);
        if version != Some(u64::from(RESTORABLE_SESSION_SCHEMA_VERSION)) {
            return Err(Box::new(FyreDiagnostic::warning(
                diag_codes::NAV_ERROR,
                format!("Unsupported FyreRestorableSessionState schemaVersion: {version:?}"),
            )));
        }
        let url = parsed
            .get("url")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let validated_url = FyreDeepLinkConfiguration::default().resolve(&url)?;
        let title = parsed
            .get("title")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let mut scroll_offsets = BTreeMap::new();
        if let Some(obj) = parsed.get("scrollOffsets").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let Some(arr) = v.as_array()
                    && arr.len() == 2
                    && let (Some(x), Some(y)) = (arr[0].as_f64(), arr[1].as_f64())
                    && x.is_finite()
                    && y.is_finite()
                {
                    scroll_offsets.insert(k.clone(), (x, y));
                }
            }
        }
        Ok(Self {
            schema_version: RESTORABLE_SESSION_SCHEMA_VERSION,
            url: validated_url,
            title,
            scroll_offsets,
        })
    }
}

// ============================================================================
// Debug-Only Hardened DevTools / MCP Security Guard (`SPEC.md` §11.3 & §11.4)
// Completely stripped from Release binaries (`#[cfg(debug_assertions)]`).
// ============================================================================

#[cfg(debug_assertions)]
pub mod devtools_guard {
    //! Debug-only security guard for Fyre DevTools & MCP HTTP/WebSocket listeners (`SPEC.md` §11.3).
    //!
    //! Compiled strictly under `#[cfg(debug_assertions)]` and completely stripped from Release builds.
    //! Enforces:
    //! 1. Loopback-only binding (`127.0.0.1` / `::1`)
    //! 2. 256-bit cryptographically random Bearer token generated from OS CSPRNG (zero external crates)
    //! 3. Constant-time Bearer token comparison (`401 Unauthorized` on missing/mismatched token)
    //! 4. Strict cross-origin `Origin` & DNS-rebinding `Host` header rejection (`403 Forbidden`)

    use std::fmt::{self, Write as _};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use crate::types::{FyreDiagnostic, diag_codes};

    /// Byte length of the DevTools/MCP session Bearer secret (256 bits).
    pub const BEARER_TOKEN_BYTES: usize = 32;
    /// Hex-encoded character length of a 256-bit Bearer token.
    pub const BEARER_TOKEN_HEX_LEN: usize = BEARER_TOKEN_BYTES * 2;

    /// Startup validation error for [`DevToolsSecurityGuard`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DevToolsGuardError {
        /// Attempted to bind DevTools/MCP on a non-loopback address (`0.0.0.0`, `::`, LAN IP, etc.).
        NonLoopbackBind(String),
        /// OS cryptographic random number generator failed.
        CsprngUnavailable(String),
    }

    impl fmt::Display for DevToolsGuardError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::NonLoopbackBind(host) => write!(
                    f,
                    "DevTools/MCP MUST bind strictly to loopback (127.0.0.1 or ::1); rejected host '{host}'"
                ),
                Self::CsprngUnavailable(detail) => {
                    write!(f, "OS CSPRNG unavailable for DevTools Bearer token: {detail}")
                }
            }
        }
    }

    impl std::error::Error for DevToolsGuardError {}

    impl DevToolsGuardError {
        /// Converts this guard error into a structured `FYRE-DEVTOOLS-001` diagnostic.
        #[must_use]
        pub fn to_diagnostic(&self) -> FyreDiagnostic {
            FyreDiagnostic::warning(diag_codes::DEVTOOLS_ERROR, self.to_string())
        }
    }

    /// HTTP rejection status produced by [`DevToolsSecurityGuard::authorize_request`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DevToolsHttpRejection {
        /// Missing or invalid `Authorization: Bearer <token>` header (`401 Unauthorized`).
        Unauthorized,
        /// Cross-origin `Origin` header or non-loopback DNS-rebinding `Host` header (`403 Forbidden`).
        ForbiddenCrossOrigin,
    }

    impl DevToolsHttpRejection {
        /// Returns the exact HTTP status code (`401` or `403`).
        #[must_use]
        pub const fn status_code(self) -> u16 {
            match self {
                Self::Unauthorized => 401,
                Self::ForbiddenCrossOrigin => 403,
            }
        }

        /// Returns the HTTP reason phrase.
        #[must_use]
        pub const fn reason_phrase(self) -> &'static str {
            match self {
                Self::Unauthorized => "Unauthorized",
                Self::ForbiddenCrossOrigin => "Forbidden",
            }
        }
    }

    /// Returns `true` iff `host` is strictly a loopback address (`127.0.0.1`, `::1`, `[::1]`,
    /// `localhost`, or any IPv4/IPv6 loopback literal).
    #[must_use]
    pub fn is_loopback_host(host: &str) -> bool {
        parse_loopback_ip(host).is_some()
    }

    /// Parses `host` and returns a loopback [`SocketAddr`], rejecting `0.0.0.0`, `::`, LAN IPs,
    /// and external hostnames with [`DevToolsGuardError::NonLoopbackBind`].
    pub fn validate_loopback_bind(host: &str, port: u16) -> Result<SocketAddr, DevToolsGuardError> {
        let ip = parse_loopback_ip(host)
            .ok_or_else(|| DevToolsGuardError::NonLoopbackBind(host.to_owned()))?;
        Ok(SocketAddr::new(ip, port))
    }

    fn parse_loopback_ip(host: &str) -> Option<IpAddr> {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.eq_ignore_ascii_case("localhost") {
            return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        let ip: IpAddr = unbracketed.parse().ok()?;
        match ip {
            IpAddr::V4(v4) if v4.is_loopback() => Some(IpAddr::V4(v4)),
            IpAddr::V6(v6) if v6 == Ipv6Addr::LOCALHOST => Some(IpAddr::V6(v6)),
            _ => None,
        }
    }

    /// Fills `buf` with cryptographically secure random bytes from the OS CSPRNG without external crates.
    pub fn fill_os_random(buf: &mut [u8]) -> Result<(), DevToolsGuardError> {
        #[cfg(unix)]
        {
            use std::fs::File;
            use std::io::Read as _;
            let mut file = File::open("/dev/urandom")
                .map_err(|e| DevToolsGuardError::CsprngUnavailable(e.to_string()))?;
            file.read_exact(buf)
                .map_err(|e| DevToolsGuardError::CsprngUnavailable(e.to_string()))?;
            Ok(())
        }
        #[cfg(windows)]
        {
            const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
            #[link(name = "bcrypt")]
            unsafe extern "system" {
                fn BCryptGenRandom(
                    algorithm: *mut std::ffi::c_void,
                    buffer: *mut u8,
                    buffer_len: u32,
                    flags: u32,
                ) -> i32;
            }
            let len = u32::try_from(buf.len())
                .map_err(|_| DevToolsGuardError::CsprngUnavailable("buffer too large".into()))?;
            // SAFETY: `buf.as_mut_ptr()` is valid for `len` writable bytes; system preferred RNG needs NULL alg.
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    buf.as_mut_ptr(),
                    len,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status == 0 {
                Ok(())
            } else {
                Err(DevToolsGuardError::CsprngUnavailable(format!(
                    "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
                )))
            }
        }
    }

    /// Generates a fresh 256-bit (64 lowercase hex characters) cryptographically random Bearer token.
    pub fn generate_bearer_token_256() -> Result<String, DevToolsGuardError> {
        let mut raw = [0u8; BEARER_TOKEN_BYTES];
        fill_os_random(&mut raw)?;
        let mut hex = String::with_capacity(BEARER_TOKEN_HEX_LEN);
        for b in raw {
            let _ = write!(hex, "{b:02x}");
        }
        Ok(hex)
    }

    /// Constant-time byte-slice comparison resistant to early-exit timing side channels.
    #[must_use]
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        let max_len = a.len().max(b.len());
        let mut diff: u8 = u8::from(a.len() != b.len());
        for i in 0..max_len {
            let ba = a.get(i).copied().unwrap_or(0);
            let bb = b.get(i).copied().unwrap_or(0);
            diff |= std::hint::black_box(ba ^ bb);
        }
        std::hint::black_box(diff) == 0
    }

    /// Hardened debug-only security policy guard for embedded DevTools & MCP HTTP/WebSocket servers.
    #[derive(Clone)]
    pub struct DevToolsSecurityGuard {
        bind_addr: SocketAddr,
        bearer_token: String,
    }

    impl fmt::Debug for DevToolsSecurityGuard {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("DevToolsSecurityGuard")
                .field("bind_addr", &self.bind_addr)
                .field("bearer_token", &"<redacted 256-bit>")
                .finish()
        }
    }

    impl DevToolsSecurityGuard {
        /// Validates loopback binding and generates a fresh 256-bit CSPRNG Bearer token.
        pub fn new(host: &str, port: u16) -> Result<Self, DevToolsGuardError> {
            let bind_addr = validate_loopback_bind(host, port)?;
            let bearer_token = generate_bearer_token_256()?;
            Ok(Self { bind_addr, bearer_token })
        }

        /// Creates a guard with an explicit bound socket address (e.g. after binding ephemeral `port = 0`).
        pub fn with_bound_addr(bind_addr: SocketAddr) -> Result<Self, DevToolsGuardError> {
            if !bind_addr.ip().is_loopback() {
                return Err(DevToolsGuardError::NonLoopbackBind(bind_addr.ip().to_string()));
            }
            let bearer_token = generate_bearer_token_256()?;
            Ok(Self { bind_addr, bearer_token })
        }

        /// Updates the bound port after `TcpListener::bind` assigns an ephemeral port (`0 -> actual`).
        pub fn set_bound_port(&mut self, port: u16) {
            self.bind_addr.set_port(port);
        }

        /// Returns the validated loopback bind address.
        #[must_use]
        pub const fn bind_addr(&self) -> SocketAddr {
            self.bind_addr
        }

        /// Returns the active 256-bit hex Bearer token for local tooling output.
        #[must_use]
        pub fn bearer_token(&self) -> &str {
            &self.bearer_token
        }

        /// Validates an incoming HTTP/WebSocket request's `Origin`, optional `Host`, and
        /// `Authorization: Bearer <token>` headers.
        ///
        /// - Cross-origin `Origin` header -> `Err(DevToolsHttpRejection::ForbiddenCrossOrigin)` (`403`)
        /// - Non-loopback DNS-rebinding `Host` header -> `Err(DevToolsHttpRejection::ForbiddenCrossOrigin)` (`403`)
        /// - Missing/invalid Bearer token -> `Err(DevToolsHttpRejection::Unauthorized)` (`401`)
        pub fn authorize_request(
            &self,
            authorization_header: Option<&str>,
            origin_header: Option<&str>,
            host_header: Option<&str>,
        ) -> Result<(), DevToolsHttpRejection> {
            // 1. Strict Origin validation (`403 Forbidden` on any cross-origin request).
            if let Some(origin) = origin_header
                && !self.is_same_loopback_origin(origin)
            {
                return Err(DevToolsHttpRejection::ForbiddenCrossOrigin);
            }

            // 2. DNS-rebinding protection on `Host` header (`403 Forbidden` if non-loopback).
            if let Some(host) = host_header
                && !self.is_allowed_host_header(host)
            {
                return Err(DevToolsHttpRejection::ForbiddenCrossOrigin);
            }

            // 3. Constant-time 256-bit Bearer token validation (`401 Unauthorized`).
            let Some(auth) = authorization_header else {
                return Err(DevToolsHttpRejection::Unauthorized);
            };
            let Some(presented) = auth.strip_prefix("Bearer ") else {
                return Err(DevToolsHttpRejection::Unauthorized);
            };
            if constant_time_eq(presented.as_bytes(), self.bearer_token.as_bytes()) {
                Ok(())
            } else {
                Err(DevToolsHttpRejection::Unauthorized)
            }
        }

        fn is_same_loopback_origin(&self, raw_origin: &str) -> bool {
            let trimmed = raw_origin.trim();
            let Some((scheme, rest)) = trimmed.split_once("://") else {
                return false;
            };
            if !scheme.eq_ignore_ascii_case("http") {
                return false;
            }
            if rest.contains(['/', '?', '#', '@']) {
                return false;
            }
            self.matches_loopback_host_and_port(rest)
        }

        fn is_allowed_host_header(&self, raw_host: &str) -> bool {
            let trimmed = raw_host.trim();
            if trimmed.is_empty() || trimmed.contains(['/', '?', '#', '@']) {
                return false;
            }
            self.matches_loopback_host_and_port(trimmed)
        }

        fn matches_loopback_host_and_port(&self, authority: &str) -> bool {
            let (host_part, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
                let Some((ipv6, after)) = rest.split_once(']') else {
                    return false;
                };
                if after.is_empty() {
                    (ipv6, None)
                } else if let Some(p) = after.strip_prefix(':') {
                    (ipv6, Some(p))
                } else {
                    return false;
                }
            } else if let Some((h, p)) = authority.rsplit_once(':') {
                (h, Some(p))
            } else {
                (authority, None)
            };

            if !is_loopback_host(host_part) {
                return false;
            }

            let bound_port = self.bind_addr.port();
            if bound_port == 0 {
                // Ephemeral port not yet assigned — require explicit port not mismatching.
                return port_opt.is_none_or(|p| p.parse::<u16>().is_ok());
            }
            match port_opt {
                Some(p) => p.parse::<u16>().ok() == Some(bound_port),
                None => bound_port == 80,
            }
        }
    }
}
