//! Dialect-agnostic Fyre client capability profile and RFC 9110 `Accept` negotiation
//! (`SPEC.md` §2.1–§2.3), delegating header parsing and formatting to `crane-mock` `v0.3.0`.
//!
//! Supports all 19 canonical device target tokens, concrete `color-scheme` emission
//! (`light` | `dark` — never `system`), desktop/compositor/GPU parameters, terminal UI
//! parameters (including OSC-11 and `COLORFGBG` helpers), and arbitrary extra RFC 9110 params.

use std::collections::BTreeMap;
use std::env;

use crate::ffi;
use crate::wire::{WireClientProfile, WireReader, encode_client_profile};

/// Canonical 19 Fyre device/OS target tokens (`SPEC.md` §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FyreTarget {
    Ios,
    Ipados,
    #[default]
    Macos,
    Tvos,
    Watchos,
    Visionos,
    Android,
    AndroidTv,
    WearOs,
    AndroidXr,
    Linux,
    Omarchy,
    Windows,
    Kiosk,
    Automotive,
    Watch,
    Embedded,
    DesktopSim,
    Terminal,
}

impl FyreTarget {
    /// All 19 canonical target wire tokens (`SPEC.md` §2.2).
    pub const ALL_CANONICAL: [&'static str; 19] = [
        "ios",
        "ipados",
        "macos",
        "tvos",
        "watchos",
        "visionos",
        "android",
        "android-tv",
        "wear-os",
        "android-xr",
        "linux",
        "omarchy",
        "windows",
        "kiosk",
        "automotive",
        "watch",
        "embedded",
        "desktop-sim",
        "terminal",
    ];

    /// Returns the canonical lowercase RFC 9110 wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Ipados => "ipados",
            Self::Macos => "macos",
            Self::Tvos => "tvos",
            Self::Watchos => "watchos",
            Self::Visionos => "visionos",
            Self::Android => "android",
            Self::AndroidTv => "android-tv",
            Self::WearOs => "wear-os",
            Self::AndroidXr => "android-xr",
            Self::Linux => "linux",
            Self::Omarchy => "omarchy",
            Self::Windows => "windows",
            Self::Kiosk => "kiosk",
            Self::Automotive => "automotive",
            Self::Watch => "watch",
            Self::Embedded => "embedded",
            Self::DesktopSim => "desktop-sim",
            Self::Terminal => "terminal",
        }
    }

    /// Parses a canonical (or legacy parse-only alias) target wire token.
    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ios" => Some(Self::Ios),
            "ipados" => Some(Self::Ipados),
            "macos" | "darwin" | "osx" => Some(Self::Macos),
            "tvos" => Some(Self::Tvos),
            "watchos" => Some(Self::Watchos),
            "visionos" => Some(Self::Visionos),
            "android" => Some(Self::Android),
            "android-tv" | "androidtv" => Some(Self::AndroidTv),
            "wear-os" | "wearos" => Some(Self::WearOs),
            "android-xr" | "androidxr" => Some(Self::AndroidXr),
            "linux" | "gnome" | "cosmic" | "wayland" | "x11" => Some(Self::Linux),
            "omarchy" => Some(Self::Omarchy),
            "windows" | "win32" | "win" => Some(Self::Windows),
            "kiosk" => Some(Self::Kiosk),
            "automotive" => Some(Self::Automotive),
            "watch" => Some(Self::Watch),
            "embedded" => Some(Self::Embedded),
            "desktop-sim" => Some(Self::DesktopSim),
            "terminal" | "desktop" | "narrow" | "tmux" | "ssh" | "dumb" => Some(Self::Terminal),
            _ => None,
        }
    }

    /// Detects the active desktop target from compile-time `std::env::consts::OS`.
    #[must_use]
    pub fn detect_host_desktop() -> Self {
        match env::consts::OS {
            "linux" => Self::Linux,
            "windows" => Self::Windows,
            _ => Self::Macos,
        }
    }
}

/// Active desktop display server / compositor negotiated via `compositor=...` (`SPEC.md` §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FyreCompositor {
    #[default]
    Wayland,
    Hyprland,
    Kwin,
    Mutter,
    Sway,
    Quartz,
    Dwm,
    X11,
}

impl FyreCompositor {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wayland => "wayland",
            Self::Hyprland => "hyprland",
            Self::Kwin => "kwin",
            Self::Mutter => "mutter",
            Self::Sway => "sway",
            Self::Quartz => "quartz",
            Self::Dwm => "dwm",
            Self::X11 => "x11",
        }
    }

    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "wayland" | "cosmic-comp" | "phoc" => Some(Self::Wayland),
            "hyprland" => Some(Self::Hyprland),
            "kwin" => Some(Self::Kwin),
            "mutter" => Some(Self::Mutter),
            "sway" => Some(Self::Sway),
            "quartz" | "aqua" | "macos" => Some(Self::Quartz),
            "dwm" | "win32" => Some(Self::Dwm),
            "x11" | "xorg" => Some(Self::X11),
            _ => None,
        }
    }
}

/// GPU rendering backend negotiated via `gpu=metal|vulkan|dx12`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FyreGpuBackend {
    #[default]
    Metal,
    Vulkan,
    Dx12,
}

impl FyreGpuBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Metal => "metal",
            Self::Vulkan => "vulkan",
            Self::Dx12 => "dx12",
        }
    }

    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "metal" => Some(Self::Metal),
            "vulkan" | "vk" => Some(Self::Vulkan),
            "dx12" | "d3d12" | "directx12" => Some(Self::Dx12),
            _ => None,
        }
    }
}

/// Concrete appearance polarity negotiated via `color-scheme=light|dark` (`SPEC.md` §2.2).
///
/// `Accept` MUST ALWAYS emit a concrete `light` or `dark` value (never `"system"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FyreColorScheme {
    Light,
    #[default]
    Dark,
}

impl FyreColorScheme {
    /// Returns the canonical lowercase RFC 9110 wire value (`"light"` or `"dark"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    /// Parses a wire value into a concrete [`FyreColorScheme`].
    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }

    /// Maps to `crane-mock`'s `ColorScheme` wire tag (`0 = light`, `1 = dark`).
    #[must_use]
    pub const fn wire_u8(self) -> u8 {
        match self {
            Self::Light => 0,
            Self::Dark => 1,
        }
    }

    /// Decodes from `crane-mock`'s `ColorScheme` wire tag (`0 = light`, `1 = dark`, `2 = system -> light`).
    #[must_use]
    pub const fn from_wire_u8(v: u8) -> Option<Self> {
        match v {
            0 | 2 => Some(Self::Light),
            1 => Some(Self::Dark),
            _ => None,
        }
    }
}

/// Visual contrast preference negotiated via `contrast=standard|increased`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FyreContrast {
    #[default]
    Standard,
    Increased,
}

impl FyreContrast {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Increased => "increased",
        }
    }

    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" | "normal" | "no-preference" => Some(Self::Standard),
            "increased" | "high" | "more" => Some(Self::Increased),
            _ => None,
        }
    }
}

/// Primary active input modality negotiated via `input=...` (`SPEC.md` §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FyreInputModality {
    Touch,
    #[default]
    Pointer,
    Focus,
    Crown,
    Gaze,
    Keyboard,
}

impl FyreInputModality {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Touch => "touch",
            Self::Pointer => "pointer",
            Self::Focus => "focus",
            Self::Crown => "crown",
            Self::Gaze => "gaze",
            Self::Keyboard => "keyboard",
        }
    }

    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "touch" => Some(Self::Touch),
            "pointer" | "mouse" => Some(Self::Pointer),
            "focus" => Some(Self::Focus),
            "crown" => Some(Self::Crown),
            "gaze" => Some(Self::Gaze),
            "keyboard" => Some(Self::Keyboard),
            _ => None,
        }
    }
}

/// Layout writing direction negotiated via `dir=ltr|rtl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FyreLayoutDirection {
    #[default]
    Ltr,
    Rtl,
}

impl FyreLayoutDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }

    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ltr" => Some(Self::Ltr),
            "rtl" => Some(Self::Rtl),
            _ => None,
        }
    }
}

/// Terminal color capability tier negotiated via `color-depth=truecolor|256|ansi16|mono` (`SPEC.md` §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FyreColorDepth {
    #[default]
    TrueColor,
    Ansi256,
    Ansi16,
    Mono,
}

impl FyreColorDepth {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrueColor => "truecolor",
            Self::Ansi256 => "256",
            Self::Ansi16 => "ansi16",
            Self::Mono => "mono",
        }
    }

    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "truecolor" | "24bit" | "rgb" => Some(Self::TrueColor),
            "256" | "ansi256" | "256color" => Some(Self::Ansi256),
            "ansi16" | "16" | "ansi" => Some(Self::Ansi16),
            "mono" | "monochrome" | "none" | "1" => Some(Self::Mono),
            _ => None,
        }
    }
}

/// Dialect-agnostic Fyre client capability profile serialized into RFC 9110
/// `Accept: text/<dialect>+vml; ...` and evaluated by VSS `@media (...)` queries (`SPEC.md` §2.2).
#[derive(Debug, Clone, PartialEq)]
pub struct FyreClientProfile {
    /// Single-token lowercase dialect identifier matching `^[a-z][a-z0-9-]*$` (e.g., `"gtk"`, `"iced"`, `"gpui"`, `"ratatui"`).
    pub dialect: String,
    /// Canonical device/OS target token (`SPEC.md` §2.2).
    pub target: FyreTarget,
    /// OS or runtime version (`<major>.<minor>`).
    pub os: String,
    /// Primary active input modality.
    pub input: FyreInputModality,
    /// Concrete resolved appearance polarity (`light` | `dark`, never `system`).
    pub color_scheme: FyreColorScheme,
    /// Accessibility contrast preference (`standard` | `increased`).
    pub contrast: FyreContrast,
    /// Accessibility reduced motion preference.
    pub reduced_motion: bool,
    /// BCP 47 locale tag (e.g., `"en-US"`).
    pub locale: String,
    /// Layout direction (`ltr` | `rtl`).
    pub dir: FyreLayoutDirection,
    /// Display backing scale factor / DPR (e.g., `1.0`, `2.0`).
    pub scale: f64,
    /// Current logical viewport width (points/px/cols).
    pub width: u32,
    /// Current logical viewport height (points/px/rows).
    pub height: u32,
    /// Optional active desktop display server / compositor.
    pub compositor: Option<FyreCompositor>,
    /// Optional active desktop theme token (e.g., `"tokyo-night"`, `"adwaita-dark"`).
    pub theme: Option<String>,
    /// Optional tiling window manager indicator.
    pub tiling: Option<bool>,
    /// Optional GPU backend (`metal` | `vulkan` | `dx12`).
    pub gpu: Option<FyreGpuBackend>,
    /// Optional display refresh rate in Hz.
    pub refresh_rate: Option<u16>,
    /// Optional terminal columns (TUI clients).
    pub cols: Option<u16>,
    /// Optional terminal rows (TUI clients).
    pub rows: Option<u16>,
    /// Optional terminal color depth (TUI clients).
    pub color_depth: Option<FyreColorDepth>,
    /// Optional Unicode box-drawing support (TUI clients).
    pub unicode: Option<bool>,
    /// Optional SGR mouse tracking support (TUI clients).
    pub mouse: Option<bool>,
    /// Optional dialect-specific or extended RFC 9110 `Accept` parameters (e.g., `tz`, `accent-color`, `term`).
    pub extra_params: BTreeMap<String, String>,
}

impl Default for FyreClientProfile {
    fn default() -> Self {
        Self::new("fyre")
    }
}

impl FyreClientProfile {
    /// Constructs a desktop profile for `dialect` with host-detected OS target.
    #[must_use]
    pub fn new(dialect: impl Into<String>) -> Self {
        let target = FyreTarget::detect_host_desktop();
        Self {
            dialect: normalize_dialect(&dialect.into()),
            target,
            os: default_os_version(target).to_owned(),
            input: FyreInputModality::Pointer,
            color_scheme: FyreColorScheme::Dark,
            contrast: FyreContrast::Standard,
            reduced_motion: false,
            locale: "en-US".to_owned(),
            dir: FyreLayoutDirection::Ltr,
            scale: if target == FyreTarget::Macos { 2.0 } else { 1.0 },
            width: 1280,
            height: 800,
            compositor: None,
            theme: None,
            tiling: None,
            gpu: None,
            refresh_rate: None,
            cols: None,
            rows: None,
            color_depth: None,
            unicode: None,
            mouse: None,
            extra_params: BTreeMap::new(),
        }
    }

    /// Constructs a terminal-authentic profile (`target=terminal`, `input=keyboard`) for TUI clients.
    #[must_use]
    pub fn terminal(dialect: impl Into<String>, cols: u16, rows: u16) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Self {
            dialect: normalize_dialect(&dialect.into()),
            target: FyreTarget::Terminal,
            os: default_os_version(FyreTarget::detect_host_desktop()).to_owned(),
            input: FyreInputModality::Keyboard,
            color_scheme: FyreColorScheme::Dark,
            contrast: FyreContrast::Standard,
            reduced_motion: false,
            locale: "en-US".to_owned(),
            dir: FyreLayoutDirection::Ltr,
            scale: 1.0,
            width: u32::from(cols),
            height: u32::from(rows),
            compositor: None,
            theme: None,
            tiling: None,
            gpu: None,
            refresh_rate: None,
            cols: Some(cols),
            rows: Some(rows),
            color_depth: Some(FyreColorDepth::TrueColor),
            unicode: Some(true),
            mouse: Some(true),
            extra_params: BTreeMap::new(),
        }
    }

    /// Returns the canonical VML media type (`text/<dialect>+vml`).
    #[must_use]
    pub fn vml_media_type(&self) -> String {
        format!("text/{}+vml", self.dialect)
    }

    /// Returns the canonical VSS media type (`text/<dialect>+vss`).
    #[must_use]
    pub fn vss_media_type(&self) -> String {
        format!("text/{}+vss", self.dialect)
    }

    /// Inserts an extra RFC 9110 `Accept` parameter (`SPEC.md` §2.2).
    #[must_use]
    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_params.insert(key.into(), value.into());
        self
    }

    /// Sets the concrete color scheme (`light` or `dark`).
    #[must_use]
    pub const fn with_color_scheme(mut self, scheme: FyreColorScheme) -> Self {
        self.color_scheme = scheme;
        self
    }

    /// Sets the target platform.
    #[must_use]
    pub const fn with_target(mut self, target: FyreTarget) -> Self {
        self.target = target;
        self
    }

    /// Sets the viewport dimensions (logical pixels or terminal cells).
    #[must_use]
    pub const fn with_viewport(mut self, width: u32, height: u32, scale: f64) -> Self {
        self.width = width;
        self.height = height;
        self.scale = scale;
        self
    }

    /// Formats `scale` concisely for RFC 9110 `Accept` (`2` instead of `2.0`, `1.5` stays `1.5`).
    #[must_use]
    pub fn scale_token(&self) -> String {
        if !self.scale.is_finite() || self.scale <= 0.0 {
            return "1".to_owned();
        }
        if self.scale.fract().abs() < 1e-6 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let whole = self.scale.round() as u32;
            whole.to_string()
        } else {
            format!("{:.2}", self.scale)
                .trim_end_matches('0')
                .trim_end_matches('.')
                .to_owned()
        }
    }

    /// Converts this profile to its wire representation for `crane_accept_format` / host sync.
    #[must_use]
    pub fn to_wire_profile(&self) -> WireClientProfile {
        let mut params: Vec<(String, String)> = vec![
            ("target".into(), self.target.as_str().into()),
            ("os".into(), self.os.clone()),
            ("input".into(), self.input.as_str().into()),
            ("color-scheme".into(), self.color_scheme.as_str().into()),
            ("contrast".into(), self.contrast.as_str().into()),
            ("reduced-motion".into(), self.reduced_motion.to_string()),
            ("locale".into(), self.locale.clone()),
            ("dir".into(), self.dir.as_str().into()),
            ("scale".into(), self.scale_token()),
            ("width".into(), self.width.to_string()),
            ("height".into(), self.height.to_string()),
        ];

        if let Some(comp) = self.compositor {
            params.push(("compositor".into(), comp.as_str().into()));
        }
        if let Some(ref theme) = self.theme
            && !theme.is_empty()
        {
            params.push(("theme".into(), theme.clone()));
        }
        if let Some(tiling) = self.tiling {
            params.push(("tiling".into(), tiling.to_string()));
        }
        if let Some(gpu) = self.gpu {
            params.push(("gpu".into(), gpu.as_str().into()));
        }
        if let Some(rr) = self.refresh_rate {
            params.push(("refresh-rate".into(), rr.to_string()));
        }
        if let Some(cols) = self.cols {
            params.push(("cols".into(), cols.to_string()));
        }
        if let Some(rows) = self.rows {
            params.push(("rows".into(), rows.to_string()));
        }
        if let Some(depth) = self.color_depth {
            params.push(("color-depth".into(), depth.as_str().into()));
        }
        if let Some(unicode) = self.unicode {
            params.push(("unicode".into(), unicode.to_string()));
        }
        if let Some(mouse) = self.mouse {
            params.push(("mouse".into(), mouse.to_string()));
        }
        for (k, v) in &self.extra_params {
            if !params.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
                params.push((k.clone(), v.clone()));
            }
        }

        WireClientProfile {
            dialect: self.dialect.clone(),
            media_type: self.vml_media_type(),
            params,
        }
    }

    /// Emits an RFC 9110 `Accept` header value via `crane_accept_format`.
    #[must_use]
    pub fn accept_header(&self) -> String {
        let wire = self.to_wire_profile();
        let bytes = encode_client_profile(&wire);
        ffi::accept_format(&bytes).unwrap_or_else(|_| self.vml_media_type())
    }

    /// Parses an RFC 9110 `Accept` header matching `dialect_filter` (or any `text/<d>+vml` /
    /// `application/<d>+vml` when `dialect_filter` is empty) via `crane_accept_parse_detailed`.
    #[must_use]
    pub fn parse_accept_header(header: &str, dialect_filter: &str) -> Option<Self> {
        Self::parse_accept_header_detailed(header, dialect_filter).map(|(p, _)| p)
    }

    /// Parses an RFC 9110 `Accept` header and also returns the matched media range's `q` quality factor.
    #[must_use]
    pub fn parse_accept_header_detailed(header: &str, dialect_filter: &str) -> Option<(Self, f64)> {
        let (owned_wire, quality) = ffi::accept_parse_detailed(header, dialect_filter)?;
        let mut reader = WireReader::new(owned_wire.as_slice());
        let wire = reader.read_client_profile().ok()?;
        Some((Self::from_wire_profile(&wire), quality))
    }

    /// Converts a decoded [`WireClientProfile`] into a [`FyreClientProfile`].
    #[must_use]
    pub fn from_wire_profile(wire: &WireClientProfile) -> Self {
        let dialect = if wire.dialect.trim().is_empty() {
            "fyre".to_owned()
        } else {
            normalize_dialect(&wire.dialect)
        };
        let mut profile = Self::new(dialect);

        for (k, v) in &wire.params {
            match k.to_ascii_lowercase().as_str() {
                "target" => {
                    if let Some(t) = FyreTarget::from_wire(v) {
                        profile.target = t;
                    }
                }
                "os" => {
                    if !v.trim().is_empty() {
                        profile.os = v.clone();
                    }
                }
                "input" => {
                    if let Some(m) = FyreInputModality::from_wire(v) {
                        profile.input = m;
                    }
                }
                "color-scheme" => {
                    if let Some(s) = FyreColorScheme::from_wire(v) {
                        profile.color_scheme = s;
                    }
                }
                "contrast" => {
                    if let Some(c) = FyreContrast::from_wire(v) {
                        profile.contrast = c;
                    }
                }
                "reduced-motion" => {
                    if let Some(b) = parse_bool_token(v) {
                        profile.reduced_motion = b;
                    }
                }
                "locale" => {
                    if !v.trim().is_empty() {
                        profile.locale = v.clone();
                    }
                }
                "dir" => {
                    if let Some(d) = FyreLayoutDirection::from_wire(v) {
                        profile.dir = d;
                    }
                }
                "scale" => {
                    if let Ok(s) = v.trim().parse::<f64>()
                        && s.is_finite()
                        && s > 0.0
                    {
                        profile.scale = s;
                    }
                }
                "width" => {
                    if let Ok(w) = v.trim().parse::<u32>() {
                        profile.width = w;
                    }
                }
                "height" => {
                    if let Ok(h) = v.trim().parse::<u32>() {
                        profile.height = h;
                    }
                }
                "compositor" => {
                    profile.compositor = FyreCompositor::from_wire(v);
                }
                "theme" => {
                    if !v.trim().is_empty() {
                        profile.theme = Some(v.clone());
                    }
                }
                "tiling" => {
                    profile.tiling = parse_bool_token(v);
                }
                "gpu" => {
                    profile.gpu = FyreGpuBackend::from_wire(v);
                }
                "refresh-rate" => {
                    profile.refresh_rate = v.trim().parse::<u16>().ok();
                }
                "cols" => {
                    profile.cols = v.trim().parse::<u16>().ok();
                }
                "rows" => {
                    profile.rows = v.trim().parse::<u16>().ok();
                }
                "color-depth" => {
                    profile.color_depth = FyreColorDepth::from_wire(v);
                }
                "unicode" => {
                    profile.unicode = parse_bool_token(v);
                }
                "mouse" => {
                    profile.mouse = parse_bool_token(v);
                }
                _ => {
                    profile.extra_params.insert(k.clone(), v.clone());
                }
            }
        }
        profile
    }
}

/// Top-level convenience wrapper for [`FyreClientProfile::parse_accept_header`].
#[must_use]
pub fn parse_accept_header(header: &str, dialect_filter: &str) -> Option<FyreClientProfile> {
    FyreClientProfile::parse_accept_header(header, dialect_filter)
}

/// Validates that `dialect` conforms to the single-token rule `^[a-z][a-z0-9-]*$` (`SPEC.md` §2.1).
#[must_use]
pub fn is_valid_dialect_token(dialect: &str) -> bool {
    let mut bytes = dialect.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parses an OSC-11 terminal background color query response (e.g., `\x1b]11;rgb:ffff/ffff/ffff\x07`
/// or `\x1b]11;rgb:1e1e/2929/3b3b\x1b\\`) into [`FyreColorScheme::Light`] or [`FyreColorScheme::Dark`]
/// using BT.709 relative luminance.
#[must_use]
pub fn parse_osc11_rgb_response(raw: &str) -> Option<FyreColorScheme> {
    let idx = raw.find("rgb:")?;
    let rest = &raw[idx + 4..];
    let end = rest
        .find(|c: char| c == '\x07' || c == '\x1b' || c.is_ascii_whitespace())
        .unwrap_or(rest.len());
    let spec = &rest[..end];
    let mut parts = spec.split('/');
    let r = parse_osc_channel(parts.next()?)?;
    let g = parse_osc_channel(parts.next()?)?;
    let b = parse_osc_channel(parts.next()?)?;
    let luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    if luminance >= 0.5 {
        Some(FyreColorScheme::Light)
    } else {
        Some(FyreColorScheme::Dark)
    }
}

fn parse_osc_channel(hex: &str) -> Option<f64> {
    let trimmed = hex.trim();
    if trimmed.is_empty() || trimmed.len() > 4 {
        return None;
    }
    let val = u32::from_str_radix(trimmed, 16).ok()?;
    let max_val = (1u32 << (trimmed.len() * 4)) - 1;
    if max_val == 0 {
        None
    } else {
        Some(f64::from(val) / f64::from(max_val))
    }
}

/// Parses a terminal `COLORFGBG` environment variable (e.g., `"15;0"` => Dark, `"0;15"` => Light).
#[must_use]
pub fn parse_colorfgbg(raw: &str) -> Option<FyreColorScheme> {
    let bg_token = raw.trim().rsplit(';').next()?.trim();
    let bg = bg_token.parse::<u8>().ok()?;
    match bg {
        0..=6 | 8 => Some(FyreColorScheme::Dark),
        7 | 9..=15 => Some(FyreColorScheme::Light),
        _ => None,
    }
}

/// Resolves terminal color scheme with priority:
/// `FYRE_COLOR_SCHEME` > optional OSC-11 probe result > `COLORFGBG` > [`FyreColorScheme::Dark`].
#[must_use]
pub fn resolve_color_scheme_with_osc11(osc11_result: Option<FyreColorScheme>) -> FyreColorScheme {
    env::var("FYRE_COLOR_SCHEME")
        .ok()
        .and_then(|v| FyreColorScheme::from_wire(&v))
        .or(osc11_result)
        .or_else(|| env::var("COLORFGBG").ok().and_then(|v| parse_colorfgbg(&v)))
        .unwrap_or(FyreColorScheme::Dark)
}

fn normalize_dialect(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        "fyre".to_owned()
    } else {
        trimmed
    }
}

const fn default_os_version(target: FyreTarget) -> &'static str {
    match target {
        FyreTarget::Macos => "15.0",
        FyreTarget::Linux | FyreTarget::Omarchy => "6.12",
        FyreTarget::Windows => "11.0",
        _ => "1.0",
    }
}

fn parse_bool_token(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

/// Normalizes a POSIX locale string (e.g. `"en_US.UTF-8"` -> `"en-US"`).
#[must_use]
pub fn normalize_locale(raw: &str) -> String {
    let base = raw
        .split('.')
        .next()
        .unwrap_or(raw)
        .split('@')
        .next()
        .unwrap_or(raw)
        .trim();
    if base.is_empty() || base.eq_ignore_ascii_case("C") || base.eq_ignore_ascii_case("POSIX") {
        "en-US".to_owned()
    } else {
        base.replace('_', "-")
    }
}
