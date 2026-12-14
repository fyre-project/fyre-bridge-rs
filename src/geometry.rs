//! Lifecycle-locked, thread-safe RAII wrapper over all 14 `crane_geometry_*` C ABI functions
//! from `crane-mock` `v0.3.0`, plus physical CSS Environment Variables Level 1 [`FyreCssEnv`].

use std::fmt;
use std::ptr::NonNull;
use std::sync::{PoisonError, RwLock};

use crate::ffi::{
    self, CraneBytes, CraneGeometry, CraneOwnedBytes, CraneRect, CraneScrollMetrics,
    CraneViewportMetrics, OwnedBytes,
};
use crate::types::FyreNodeId;

/// Screen-space layout bounding rectangle in logical coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct FyreRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl FyreRect {
    /// Constructs a new [`FyreRect`].
    #[must_use]
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self { x, y, width, height }
    }

    pub(crate) const fn to_ffi(self) -> CraneRect {
        CraneRect { x: self.x, y: self.y, width: self.width, height: self.height }
    }

    pub(crate) const fn from_ffi(r: CraneRect) -> Self {
        Self { x: r.x, y: r.y, width: r.width, height: r.height }
    }
}

/// Scroll offset and content/viewport dimensions for a scrollable node.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct FyreScrollMetrics {
    pub offset_x: f64,
    pub offset_y: f64,
    pub content_width: f64,
    pub content_height: f64,
    pub viewport_width: f64,
    pub viewport_height: f64,
}

impl FyreScrollMetrics {
    pub(crate) const fn to_ffi(self) -> CraneScrollMetrics {
        CraneScrollMetrics {
            offset_x: self.offset_x,
            offset_y: self.offset_y,
            content_width: self.content_width,
            content_height: self.content_height,
            viewport_width: self.viewport_width,
            viewport_height: self.viewport_height,
        }
    }

    pub(crate) const fn from_ffi(m: CraneScrollMetrics) -> Self {
        Self {
            offset_x: m.offset_x,
            offset_y: m.offset_y,
            content_width: m.content_width,
            content_height: m.content_height,
            viewport_width: m.viewport_width,
            viewport_height: m.viewport_height,
        }
    }
}

/// Viewport geometry metrics (logical width/height, backing scale factor, refresh rate).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FyreViewportMetrics {
    pub width: f64,
    pub height: f64,
    pub scale_factor: f64,
    pub refresh_rate_hz: f64,
}

impl Default for FyreViewportMetrics {
    fn default() -> Self {
        Self { width: 1280.0, height: 800.0, scale_factor: 1.0, refresh_rate_hz: 60.0 }
    }
}

impl FyreViewportMetrics {
    pub(crate) const fn to_ffi(self) -> CraneViewportMetrics {
        CraneViewportMetrics {
            width: self.width,
            height: self.height,
            scale_factor: self.scale_factor,
            refresh_rate_hz: self.refresh_rate_hz,
        }
    }

    pub(crate) const fn from_ffi(v: CraneViewportMetrics) -> Self {
        Self {
            width: v.width,
            height: v.height,
            scale_factor: v.scale_factor,
            refresh_rate_hz: v.refresh_rate_hz,
        }
    }
}

/// Physical CSS Environment Variables Level 1 safe-area insets (TRBL, RTL-safe) and keyboard
/// height (`SPEC.md` §4.2, `crane-mock` `v0.3.0`).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct FyreCssEnv {
    pub safe_area_top: f64,
    pub safe_area_right: f64,
    pub safe_area_bottom: f64,
    pub safe_area_left: f64,
    pub keyboard_height: f64,
}

/// Spec-aligned alias for [`FyreCssEnv`].
pub type CssEnv = FyreCssEnv;

impl FyreCssEnv {
    /// Constructs a physical TRBL [`FyreCssEnv`].
    #[must_use]
    pub const fn new(
        safe_area_top: f64,
        safe_area_right: f64,
        safe_area_bottom: f64,
        safe_area_left: f64,
        keyboard_height: f64,
    ) -> Self {
        Self {
            safe_area_top,
            safe_area_right,
            safe_area_bottom,
            safe_area_left,
            keyboard_height,
        }
    }
}

struct RawGeometry(NonNull<CraneGeometry>);

// SAFETY: `crane_geometry_t` is internally mutex-synchronized in Zig (`crane-mock/src/geometry.zig`).
unsafe impl Send for RawGeometry {}
unsafe impl Sync for RawGeometry {}

/// Thread-safe, lifecycle-locked RAII wrapper over Zig `crane-mock`'s `crane_geometry_t`
/// geometry & hit-test table (`SPEC.md` §3.6 & §4.3).
///
/// Regular operations take a shared read lock on the native handle while [`Self::destroy`] and
/// `Drop` acquire an exclusive write lock before freeing `crane_geometry_t`, preventing any
/// concurrent use-after-free race.
pub struct GeometrySnapshot {
    inner: RwLock<Option<RawGeometry>>,
}

impl fmt::Debug for GeometrySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeometrySnapshot")
            .field("destroyed", &self.is_destroyed())
            .field("tracked_count", &self.tracked_count())
            .field("viewport", &self.viewport())
            .finish()
    }
}

impl Default for GeometrySnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl GeometrySnapshot {
    /// Allocates a new thread-safe [`GeometrySnapshot`] via `crane_geometry_create`.
    #[must_use]
    pub fn new() -> Self {
        // SAFETY: Allocates a fresh `crane_geometry_t` handle owned by this wrapper.
        let raw = unsafe { ffi::crane_geometry_create() };
        let nn = NonNull::new(raw).expect("crane_geometry_create returned NULL");
        Self { inner: RwLock::new(Some(RawGeometry(nn))) }
    }

    fn with_raw<R>(&self, f: impl FnOnce(*mut CraneGeometry) -> R) -> Option<R> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(|ptr| f(ptr.0.as_ptr()))
    }

    /// Explicitly destroys the underlying `crane_geometry_t` handle under an exclusive write lock.
    /// Safe to call multiple times or concurrently with other methods.
    pub fn destroy(&self) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(raw) = guard.take() {
            // SAFETY: Exclusive write lock guarantees zero concurrent callers use `raw`.
            unsafe { ffi::crane_geometry_destroy(raw.0.as_ptr()) };
        }
    }

    /// Returns `true` if [`Self::destroy`] has already released the native handle.
    #[must_use]
    pub fn is_destroyed(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    /// Clears all tracked nodes from this geometry snapshot (`crane_geometry_reset`).
    pub fn reset(&self) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live for the duration of the call.
            unsafe { ffi::crane_geometry_reset(raw) };
        });
    }

    /// Records or updates a rendered node's rect, visibility, z-order, optional scroll
    /// metrics, and optional rendered text (`crane_geometry_update_node`).
    pub fn update_node(
        &self,
        node_id: FyreNodeId,
        frame: FyreRect,
        is_rendered: bool,
        z_order: i64,
        scroll: Option<FyreScrollMetrics>,
        rendered_text: Option<&str>,
    ) {
        let (has_scroll, scroll_ffi) = match scroll {
            Some(m) => (true, m.to_ffi()),
            None => (false, CraneScrollMetrics::default()),
        };
        let (has_text, text_bytes) = match rendered_text {
            Some(t) => (true, CraneBytes::from_str(t)),
            None => (false, CraneBytes::empty()),
        };
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live and `text_bytes` lives for the call.
            unsafe {
                ffi::crane_geometry_update_node(
                    raw,
                    node_id.0,
                    frame.to_ffi(),
                    is_rendered,
                    z_order,
                    has_scroll,
                    scroll_ffi,
                    has_text,
                    text_bytes,
                );
            }
        });
    }

    /// Updates scroll metrics for an already tracked node (`crane_geometry_update_scroll`).
    pub fn update_scroll(&self, node_id: FyreNodeId, metrics: FyreScrollMetrics) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_geometry_update_scroll(raw, node_id.0, metrics.to_ffi()) };
        });
    }

    /// Removes a single node from the geometry snapshot (`crane_geometry_remove_node`).
    pub fn remove_node(&self, node_id: FyreNodeId) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_geometry_remove_node(raw, node_id.0) };
        });
    }

    /// Updates the active viewport metrics (`crane_geometry_update_viewport`).
    pub fn update_viewport(&self, viewport: FyreViewportMetrics) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_geometry_update_viewport(raw, viewport.to_ffi()) };
        });
    }

    /// Queries the current viewport metrics (`crane_geometry_get_viewport`).
    #[must_use]
    pub fn viewport(&self) -> FyreViewportMetrics {
        self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            FyreViewportMetrics::from_ffi(unsafe { ffi::crane_geometry_get_viewport(raw) })
        })
        .unwrap_or_default()
    }

    /// Performs z-ordered hit-testing at `(x, y)` (`crane_geometry_hit_test`).
    #[must_use]
    pub fn hit_test(&self, x: f64, y: f64) -> Option<FyreNodeId> {
        self.with_raw(|raw| {
            let mut out_id = 0u64;
            // SAFETY: Read lock holds `raw` live and stack out-pointer is valid.
            let hit = unsafe { ffi::crane_geometry_hit_test(raw, x, y, &mut out_id) };
            hit.then_some(FyreNodeId(out_id))
        })
        .flatten()
    }

    /// Queries the screen-space layout box for `node_id` (`crane_geometry_get_layout_box`).
    #[must_use]
    pub fn layout_box(&self, node_id: FyreNodeId) -> Option<FyreRect> {
        self.with_raw(|raw| {
            let mut rect = CraneRect::default();
            // SAFETY: Read lock holds `raw` live and stack out-pointer is valid.
            let found = unsafe { ffi::crane_geometry_get_layout_box(raw, node_id.0, &mut rect) };
            found.then(|| FyreRect::from_ffi(rect))
        })
        .flatten()
    }

    /// Returns whether `node_id` was rendered in the latest frame (`crane_geometry_is_rendered`).
    #[must_use]
    pub fn is_rendered(&self, node_id: FyreNodeId) -> bool {
        self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_geometry_is_rendered(raw, node_id.0) }
        })
        .unwrap_or(false)
    }

    /// Queries scroll metrics for `node_id` (`crane_geometry_get_scroll`).
    #[must_use]
    pub fn scroll_metrics(&self, node_id: FyreNodeId) -> Option<FyreScrollMetrics> {
        self.with_raw(|raw| {
            let mut out = CraneScrollMetrics::default();
            // SAFETY: Read lock holds `raw` live and stack out-pointer is valid.
            let found = unsafe { ffi::crane_geometry_get_scroll(raw, node_id.0, &mut out) };
            found.then(|| FyreScrollMetrics::from_ffi(out))
        })
        .flatten()
    }

    /// Queries the captured rendered text for `node_id` (`crane_geometry_get_rendered_text`).
    #[must_use]
    pub fn rendered_text(&self, node_id: FyreNodeId) -> Option<String> {
        self.with_raw(|raw| {
            let mut out = CraneOwnedBytes::empty();
            // SAFETY: Read lock holds `raw` live and stack out-pointer is valid.
            let found =
                unsafe { ffi::crane_geometry_get_rendered_text(raw, node_id.0, &mut out) };
            let guard = OwnedBytes::from_raw(out);
            found.then(|| guard.to_string_lossy())
        })
        .flatten()
    }

    /// Returns the total number of tracked nodes (`crane_geometry_tracked_count`).
    #[must_use]
    pub fn tracked_count(&self) -> usize {
        self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_geometry_tracked_count(raw) }
        })
        .unwrap_or(0)
    }
}

impl Drop for GeometrySnapshot {
    fn drop(&mut self) {
        self.destroy();
    }
}
