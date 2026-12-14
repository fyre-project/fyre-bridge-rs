//! Complete raw C ABI bindings and zero-unwind RAII wrappers for the shared Zig
//! `crane-mock` (`v0.3.0`, `include/crane_mock.h`) static library.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr;
use std::slice;

pub const CRANE_MOCK_ABI_VERSION: u32 = 1;
pub const CRANE_MOCK_WIRE_VERSION: u32 = 1;
pub const CRANE_MOCK_WIRE_MAGIC: u32 = 0x4659_5201;

pub const CRANE_MOCK_OK: c_int = 0;
pub const CRANE_MOCK_ERR_INVALID_ARGUMENT: c_int = 1;
pub const CRANE_MOCK_ERR_NO_SUCH_TAB: c_int = 2;
pub const CRANE_MOCK_ERR_OUT_OF_MEMORY: c_int = 3;
pub const CRANE_MOCK_ERR_PARSE_FAILED: c_int = 4;
pub const CRANE_MOCK_ERR_NAVIGATION_FAILED: c_int = 5;
pub const CRANE_MOCK_ERR_SHUTDOWN: c_int = 6;
pub const CRANE_MOCK_ERR_INTERNAL: c_int = 7;

pub const CRANE_HOST_MODE_LOCAL_VML: u32 = 0;
pub const CRANE_HOST_MODE_PROGRAMMATIC: u32 = 1;

pub const CRANE_WIRE_KIND_SUBTREE_NODE: u32 = 1;
pub const CRANE_WIRE_KIND_RENDER_COMMIT: u32 = 2;
pub const CRANE_WIRE_KIND_INPUT_EVENT: u32 = 3;
pub const CRANE_WIRE_KIND_NAVIGATION_EVENT: u32 = 4;
pub const CRANE_WIRE_KIND_CLIENT_PROFILE: u32 = 5;
pub const CRANE_WIRE_KIND_DIALECT_MANIFEST: u32 = 6;

pub const CRANE_EVENT_RENDER_COMMIT: u32 = 1;
pub const CRANE_EVENT_NAVIGATION: u32 = 2;
pub const CRANE_EVENT_DIALOG_REQUEST: u32 = 3;
pub const CRANE_EVENT_CONSOLE: u32 = 4;
pub const CRANE_EVENT_NAVIGATION_FAILURE: u32 = 5;
pub const CRANE_EVENT_CONNECTION_STATE: u32 = 6;
pub const CRANE_EVENT_FONT_FACE: u32 = 7;

pub const CRANE_QUERY_SUMMARY: u32 = 1;
pub const CRANE_QUERY_OPEN_TABS: u32 = 2;
pub const CRANE_QUERY_TAB_TREE: u32 = 3;
pub const CRANE_QUERY_TAB_HISTORY: u32 = 4;
pub const CRANE_QUERY_LAST_ACCEPT_HEADER: u32 = 5;
pub const CRANE_QUERY_RECORDED_INPUTS: u32 = 6;
pub const CRANE_QUERY_RECORDED_NAVS: u32 = 7;
pub const CRANE_QUERY_RECORDED_DIALOGS: u32 = 8;
pub const CRANE_QUERY_RECORDED_PROFILES: u32 = 9;
pub const CRANE_QUERY_RECORDED_REACHABILITY: u32 = 10;
pub const CRANE_QUERY_RECORDED_PREFS: u32 = 11;
pub const CRANE_QUERY_RECORDED_MEMORY: u32 = 12;
pub const CRANE_QUERY_CAPABILITY_IDS: u32 = 13;
pub const CRANE_QUERY_DIALECT_MANIFEST: u32 = 14;
pub const CRANE_QUERY_DEVTOOLS_INFO: u32 = 15;

/// Opaque handle to a stateful `crane_mock_host_t`.
#[repr(C)]
pub struct CraneMockHost {
    _private: [u8; 0],
}

/// Opaque handle to a thread-safe `crane_geometry_t`.
#[repr(C)]
pub struct CraneGeometry {
    _private: [u8; 0],
}

/// C-ABI rect matching `crane_rect_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct CraneRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// C-ABI scroll metrics matching `crane_scroll_metrics_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct CraneScrollMetrics {
    pub offset_x: f64,
    pub offset_y: f64,
    pub content_width: f64,
    pub content_height: f64,
    pub viewport_width: f64,
    pub viewport_height: f64,
}

/// C-ABI viewport metrics matching `crane_viewport_metrics_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct CraneViewportMetrics {
    pub width: f64,
    pub height: f64,
    pub scale_factor: f64,
    pub refresh_rate_hz: f64,
}

/// Borrowed byte slice matching `crane_bytes_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CraneBytes {
    pub ptr: *const u8,
    pub len: usize,
}

impl CraneBytes {
    #[must_use]
    pub const fn empty() -> Self {
        Self { ptr: ptr::null(), len: 0 }
    }

    #[must_use]
    pub const fn from_slice(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            Self::empty()
        } else {
            Self { ptr: bytes.as_ptr(), len: bytes.len() }
        }
    }

    #[must_use]
    pub const fn from_str(text: &str) -> Self {
        Self::from_slice(text.as_bytes())
    }

    /// Views a valid borrowed `crane_bytes_t` passed by C as a Rust byte slice.
    ///
    /// # Safety
    /// When `self.len > 0`, `self.ptr` must point to `self.len` readable bytes valid for `'a`.
    #[must_use]
    pub unsafe fn as_slice<'a>(self) -> &'a [u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `self.ptr` is valid for `self.len` bytes for `'a`.
            unsafe { slice::from_raw_parts(self.ptr, self.len) }
        }
    }
}

/// Owned byte buffer returned by `crane_mock_*` matching `crane_owned_bytes_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CraneOwnedBytes {
    pub ptr: *mut u8,
    pub len: usize,
}

impl CraneOwnedBytes {
    #[must_use]
    pub const fn empty() -> Self {
        Self { ptr: ptr::null_mut(), len: 0 }
    }
}

/// RAII guard for a `crane_owned_bytes_t` buffer freeing via `crane_bytes_free` on `Drop`.
pub struct OwnedBytes(CraneOwnedBytes);

impl OwnedBytes {
    #[must_use]
    pub const fn from_raw(raw: CraneOwnedBytes) -> Self {
        Self(raw)
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        if self.0.ptr.is_null() || self.0.len == 0 {
            &[]
        } else {
            // SAFETY: `crane-mock` allocated `self.0.len` initialized bytes until `Drop`.
            unsafe { slice::from_raw_parts(self.0.ptr, self.0.len) }
        }
    }

    #[must_use]
    pub fn to_string_lossy(&self) -> String {
        String::from_utf8_lossy(self.as_slice()).into_owned()
    }
}

impl Drop for OwnedBytes {
    fn drop(&mut self) {
        if !self.0.ptr.is_null() && self.0.len > 0 {
            // SAFETY: Buffer was allocated by `crane-mock` and is freed exactly once here.
            unsafe { crane_bytes_free(self.0) };
            self.0 = CraneOwnedBytes::empty();
        }
    }
}

/// Allocates a `CraneOwnedBytes` buffer via `crane_alloc_bytes` and copies `bytes` into it.
#[must_use]
pub fn alloc_crane_bytes(bytes: &[u8]) -> CraneOwnedBytes {
    if bytes.is_empty() {
        return CraneOwnedBytes::empty();
    }
    // SAFETY: `crane_alloc_bytes` allocates `bytes.len()` writable bytes or returns `{NULL, 0}`.
    let out = unsafe { crane_alloc_bytes(bytes.len()) };
    if out.ptr.is_null() || out.len < bytes.len() {
        if !out.ptr.is_null() && out.len > 0 {
            // SAFETY: Free unexpectedly short buffer.
            unsafe { crane_bytes_free(out) };
        }
        return CraneOwnedBytes::empty();
    }
    // SAFETY: `out.ptr` is valid for `bytes.len()` non-overlapping writable bytes.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), out.ptr, bytes.len()) };
    out
}

pub type CraneSupportsProbeFn =
    unsafe extern "C" fn(ctx: *mut c_void, modifier_statement: CraneBytes) -> bool;
pub type CraneMockEventFn =
    unsafe extern "C" fn(ctx: *mut c_void, kind: u32, tab_id: u64, payload: CraneBytes);
pub type CraneDynamicRouteFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    url: CraneBytes,
    accept_header: CraneBytes,
    parsed_profile_wire: CraneBytes,
) -> CraneOwnedBytes;
pub type CraneDestroyCtxFn = unsafe extern "C" fn(ctx: *mut c_void);
pub type CraneInputHookFn =
    unsafe extern "C" fn(ctx: *mut c_void, tab_id: u64, input_event_wire: CraneBytes);
pub type CraneDialogHookFn =
    unsafe extern "C" fn(ctx: *mut c_void, request_id: u64, dialog_response_wire: CraneBytes);
pub type CraneProfileHookFn = unsafe extern "C" fn(ctx: *mut c_void, profile_wire: CraneBytes);
pub type CraneCapabilityInvokeFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    capability_id: CraneBytes,
    method: CraneBytes,
    payload_json: CraneBytes,
) -> CraneOwnedBytes;
pub type CraneNativeFunctionFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    tab_id: u64,
    node_id: u64,
    function_name: CraneBytes,
    argument_json: CraneBytes,
) -> CraneOwnedBytes;

#[repr(C)]
pub struct CraneMockHostOptions {
    pub struct_size: u32,
    pub mode: u32,
    pub dialect: CraneBytes,
    pub on_event: Option<CraneMockEventFn>,
    pub event_ctx: *mut c_void,
}

#[allow(dead_code)]
unsafe extern "C" {
    pub fn crane_bytes_free(bytes: CraneOwnedBytes);
    pub fn crane_alloc_bytes(len: usize) -> CraneOwnedBytes;
    pub fn crane_mock_version() -> *const c_char;

    pub fn crane_vml_parse(
        vml: CraneBytes,
        io_next_node_id: *mut u64,
        extract_envelope: bool,
        out_wire: *mut CraneOwnedBytes,
        out_err: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_vml_parse_ex(
        vml: CraneBytes,
        io_next_node_id: *mut u64,
        extract_envelope: bool,
        out_wire: *mut CraneOwnedBytes,
        out_err: *mut CraneOwnedBytes,
        out_err_line: *mut u32,
        out_err_col: *mut u32,
    ) -> c_int;
    pub fn crane_vml_serialize(node_wire: CraneBytes, out_vml: *mut CraneOwnedBytes) -> c_int;

    pub fn crane_vss_strip_comments(css: CraneBytes, out_clean: *mut CraneOwnedBytes) -> c_int;
    pub fn crane_vss_resolve_url(
        raw_url: CraneBytes,
        base_url: CraneBytes,
        out_resolved: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_vss_resolve_url_ex(
        raw_url: CraneBytes,
        base_url: CraneBytes,
        allow_data_scheme: bool,
        out_resolved: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_vss_parse(
        css: CraneBytes,
        base_url: CraneBytes,
        out_wire: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_vss_parse_inline_style(
        style_text: CraneBytes,
        out_wire: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_vss_resolve(
        request_wire: CraneBytes,
        probe_fn: Option<CraneSupportsProbeFn>,
        probe_ctx: *mut c_void,
        out_wire: *mut CraneOwnedBytes,
    ) -> c_int;

    pub fn crane_accept_parse(
        header: CraneBytes,
        dialect_filter: CraneBytes,
        out_profile_wire: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_accept_parse_detailed(
        header: CraneBytes,
        dialect_filter: CraneBytes,
        out_profile_wire: *mut CraneOwnedBytes,
        out_quality: *mut f64,
    ) -> c_int;
    pub fn crane_accept_format(
        profile_wire: CraneBytes,
        out_header: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_wire_to_json(
        kind: u32,
        wire: CraneBytes,
        out_json: *mut CraneOwnedBytes,
    ) -> c_int;

    // ---- All 14 Thread-Safe GeometrySnapshot C ABI functions ----
    pub fn crane_geometry_create() -> *mut CraneGeometry;
    pub fn crane_geometry_destroy(g: *mut CraneGeometry);
    pub fn crane_geometry_reset(g: *mut CraneGeometry);
    pub fn crane_geometry_update_node(
        g: *mut CraneGeometry,
        node_id: u64,
        frame: CraneRect,
        is_rendered: bool,
        z_order: i64,
        has_scroll: bool,
        scroll: CraneScrollMetrics,
        has_rendered_text: bool,
        rendered_text: CraneBytes,
    );
    pub fn crane_geometry_update_scroll(
        g: *mut CraneGeometry,
        node_id: u64,
        metrics: CraneScrollMetrics,
    );
    pub fn crane_geometry_remove_node(g: *mut CraneGeometry, node_id: u64);
    pub fn crane_geometry_update_viewport(g: *mut CraneGeometry, viewport: CraneViewportMetrics);
    pub fn crane_geometry_get_viewport(g: *mut CraneGeometry) -> CraneViewportMetrics;
    pub fn crane_geometry_hit_test(
        g: *mut CraneGeometry,
        x: f64,
        y: f64,
        out_node_id: *mut u64,
    ) -> bool;
    pub fn crane_geometry_get_layout_box(
        g: *mut CraneGeometry,
        node_id: u64,
        out_rect: *mut CraneRect,
    ) -> bool;
    pub fn crane_geometry_is_rendered(g: *mut CraneGeometry, node_id: u64) -> bool;
    pub fn crane_geometry_get_scroll(
        g: *mut CraneGeometry,
        node_id: u64,
        out_scroll: *mut CraneScrollMetrics,
    ) -> bool;
    pub fn crane_geometry_get_rendered_text(
        g: *mut CraneGeometry,
        node_id: u64,
        out_text: *mut CraneOwnedBytes,
    ) -> bool;
    pub fn crane_geometry_tracked_count(g: *mut CraneGeometry) -> usize;

    // ---- Stateful Mock Host Engine ----
    pub fn crane_mock_host_create(options: *const CraneMockHostOptions) -> *mut CraneMockHost;
    pub fn crane_mock_host_destroy(host: *mut CraneMockHost);
    pub fn crane_mock_host_set_delegate(
        host: *mut CraneMockHost,
        on_event: Option<CraneMockEventFn>,
        event_ctx: *mut c_void,
    );
    pub fn crane_mock_host_start(host: *mut CraneMockHost) -> c_int;
    pub fn crane_mock_host_shutdown(host: *mut CraneMockHost);
    pub fn crane_mock_host_register_route(
        host: *mut CraneMockHost,
        path_or_url: CraneBytes,
        vml: CraneBytes,
        offline_cached: bool,
    ) -> c_int;
    pub fn crane_mock_host_register_dynamic_route(
        host: *mut CraneMockHost,
        path_or_url: CraneBytes,
        handler: Option<CraneDynamicRouteFn>,
        handler_ctx: *mut c_void,
        destroy_ctx: Option<CraneDestroyCtxFn>,
        offline_cached: bool,
    ) -> c_int;
    pub fn crane_mock_host_register_failing_route(
        host: *mut CraneMockHost,
        path_or_url: CraneBytes,
        has_status_code: bool,
        status_code: i32,
        message: CraneBytes,
        is_offline: bool,
    ) -> c_int;
    pub fn crane_mock_host_register_stylesheet(
        host: *mut CraneMockHost,
        path_or_url: CraneBytes,
        content_type: CraneBytes,
        body: CraneBytes,
        offline_cached: bool,
    ) -> c_int;
    pub fn crane_mock_host_register_failing_stylesheet(
        host: *mut CraneMockHost,
        path_or_url: CraneBytes,
        status_code: i32,
        message: CraneBytes,
    ) -> c_int;
    pub fn crane_mock_host_unregister_stylesheet(host: *mut CraneMockHost, path_or_url: CraneBytes);

    pub fn crane_mock_host_set_input_hook(
        host: *mut CraneMockHost,
        hook: Option<CraneInputHookFn>,
        ctx: *mut c_void,
        destroy_ctx: Option<CraneDestroyCtxFn>,
    );
    pub fn crane_mock_host_set_dialog_hook(
        host: *mut CraneMockHost,
        hook: Option<CraneDialogHookFn>,
        ctx: *mut c_void,
        destroy_ctx: Option<CraneDestroyCtxFn>,
    );
    pub fn crane_mock_host_set_profile_hook(
        host: *mut CraneMockHost,
        hook: Option<CraneProfileHookFn>,
        ctx: *mut c_void,
        destroy_ctx: Option<CraneDestroyCtxFn>,
    );
    pub fn crane_mock_host_set_capability_hook(
        host: *mut CraneMockHost,
        hook: Option<CraneCapabilityInvokeFn>,
        ctx: *mut c_void,
        destroy_ctx: Option<CraneDestroyCtxFn>,
    );
    pub fn crane_mock_host_invoke_capability(
        host: *mut CraneMockHost,
        capability_id: CraneBytes,
        method: CraneBytes,
        payload_json: CraneBytes,
        out_result_json: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_mock_host_set_native_function_hook(
        host: *mut CraneMockHost,
        hook: Option<CraneNativeFunctionFn>,
        ctx: *mut c_void,
        destroy_ctx: Option<CraneDestroyCtxFn>,
    );
    pub fn crane_mock_host_invoke_native_function(
        host: *mut CraneMockHost,
        tab_id: u64,
        node_id: u64,
        function_name: CraneBytes,
        argument_json: CraneBytes,
        out_result_json: *mut CraneOwnedBytes,
    ) -> c_int;

    pub fn crane_mock_host_create_tab(
        host: *mut CraneMockHost,
        initial_url: CraneBytes,
        out_tab_id: *mut u64,
    ) -> c_int;
    pub fn crane_mock_host_close_tab(host: *mut CraneMockHost, tab_id: u64);
    pub fn crane_mock_host_navigate(host: *mut CraneMockHost, tab_id: u64, url: CraneBytes);
    pub fn crane_mock_host_reload(host: *mut CraneMockHost, tab_id: u64);
    pub fn crane_mock_host_go_history(host: *mut CraneMockHost, tab_id: u64, delta: i64);
    pub fn crane_mock_host_request_resync(host: *mut CraneMockHost, tab_id: u64);
    pub fn crane_mock_host_dispatch_input(
        host: *mut CraneMockHost,
        tab_id: u64,
        input_wire: CraneBytes,
    );
    pub fn crane_mock_host_respond_dialog(
        host: *mut CraneMockHost,
        request_id: u64,
        response_wire: CraneBytes,
    );
    pub fn crane_mock_host_load_vml(
        host: *mut CraneMockHost,
        tab_id: u64,
        url: CraneBytes,
        vml: CraneBytes,
        out_commit_wire: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_mock_host_load_vml_ex(
        host: *mut CraneMockHost,
        tab_id: u64,
        url: CraneBytes,
        vml: CraneBytes,
        presentation_hint: u8,
        out_commit_wire: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_mock_host_allocate_node_ids(
        host: *mut CraneMockHost,
        tab_id: u64,
        count: u64,
        out_base_id: *mut u64,
    ) -> c_int;
    pub fn crane_mock_host_emit_ops(
        host: *mut CraneMockHost,
        tab_id: u64,
        ops_wire: CraneBytes,
        has_explicit_sequence: bool,
        explicit_sequence: u64,
        out_commit_wire: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_mock_host_emit_commit(host: *mut CraneMockHost, commit_wire: CraneBytes);
    pub fn crane_mock_host_emit_navigation(host: *mut CraneMockHost, nav_wire: CraneBytes);
    pub fn crane_mock_host_emit_navigation_failure(
        host: *mut CraneMockHost,
        tab_id: u64,
        failure_wire: CraneBytes,
    );
    pub fn crane_mock_host_emit_dialog(host: *mut CraneMockHost, dialog_wire: CraneBytes);
    pub fn crane_mock_host_emit_console(
        host: *mut CraneMockHost,
        level: u8,
        message: CraneBytes,
    );
    pub fn crane_mock_host_emit_font_face(host: *mut CraneMockHost, font_face_wire: CraneBytes);
    pub fn crane_mock_host_simulate_connection_state(
        host: *mut CraneMockHost,
        tab_id: u64,
        state_wire: CraneBytes,
    );
    pub fn crane_mock_host_set_client_profile(host: *mut CraneMockHost, profile_wire: CraneBytes);
    pub fn crane_mock_host_set_dialect_capabilities(
        host: *mut CraneMockHost,
        capabilities_wire: CraneBytes,
        probe_fn: Option<CraneSupportsProbeFn>,
        probe_ctx: *mut c_void,
        destroy_ctx: Option<CraneDestroyCtxFn>,
    );
    pub fn crane_mock_host_register_dialect_manifest(
        host: *mut CraneMockHost,
        manifest_wire: CraneBytes,
    ) -> c_int;
    pub fn crane_mock_host_start_devtools(
        host: *mut CraneMockHost,
        options_wire: CraneBytes,
        out_info_wire: *mut CraneOwnedBytes,
    ) -> c_int;
    pub fn crane_mock_host_stop_devtools(host: *mut CraneMockHost);
    pub fn crane_mock_host_set_simulated_offline(host: *mut CraneMockHost, offline: bool);
    pub fn crane_mock_host_is_simulated_offline(host: *mut CraneMockHost) -> bool;
    pub fn crane_mock_host_set_network_reachability(
        host: *mut CraneMockHost,
        reachability_wire: CraneBytes,
    );
    pub fn crane_mock_host_set_visibility(host: *mut CraneMockHost, tab_id: u64, visible: bool);
    pub fn crane_mock_host_set_viewport(
        host: *mut CraneMockHost,
        tab_id: u64,
        metrics: CraneViewportMetrics,
    );
    pub fn crane_mock_host_set_css_env(
        host: *mut CraneMockHost,
        tab_id: u64,
        css_env_wire: CraneBytes,
    );
    pub fn crane_mock_host_set_preferences(host: *mut CraneMockHost, prefs_wire: CraneBytes);
    pub fn crane_mock_host_notify_layout_updated(host: *mut CraneMockHost, tab_id: u64);
    pub fn crane_mock_host_notify_memory_pressure(host: *mut CraneMockHost, level: u8);
    pub fn crane_mock_host_flush_storage(host: *mut CraneMockHost);
    pub fn crane_mock_host_register_capability_id(
        host: *mut CraneMockHost,
        capability_id: CraneBytes,
    );
    pub fn crane_mock_host_unregister_capability_id(
        host: *mut CraneMockHost,
        capability_id: CraneBytes,
    );
    pub fn crane_mock_host_query(
        host: *mut CraneMockHost,
        query_kind: u32,
        tab_id: u64,
        out_wire: *mut CraneOwnedBytes,
    ) -> c_int;
}

/// Error returned from `crane_vml_parse_ex`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmlFfiError {
    pub message: String,
    pub line: u32,
    pub col: u32,
}

#[must_use]
pub fn mock_version() -> &'static str {
    // SAFETY: `crane_mock_version` returns a static NUL-terminated ASCII string.
    unsafe {
        let ptr = crane_mock_version();
        if ptr.is_null() {
            ""
        } else {
            CStr::from_ptr(ptr).to_str().unwrap_or("")
        }
    }
}

pub fn wire_to_json(kind: u32, wire: &[u8]) -> Result<String, c_int> {
    let mut out = CraneOwnedBytes::empty();
    // SAFETY: `wire` and `out` are valid for the duration of the call.
    let status = unsafe { crane_wire_to_json(kind, CraneBytes::from_slice(wire), &mut out) };
    let guard = OwnedBytes::from_raw(out);
    if status == CRANE_MOCK_OK {
        Ok(guard.to_string_lossy())
    } else {
        Err(status)
    }
}

pub fn vml_parse_ex(
    vml: &str,
    next_node_id: &mut u64,
    extract_envelope: bool,
) -> Result<OwnedBytes, VmlFfiError> {
    let (mut out_wire, mut out_err) = (CraneOwnedBytes::empty(), CraneOwnedBytes::empty());
    let (mut line, mut col) = (0u32, 0u32);
    // SAFETY: Output pointers are valid stack locals; `vml` lives for the call.
    let status = unsafe {
        crane_vml_parse_ex(
            CraneBytes::from_str(vml),
            next_node_id,
            extract_envelope,
            &mut out_wire,
            &mut out_err,
            &mut line,
            &mut col,
        )
    };
    let (wire_guard, err_guard) = (OwnedBytes::from_raw(out_wire), OwnedBytes::from_raw(out_err));
    if status == CRANE_MOCK_OK {
        Ok(wire_guard)
    } else {
        Err(VmlFfiError { message: err_guard.to_string_lossy(), line, col })
    }
}

pub fn vml_serialize(node_wire: &[u8]) -> Result<String, c_int> {
    let mut out = CraneOwnedBytes::empty();
    // SAFETY: `node_wire` and `out` are valid for the call.
    let status = unsafe { crane_vml_serialize(CraneBytes::from_slice(node_wire), &mut out) };
    let guard = OwnedBytes::from_raw(out);
    if status == CRANE_MOCK_OK {
        Ok(guard.to_string_lossy())
    } else {
        Err(status)
    }
}

pub fn vss_strip_comments(css: &str) -> Result<String, c_int> {
    let mut out = CraneOwnedBytes::empty();
    // SAFETY: `css` and `out` are valid for the call.
    let status = unsafe { crane_vss_strip_comments(CraneBytes::from_str(css), &mut out) };
    let guard = OwnedBytes::from_raw(out);
    if status == CRANE_MOCK_OK {
        Ok(guard.to_string_lossy())
    } else {
        Err(status)
    }
}

#[must_use]
pub fn vss_resolve_url_ex(raw_url: &str, base_url: &str, allow_data: bool) -> Option<String> {
    let mut out = CraneOwnedBytes::empty();
    // SAFETY: Slices and out-pointer are valid for the call.
    let status = unsafe {
        crane_vss_resolve_url_ex(
            CraneBytes::from_str(raw_url),
            CraneBytes::from_str(base_url),
            allow_data,
            &mut out,
        )
    };
    let guard = OwnedBytes::from_raw(out);
    (status == CRANE_MOCK_OK).then(|| guard.to_string_lossy())
}

pub fn vss_parse(css: &str, base_url: &str) -> Result<OwnedBytes, c_int> {
    let mut out = CraneOwnedBytes::empty();
    // SAFETY: Slices and out-pointer are valid for the call.
    let status = unsafe {
        crane_vss_parse(CraneBytes::from_str(css), CraneBytes::from_str(base_url), &mut out)
    };
    let guard = OwnedBytes::from_raw(out);
    if status == CRANE_MOCK_OK {
        Ok(guard)
    } else {
        Err(status)
    }
}

pub fn vss_parse_inline_style(style_text: &str) -> Result<OwnedBytes, c_int> {
    let mut out = CraneOwnedBytes::empty();
    // SAFETY: Slice and out-pointer are valid for the call.
    let status = unsafe { crane_vss_parse_inline_style(CraneBytes::from_str(style_text), &mut out) };
    let guard = OwnedBytes::from_raw(out);
    if status == CRANE_MOCK_OK {
        Ok(guard)
    } else {
        Err(status)
    }
}

struct StackProbeCtx<'a> {
    func: &'a dyn Fn(&str) -> bool,
}

unsafe extern "C" fn stack_probe_trampoline(ctx: *mut c_void, stmt: CraneBytes) -> bool {
    if ctx.is_null() {
        return false;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` is a shared pointer to a live `StackProbeCtx` for this synchronous call.
        let state = unsafe { &*(ctx.cast::<StackProbeCtx<'_>>()) };
        // SAFETY: `stmt` is borrowed for the duration of the callback.
        std::str::from_utf8(unsafe { stmt.as_slice() }).is_ok_and(|t| (state.func)(t))
    }))
    .unwrap_or(false)
}

pub fn vss_resolve(
    request_wire: &[u8],
    probe: Option<&dyn Fn(&str) -> bool>,
) -> Result<OwnedBytes, c_int> {
    let mut out = CraneOwnedBytes::empty();
    let status = if let Some(func) = probe {
        let ctx = StackProbeCtx { func };
        // SAFETY: `ctx` outlives the synchronous `crane_vss_resolve` call and is only read.
        unsafe {
            crane_vss_resolve(
                CraneBytes::from_slice(request_wire),
                Some(stack_probe_trampoline),
                (&raw const ctx).cast_mut().cast::<c_void>(),
                &mut out,
            )
        }
    } else {
        // SAFETY: Slice and out-pointer are valid for the call.
        unsafe {
            crane_vss_resolve(
                CraneBytes::from_slice(request_wire),
                None,
                ptr::null_mut(),
                &mut out,
            )
        }
    };
    let guard = OwnedBytes::from_raw(out);
    if status == CRANE_MOCK_OK {
        Ok(guard)
    } else {
        Err(status)
    }
}

#[must_use]
pub fn accept_parse_detailed(header: &str, dialect_filter: &str) -> Option<(OwnedBytes, f64)> {
    let mut out = CraneOwnedBytes::empty();
    let mut quality = 0.0f64;
    // SAFETY: Slices and out-pointers are valid for the call.
    let status = unsafe {
        crane_accept_parse_detailed(
            CraneBytes::from_str(header),
            CraneBytes::from_str(dialect_filter),
            &mut out,
            &mut quality,
        )
    };
    let guard = OwnedBytes::from_raw(out);
    (status == CRANE_MOCK_OK).then_some((guard, quality))
}

pub fn accept_format(profile_wire: &[u8]) -> Result<String, c_int> {
    let mut out = CraneOwnedBytes::empty();
    // SAFETY: Slice and out-pointer are valid for the call.
    let status = unsafe { crane_accept_format(CraneBytes::from_slice(profile_wire), &mut out) };
    let guard = OwnedBytes::from_raw(out);
    if status == CRANE_MOCK_OK {
        Ok(guard.to_string_lossy())
    } else {
        Err(status)
    }
}
