//! Thread-safe, zero-unwind, Stacked-Borrows-clean [`CraneHostHandle`], [`FyreHost`] trait,
//! [`LocalVmlMockHost`] (mode 0), and [`ProgrammaticMockHost`] (mode 1) backed by `crane-mock` `v0.3.0`.
//!
//! Hardening guarantees:
//! - Every single `unsafe extern "C"` trampoline (`on_event`, `probe_fn`, `dynamic_route_fn`,
//!   `input_hook`, `dialog_hook`, `profile_hook`, `capability_invoke`, `native_function`, and
//!   `destroy_boxed_ctx<T>`) is wrapped in [`std::panic::catch_unwind`].
//! - Zero `Box<T>` aliasing pointers across FFI: `EventSink` is shared via `Arc::into_raw` and
//!   reclaimed via `Arc::from_raw` ONLY AFTER `crane_mock_host_destroy` completes under an
//!   exclusive write lock.
//! - Lifecycle-locked [`CraneHostHandle`] (`RwLock<Option<HostHandleInner>>`) prevents any race
//!   between concurrent FFI calls and [`CraneHostHandle::destroy`].
//! - Strictly unidirectional input dispatch (`InputEvent` tags `0..=6` ONLY).
//! - Origin-keyed lifecycle template synchronization across navigation events.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ffi::{c_int, c_void};
use std::fmt;
use std::ptr::{self, NonNull};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use crate::ffi::{
    self, CRANE_EVENT_CONNECTION_STATE, CRANE_EVENT_CONSOLE, CRANE_EVENT_DIALOG_REQUEST,
    CRANE_EVENT_FONT_FACE, CRANE_EVENT_NAVIGATION, CRANE_EVENT_NAVIGATION_FAILURE,
    CRANE_EVENT_RENDER_COMMIT, CRANE_HOST_MODE_LOCAL_VML, CRANE_HOST_MODE_PROGRAMMATIC,
    CRANE_MOCK_ERR_SHUTDOWN, CRANE_MOCK_OK, CRANE_QUERY_CAPABILITY_IDS, CRANE_QUERY_DEVTOOLS_INFO,
    CRANE_QUERY_DIALECT_MANIFEST, CRANE_QUERY_LAST_ACCEPT_HEADER, CRANE_QUERY_OPEN_TABS,
    CRANE_QUERY_RECORDED_DIALOGS, CRANE_QUERY_RECORDED_INPUTS, CRANE_QUERY_RECORDED_MEMORY,
    CRANE_QUERY_RECORDED_NAVS, CRANE_QUERY_RECORDED_PREFS, CRANE_QUERY_RECORDED_PROFILES,
    CRANE_QUERY_RECORDED_REACHABILITY, CRANE_QUERY_SUMMARY, CRANE_QUERY_TAB_HISTORY,
    CRANE_QUERY_TAB_TREE, CRANE_WIRE_KIND_DIALECT_MANIFEST, CraneBytes, CraneMockHost,
    CraneMockHostOptions, CraneOwnedBytes, OwnedBytes,
};
use crate::geometry::{FyreCssEnv, FyreViewportMetrics, GeometrySnapshot};
use crate::profile::FyreClientProfile;
use crate::types::{
    FyreConnectionState, FyreConsoleLevel, FyreConsoleMessage, FyreDevToolsInfo,
    FyreDevToolsOptions, FyreDiagnostic, FyreDialectManifest, FyreDialogKind, FyreDialogRequest,
    FyreDialogResponse, FyreFontFacePayload, FyreInputEvent, FyreLifecycleTemplate,
    FyreLifecycleTemplateKind, FyreLifecycleTemplateStore, FyreLifecycleTemplateTier,
    FyreMemoryPressureLevel, FyreNavigationEvent, FyreNavigationFailure, FyreNavigationKind,
    FyreNodeId, FyrePresentationHint, FyreReachabilityState, FyreSubtreeNode, FyreTabId,
    FyreUserPreferences, RenderCommit, RenderOp, validate_custom_event_json,
};
use crate::vml_parser::LocalVmlParser;
use crate::vss::{FyreDialectCapabilities, SignatureProbe};
use crate::wire::{
    WireClientProfile, WireDialogRequest, WireDialogResponse, WireHostSummary, WireNavigationEvent,
    WireNavigationFailure, WireReader, WireRecordedNavAction, WireRenderOp, WireTabHistory,
    WireWriter, encode_client_profile, encode_dialect_manifest, encode_input_event,
    encode_ops_list, encode_render_commit,
};

/// Maximum magnitude for `go_history(delta)` per `SPEC.md` §9.1 (`[-1024, +1024]`).
pub const MAX_HISTORY_DELTA: isize = 1024;

/// Callback invoked when JS/host invokes a registered native capability (`crane_mock_host_set_capability_hook`).
pub type CapabilityHookFn =
    Arc<dyn Fn(&str, &str, &str) -> Result<String, String> + Send + Sync>;

/// Callback invoked when JS/host invokes a registered native function on a node (`crane_mock_host_set_native_function_hook`).
pub type NativeFunctionHookFn =
    Arc<dyn Fn(FyreTabId, FyreNodeId, &str, &str) -> Result<String, String> + Send + Sync>;

/// C-ABI input observer hook registered via `crane_mock_host_set_input_hook`.
pub type InputHookFn = Arc<dyn Fn(FyreTabId, &FyreInputEvent) + Send + Sync>;

/// C-ABI dialog response observer hook registered via `crane_mock_host_set_dialog_hook`.
pub type DialogHookFn = Arc<dyn Fn(u64, &FyreDialogResponse) + Send + Sync>;

/// C-ABI client profile observer hook registered via `crane_mock_host_set_profile_hook`.
pub type ProfileHookFn = Arc<dyn Fn(&FyreClientProfile) + Send + Sync>;

/// Unified host event delivered over [`FyreHost::subscribe_events`].
#[derive(Debug, Clone, PartialEq)]
pub enum FyreHostEvent {
    Commit(RenderCommit),
    Navigation(FyreNavigationEvent),
    DialogRequested(FyreDialogRequest),
    ConnectionChanged {
        tab_id: FyreTabId,
        state: FyreConnectionState,
    },
    LifecycleTemplateChanged {
        tab_id: FyreTabId,
        active: Option<(FyreLifecycleTemplate, FyreLifecycleTemplateTier)>,
    },
    Console(FyreConsoleMessage),
    FontFace {
        tab_id: FyreTabId,
        font: FyreFontFacePayload,
    },
    Diagnostic {
        tab_id: Option<FyreTabId>,
        diagnostic: FyreDiagnostic,
    },
}

/// Response returned by a dynamic route handler registered on [`LocalVmlMockHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FyreRouteResponse {
    Ok { content_type: String, body: String },
    NotFound { message: String },
    ServiceUnavailable { message: String },
    HttpError { status_code: u16, message: String },
}

impl FyreRouteResponse {
    /// Builds a `200 OK` VML response with generic `text/vml` content type.
    #[must_use]
    pub fn vml(body: impl Into<String>) -> Self {
        Self::Ok { content_type: "text/vml".to_owned(), body: body.into() }
    }

    /// Builds a `200 OK` VML response with canonical `text/<dialect>+vml` content type.
    #[must_use]
    pub fn vml_for_dialect(dialect: &str, body: impl Into<String>) -> Self {
        Self::Ok {
            content_type: format!("text/{}+vml", dialect.trim().to_ascii_lowercase()),
            body: body.into(),
        }
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound { message: message.into() }
    }

    #[must_use]
    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::ServiceUnavailable { message: message.into() }
    }

    #[must_use]
    pub fn http_error(status_code: u16, message: impl Into<String>) -> Self {
        Self::HttpError { status_code, message: message.into() }
    }
}

/// Core dialect-agnostic Fyre engine host contract (`SPEC.md` §4.1).
pub trait FyreHost {
    fn start(&mut self) -> bool {
        true
    }
    fn shutdown(&mut self) {}
    fn create_tab(&mut self, initial_url: Option<&str>) -> FyreTabId;
    fn close_tab(&mut self, tab_id: FyreTabId);
    fn navigate(&mut self, tab_id: FyreTabId, url: &str);
    fn go_back(&mut self, tab_id: FyreTabId) -> bool;
    fn go_forward(&mut self, tab_id: FyreTabId) -> bool;
    fn go_history(&mut self, tab_id: FyreTabId, delta: isize) -> bool;
    fn reload(&mut self, tab_id: FyreTabId);
    fn pop_to_root(&mut self, tab_id: FyreTabId) -> bool;
    fn request_resync(&mut self, tab_id: FyreTabId);
    fn dispatch_input(&mut self, tab_id: FyreTabId, event: FyreInputEvent);
    fn respond_dialog(&mut self, request_id: u64, response: FyreDialogResponse) -> bool;
    fn set_client_profile(&mut self, profile: FyreClientProfile);
    fn sync_client_profile(&mut self, profile: FyreClientProfile) {
        self.set_client_profile(profile);
    }
    fn client_profile(&self) -> &FyreClientProfile;
    fn set_preferences(&mut self, prefs: FyreUserPreferences);
    fn set_css_env(&mut self, tab_id: FyreTabId, env: FyreCssEnv);
    fn set_viewport(&mut self, tab_id: FyreTabId, metrics: FyreViewportMetrics);
    fn set_visibility(&mut self, tab_id: FyreTabId, visible: bool);
    fn set_network_reachability(&mut self, state: FyreReachabilityState);
    fn notify_layout_updated(&mut self, tab_id: FyreTabId);
    fn notify_memory_pressure(&mut self, level: FyreMemoryPressureLevel);
    fn flush_storage(&mut self);
    fn register_capability_id(&mut self, capability_id: &str);
    fn unregister_capability_id(&mut self, capability_id: &str);
    fn set_capability_hook(&mut self, hook: Option<CapabilityHookFn>);
    fn invoke_capability(
        &self,
        capability_id: &str,
        method: &str,
        payload_json: &str,
    ) -> Result<String, String>;
    fn set_native_function_hook(&mut self, hook: Option<NativeFunctionHookFn>);
    fn invoke_native_function(
        &self,
        tab_id: FyreTabId,
        node_id: FyreNodeId,
        fn_name: &str,
        arg_json: &str,
    ) -> Result<String, String>;
    fn register_dialect_manifest(&mut self, manifest: &FyreDialectManifest) -> Result<(), c_int>;
    fn set_dialect_capabilities(&mut self, capabilities: FyreDialectCapabilities);
    fn query_dialect_manifest(&self) -> Option<FyreDialectManifest>;
    fn start_devtools(&mut self, options: &FyreDevToolsOptions) -> Result<FyreDevToolsInfo, String>;
    fn stop_devtools(&mut self);
    fn query_devtools_info(&self) -> Option<FyreDevToolsInfo>;
    fn load_vml_with_hint(
        &mut self,
        tab_id: FyreTabId,
        url: &str,
        vml: &str,
        hint: FyrePresentationHint,
    ) -> bool;
    fn node_snapshot(&self, tab_id: FyreTabId) -> Option<FyreSubtreeNode>;
    fn connection_state(&self, tab_id: FyreTabId) -> Option<FyreConnectionState>;
    fn geometry_snapshot(&self, tab_id: FyreTabId) -> Option<Arc<GeometrySnapshot>>;
    fn pending_dialogs(&self) -> Vec<FyreDialogRequest>;
    fn lifecycle_templates(&self) -> &FyreLifecycleTemplateStore;
    fn lifecycle_templates_mut(&mut self) -> &mut FyreLifecycleTemplateStore;
    fn subscribe_commits(&mut self) -> Receiver<RenderCommit>;
    fn subscribe_events(&mut self) -> Receiver<FyreHostEvent>;
}

// ============================================================================
// Zero-Unwind, Stacked-Borrows-Clean Callback Contexts & Trampolines
// ============================================================================

type RouteHandler = Arc<dyn Fn(&FyreClientProfile, &str) -> FyreRouteResponse + Send + Sync>;
type InputCallback = Box<dyn FnMut(&mut LocalVmlMockHost, FyreTabId, &FyreInputEvent) + Send>;
type DialogCallback = Box<dyn FnMut(&mut LocalVmlMockHost, u64, &FyreDialogResponse) + Send>;

#[derive(Debug, Clone)]
struct RegisteredStylesheet {
    content_type: String,
    body: String,
}

#[derive(Debug, Clone)]
enum DynamicRouteOutcome {
    Ok { url: String, vml: String },
    Error,
}

struct RawZigEvent {
    kind: u32,
    tab_id: u64,
    payload: Vec<u8>,
}

struct EventSink {
    events: Mutex<VecDeque<RawZigEvent>>,
}

impl EventSink {
    fn new() -> Self {
        Self { events: Mutex::new(VecDeque::new()) }
    }

    fn drain(&self) -> Vec<RawZigEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }
}

struct DynamicRouteCtx {
    handler: RouteHandler,
    outcome_sink: Arc<Mutex<Option<DynamicRouteOutcome>>>,
}

struct ProbeCtx {
    probe: SignatureProbe,
}

struct InputHookCtx {
    hook: InputHookFn,
}

struct DialogHookCtx {
    hook: DialogHookFn,
}

struct ProfileHookCtx {
    hook: ProfileHookFn,
}

struct CapabilityHookCtx {
    hook: CapabilityHookFn,
}

struct NativeFunctionHookCtx {
    hook: NativeFunctionHookFn,
}

/// Generic panic-isolated `CraneDestroyCtxFn` freeing any `Box::into_raw(Box::new(T))` context.
/// Even if `T::drop` panics, `catch_unwind` prevents UB unwinding across the C ABI boundary.
unsafe extern "C" fn destroy_boxed_ctx<T>(ctx: *mut c_void) {
    if !ctx.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: `ctx` was allocated via `Box::into_raw(Box::new(val: T))` and is freed once.
            unsafe { drop(Box::from_raw(ctx.cast::<T>())) };
        }));
    }
}

/// Trampoline 1 (`on_event`): receives events from `crane-mock` into the `Arc<EventSink>`.
unsafe extern "C" fn zig_event_trampoline(
    ctx: *mut c_void,
    kind: u32,
    tab_id: u64,
    payload: CraneBytes,
) {
    if ctx.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` was produced by `Arc::into_raw` on `EventSink` and remains live until
        // after `crane_mock_host_destroy` finishes under `CraneHostHandle`'s exclusive write lock.
        let sink = unsafe { &*(ctx.cast::<EventSink>()) };
        // SAFETY: `payload` is borrowed for the duration of this C callback.
        let bytes = unsafe { payload.as_slice() };
        if let Ok(mut queue) = sink.events.lock() {
            queue.push_back(RawZigEvent { kind, tab_id, payload: bytes.to_vec() });
        }
    }));
}

/// Trampoline 2 (`dynamic_route_fn`): invokes Rust dynamic route handler with panic isolation.
unsafe extern "C" fn zig_dynamic_route_trampoline(
    ctx: *mut c_void,
    url: CraneBytes,
    accept_header: CraneBytes,
    parsed_profile_wire: CraneBytes,
) -> CraneOwnedBytes {
    if ctx.is_null() {
        return CraneOwnedBytes::empty();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` points to a live `DynamicRouteCtx` retained by Zig's `DynamicRouteBox`.
        let route_ctx = unsafe { &*(ctx.cast::<DynamicRouteCtx>()) };
        // SAFETY: Borrowed C slices live for the duration of this callback.
        let url_str = String::from_utf8_lossy(unsafe { url.as_slice() }).into_owned();
        let accept_str = String::from_utf8_lossy(unsafe { accept_header.as_slice() }).into_owned();
        let profile = WireReader::new(unsafe { parsed_profile_wire.as_slice() })
            .read_client_profile()
            .map(|w| FyreClientProfile::from_wire_profile(&w))
            .unwrap_or_default();

        let (outcome, ret) = match (route_ctx.handler)(&profile, &accept_str) {
            FyreRouteResponse::Ok { body, .. } => {
                let bytes = ffi::alloc_crane_bytes(body.as_bytes());
                (DynamicRouteOutcome::Ok { url: url_str, vml: body }, bytes)
            }
            FyreRouteResponse::NotFound { .. }
            | FyreRouteResponse::ServiceUnavailable { .. }
            | FyreRouteResponse::HttpError { .. } => {
                (DynamicRouteOutcome::Error, CraneOwnedBytes::empty())
            }
        };
        if let Ok(mut guard) = route_ctx.outcome_sink.lock() {
            *guard = Some(outcome);
        }
        ret
    }))
    .unwrap_or_else(|_| CraneOwnedBytes::empty())
}

/// Trampoline 3 (`probe_fn`): evaluates `@supports` modifier signature probe with panic isolation.
unsafe extern "C" fn zig_probe_trampoline(ctx: *mut c_void, stmt: CraneBytes) -> bool {
    if ctx.is_null() {
        return false;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` points to a live `ProbeCtx` retained by Zig's `ProbeBox`.
        let probe_ctx = unsafe { &*(ctx.cast::<ProbeCtx>()) };
        // SAFETY: `stmt` is borrowed for this callback.
        std::str::from_utf8(unsafe { stmt.as_slice() }).is_ok_and(|t| (probe_ctx.probe)(t))
    }))
    .unwrap_or(false)
}

/// Trampoline 4 (`input_hook`): dispatches decoded unidirectional `InputEvent` with panic isolation.
unsafe extern "C" fn zig_input_hook_trampoline(
    ctx: *mut c_void,
    tab_id: u64,
    input_event_wire: CraneBytes,
) {
    if ctx.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` points to a live `InputHookCtx` retained by Zig's `InputHookBox`.
        let hook_ctx = unsafe { &*(ctx.cast::<InputHookCtx>()) };
        // SAFETY: `input_event_wire` is borrowed for this callback.
        let bytes = unsafe { input_event_wire.as_slice() };
        if let Ok(wire_ev) = WireReader::new(bytes).read_input_event() {
            let ev = wire_ev.to_fyre();
            (hook_ctx.hook)(FyreTabId(tab_id), &ev);
        }
    }));
}

/// Trampoline 5 (`dialog_hook`): dispatches decoded `DialogResponse` with panic isolation.
unsafe extern "C" fn zig_dialog_hook_trampoline(
    ctx: *mut c_void,
    request_id: u64,
    dialog_response_wire: CraneBytes,
) {
    if ctx.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` points to a live `DialogHookCtx` retained by Zig's `DialogHookBox`.
        let hook_ctx = unsafe { &*(ctx.cast::<DialogHookCtx>()) };
        // SAFETY: `dialog_response_wire` is borrowed for this callback.
        let bytes = unsafe { dialog_response_wire.as_slice() };
        if let Ok(wire_resp) = WireReader::new(bytes).read_dialog_response() {
            let resp = wire_resp.to_fyre();
            (hook_ctx.hook)(request_id, &resp);
        }
    }));
}

/// Trampoline 6 (`profile_hook`): dispatches decoded `ClientProfile` with panic isolation.
unsafe extern "C" fn zig_profile_hook_trampoline(ctx: *mut c_void, profile_wire: CraneBytes) {
    if ctx.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` points to a live `ProfileHookCtx` retained by Zig's `ProfileHookBox`.
        let hook_ctx = unsafe { &*(ctx.cast::<ProfileHookCtx>()) };
        // SAFETY: `profile_wire` is borrowed for this callback.
        let bytes = unsafe { profile_wire.as_slice() };
        if let Ok(wire_prof) = WireReader::new(bytes).read_client_profile() {
            let prof = FyreClientProfile::from_wire_profile(&wire_prof);
            (hook_ctx.hook)(&prof);
        }
    }));
}

/// Trampoline 7 (`capability_invoke`): invokes native capability hook with panic isolation.
unsafe extern "C" fn zig_capability_trampoline(
    ctx: *mut c_void,
    capability_id: CraneBytes,
    method: CraneBytes,
    payload_json: CraneBytes,
) -> CraneOwnedBytes {
    if ctx.is_null() {
        return CraneOwnedBytes::empty();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` points to a live `CapabilityHookCtx` retained by Zig's `CapabilityHookBox`.
        let hook_ctx = unsafe { &*(ctx.cast::<CapabilityHookCtx>()) };
        // SAFETY: Borrowed C slices live for the duration of this callback.
        let cap_id = String::from_utf8_lossy(unsafe { capability_id.as_slice() });
        let meth = String::from_utf8_lossy(unsafe { method.as_slice() });
        let payload = String::from_utf8_lossy(unsafe { payload_json.as_slice() });
        let json = match (hook_ctx.hook)(&cap_id, &meth, &payload) {
            Ok(res) => res,
            Err(err) => {
                let mut out = String::from("{\"error\":");
                crate::json::write_json_string(&mut out, &err);
                out.push('}');
                out
            }
        };
        ffi::alloc_crane_bytes(json.as_bytes())
    }))
    .unwrap_or_else(|_| ffi::alloc_crane_bytes(br#"{"error":"capability callback panicked"}"#))
}

/// Trampoline 8 (`native_function`): invokes native node function hook with panic isolation.
unsafe extern "C" fn zig_native_function_trampoline(
    ctx: *mut c_void,
    tab_id: u64,
    node_id: u64,
    fn_name: CraneBytes,
    arg_json: CraneBytes,
) -> CraneOwnedBytes {
    if ctx.is_null() {
        return CraneOwnedBytes::empty();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` points to a live `NativeFunctionHookCtx` retained by Zig's `NativeFunctionHookBox`.
        let hook_ctx = unsafe { &*(ctx.cast::<NativeFunctionHookCtx>()) };
        // SAFETY: Borrowed C slices live for the duration of this callback.
        let name = String::from_utf8_lossy(unsafe { fn_name.as_slice() });
        let arg = String::from_utf8_lossy(unsafe { arg_json.as_slice() });
        let json = match (hook_ctx.hook)(FyreTabId(tab_id), FyreNodeId(node_id), &name, &arg) {
            Ok(res) => res,
            Err(err) => {
                let mut out = String::from("{\"error\":");
                crate::json::write_json_string(&mut out, &err);
                out.push('}');
                out
            }
        };
        ffi::alloc_crane_bytes(json.as_bytes())
    }))
    .unwrap_or_else(|_| {
        ffi::alloc_crane_bytes(br#"{"error":"native function callback panicked"}"#)
    })
}

// ============================================================================
// Lifecycle-Locked, Stacked-Borrows-Clean `CraneHostHandle`
// ============================================================================

struct HostHandleInner {
    raw: NonNull<CraneMockHost>,
    /// Strong pointer created by `Arc::into_raw(Arc::clone(&event_sink))`. Reclaimed ONLY after
    /// `crane_mock_host_destroy` returns under the exclusive write lock (zero aliasing UB!).
    delegate_ctx: *const EventSink,
}

// SAFETY: `crane_mock_host_t` is internally mutex-synchronized in Zig (`crane-mock`), and
// `delegate_ctx` is an immutable `Arc::into_raw` pointer to a thread-safe `EventSink`.
unsafe impl Send for HostHandleInner {}
unsafe impl Sync for HostHandleInner {}

/// Thread-safe, lifecycle-locked handle wrapping a native `crane_mock_host_t` instance.
///
/// Regular FFI calls acquire a shared read lock; [`Self::destroy`] and `Drop` acquire an
/// exclusive write lock, detach every callback hook, stop DevTools, shut down and destroy the
/// native engine, and only then reclaim the `EventSink` `Arc` reference. Concurrent callers
/// racing with `destroy()` cleanly observe a destroyed handle with zero use-after-free.
pub struct CraneHostHandle {
    inner: RwLock<Option<HostHandleInner>>,
}

impl fmt::Debug for CraneHostHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CraneHostHandle")
            .field("destroyed", &self.is_destroyed())
            .finish()
    }
}

impl CraneHostHandle {
    fn create(mode: u32, dialect: &str, event_sink: &Arc<EventSink>) -> Self {
        let delegate_ctx = Arc::into_raw(Arc::clone(event_sink));
        let opts = CraneMockHostOptions {
            struct_size: u32::try_from(std::mem::size_of::<CraneMockHostOptions>())
                .expect("CraneMockHostOptions size fits in u32"),
            mode,
            dialect: CraneBytes::from_str(dialect),
            on_event: Some(zig_event_trampoline),
            event_ctx: delegate_ctx.cast_mut().cast::<c_void>(),
        };
        // SAFETY: `opts` is valid for the call and `delegate_ctx` owns a strong `Arc<EventSink>` ref.
        let raw = unsafe { ffi::crane_mock_host_create(&opts) };
        let Some(nn) = NonNull::new(raw) else {
            // SAFETY: Reclaim `Arc` ref if creation returned NULL.
            unsafe { drop(Arc::from_raw(delegate_ctx)) };
            panic!("crane_mock_host_create returned NULL");
        };
        // SAFETY: `nn` is a newly created valid `CraneMockHost`.
        unsafe {
            let _ = ffi::crane_mock_host_start(nn.as_ptr());
        }
        Self {
            inner: RwLock::new(Some(HostHandleInner { raw: nn, delegate_ctx })),
        }
    }

    fn with_raw<R>(&self, f: impl FnOnce(*mut CraneMockHost) -> R) -> Option<R> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(|h| f(h.raw.as_ptr()))
    }

    /// Returns `true` if [`Self::destroy`] has already released the native engine handle.
    #[must_use]
    pub fn is_destroyed(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    /// Quiesces and destroys the underlying `crane_mock_host_t` under an exclusive write lock.
    /// Safe to invoke repeatedly or concurrently from multiple threads.
    pub fn destroy(&self) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(inner) = guard.take() {
            let raw = inner.raw.as_ptr();
            // SAFETY: Exclusive write lock ensures zero concurrent callers hold `raw`.
            // Clearing all callbacks and destroying `raw` guarantees no Zig callback can fire
            // after `crane_mock_host_destroy` returns.
            unsafe {
                ffi::crane_mock_host_set_delegate(raw, None, ptr::null_mut());
                ffi::crane_mock_host_set_input_hook(raw, None, ptr::null_mut(), None);
                ffi::crane_mock_host_set_dialog_hook(raw, None, ptr::null_mut(), None);
                ffi::crane_mock_host_set_profile_hook(raw, None, ptr::null_mut(), None);
                ffi::crane_mock_host_set_capability_hook(raw, None, ptr::null_mut(), None);
                ffi::crane_mock_host_set_native_function_hook(raw, None, ptr::null_mut(), None);
                ffi::crane_mock_host_stop_devtools(raw);
                ffi::crane_mock_host_shutdown(raw);
                ffi::crane_mock_host_destroy(raw);
            }
            if !inner.delegate_ctx.is_null() {
                // SAFETY: `delegate_ctx` came from `Arc::into_raw`; host is fully destroyed.
                unsafe { drop(Arc::from_raw(inner.delegate_ctx)) };
            }
        }
    }

    pub fn start(&self) -> bool {
        self.with_raw(|raw| {
            // SAFETY: Read lock keeps `raw` live.
            unsafe { ffi::crane_mock_host_start(raw) == CRANE_MOCK_OK }
        })
        .unwrap_or(false)
    }

    pub fn shutdown(&self) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock keeps `raw` live.
            unsafe { ffi::crane_mock_host_shutdown(raw) };
        });
    }

    pub fn set_input_hook(&self, hook: Option<InputHookFn>) {
        let _ = self.with_raw(|raw| {
            if let Some(h) = hook {
                let ctx = Box::into_raw(Box::new(InputHookCtx { hook: h }));
                // SAFETY: `crane-mock` takes ownership of `ctx` and invokes `destroy_boxed_ctx`
                // on replacement, error, or host destruction.
                unsafe {
                    ffi::crane_mock_host_set_input_hook(
                        raw,
                        Some(zig_input_hook_trampoline),
                        ctx.cast::<c_void>(),
                        Some(destroy_boxed_ctx::<InputHookCtx>),
                    );
                }
            } else {
                // SAFETY: Detaching hook cleanly.
                unsafe {
                    ffi::crane_mock_host_set_input_hook(raw, None, ptr::null_mut(), None);
                }
            }
        });
    }

    pub fn set_dialog_hook(&self, hook: Option<DialogHookFn>) {
        let _ = self.with_raw(|raw| {
            if let Some(h) = hook {
                let ctx = Box::into_raw(Box::new(DialogHookCtx { hook: h }));
                // SAFETY: `crane-mock` takes ownership of `ctx` and invokes `destroy_boxed_ctx`.
                unsafe {
                    ffi::crane_mock_host_set_dialog_hook(
                        raw,
                        Some(zig_dialog_hook_trampoline),
                        ctx.cast::<c_void>(),
                        Some(destroy_boxed_ctx::<DialogHookCtx>),
                    );
                }
            } else {
                // SAFETY: Detaching hook cleanly.
                unsafe {
                    ffi::crane_mock_host_set_dialog_hook(raw, None, ptr::null_mut(), None);
                }
            }
        });
    }

    pub fn set_profile_hook(&self, hook: Option<ProfileHookFn>) {
        let _ = self.with_raw(|raw| {
            if let Some(h) = hook {
                let ctx = Box::into_raw(Box::new(ProfileHookCtx { hook: h }));
                // SAFETY: `crane-mock` takes ownership of `ctx` and invokes `destroy_boxed_ctx`.
                unsafe {
                    ffi::crane_mock_host_set_profile_hook(
                        raw,
                        Some(zig_profile_hook_trampoline),
                        ctx.cast::<c_void>(),
                        Some(destroy_boxed_ctx::<ProfileHookCtx>),
                    );
                }
            } else {
                // SAFETY: Detaching hook cleanly.
                unsafe {
                    ffi::crane_mock_host_set_profile_hook(raw, None, ptr::null_mut(), None);
                }
            }
        });
    }

    pub fn set_capability_hook(&self, hook: Option<CapabilityHookFn>) {
        let _ = self.with_raw(|raw| {
            if let Some(h) = hook {
                let ctx = Box::into_raw(Box::new(CapabilityHookCtx { hook: h }));
                // SAFETY: `crane-mock` takes ownership of `ctx` and invokes `destroy_boxed_ctx`.
                unsafe {
                    ffi::crane_mock_host_set_capability_hook(
                        raw,
                        Some(zig_capability_trampoline),
                        ctx.cast::<c_void>(),
                        Some(destroy_boxed_ctx::<CapabilityHookCtx>),
                    );
                }
            } else {
                // SAFETY: Detaching hook cleanly.
                unsafe {
                    ffi::crane_mock_host_set_capability_hook(raw, None, ptr::null_mut(), None);
                }
            }
        });
    }

    pub fn invoke_capability(
        &self,
        capability_id: &str,
        method: &str,
        payload_json: &str,
    ) -> Result<String, String> {
        self.with_raw(|raw| {
            let mut out = CraneOwnedBytes::empty();
            // SAFETY: Read lock holds `raw` live and slices live for the call.
            let status = unsafe {
                ffi::crane_mock_host_invoke_capability(
                    raw,
                    CraneBytes::from_str(capability_id),
                    CraneBytes::from_str(method),
                    CraneBytes::from_str(payload_json),
                    &mut out,
                )
            };
            let guard = OwnedBytes::from_raw(out);
            if status == CRANE_MOCK_OK {
                Ok(guard.to_string_lossy())
            } else {
                Err(format!("crane_mock_host_invoke_capability failed with status {status}"))
            }
        })
        .unwrap_or_else(|| Err("host handle has been destroyed".to_owned()))
    }

    pub fn set_native_function_hook(&self, hook: Option<NativeFunctionHookFn>) {
        let _ = self.with_raw(|raw| {
            if let Some(h) = hook {
                let ctx = Box::into_raw(Box::new(NativeFunctionHookCtx { hook: h }));
                // SAFETY: `crane-mock` takes ownership of `ctx` and invokes `destroy_boxed_ctx`.
                unsafe {
                    ffi::crane_mock_host_set_native_function_hook(
                        raw,
                        Some(zig_native_function_trampoline),
                        ctx.cast::<c_void>(),
                        Some(destroy_boxed_ctx::<NativeFunctionHookCtx>),
                    );
                }
            } else {
                // SAFETY: Detaching hook cleanly.
                unsafe {
                    ffi::crane_mock_host_set_native_function_hook(raw, None, ptr::null_mut(), None);
                }
            }
        });
    }

    pub fn invoke_native_function(
        &self,
        tab_id: FyreTabId,
        node_id: FyreNodeId,
        fn_name: &str,
        arg_json: &str,
    ) -> Result<String, String> {
        self.with_raw(|raw| {
            let mut out = CraneOwnedBytes::empty();
            // SAFETY: Read lock holds `raw` live and slices live for the call.
            let status = unsafe {
                ffi::crane_mock_host_invoke_native_function(
                    raw,
                    tab_id.0,
                    node_id.0,
                    CraneBytes::from_str(fn_name),
                    CraneBytes::from_str(arg_json),
                    &mut out,
                )
            };
            let guard = OwnedBytes::from_raw(out);
            if status == CRANE_MOCK_OK {
                Ok(guard.to_string_lossy())
            } else {
                Err(format!("crane_mock_host_invoke_native_function failed with status {status}"))
            }
        })
        .unwrap_or_else(|| Err("host handle has been destroyed".to_owned()))
    }

    pub fn set_client_profile(&self, profile: &FyreClientProfile) {
        let wire = WireClientProfile::from_fyre(profile);
        let bytes = encode_client_profile(&wire);
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live and `bytes` lives for the call.
            unsafe {
                ffi::crane_mock_host_set_client_profile(raw, CraneBytes::from_slice(&bytes));
            }
        });
    }

    pub fn set_dialect_capabilities(&self, caps: &FyreDialectCapabilities) {
        let wire_caps = caps.to_wire();
        let mut w = WireWriter::new();
        w.write_dialect_capabilities(&wire_caps);
        let bytes = w.into_bytes();
        let _ = self.with_raw(|raw| {
            if let Some(probe_arc) = caps.memoized_probe_arc() {
                let ctx = Box::into_raw(Box::new(ProbeCtx { probe: probe_arc }));
                // SAFETY: `crane-mock` takes ownership of `ctx` and invokes `destroy_boxed_ctx`.
                unsafe {
                    ffi::crane_mock_host_set_dialect_capabilities(
                        raw,
                        CraneBytes::from_slice(&bytes),
                        Some(zig_probe_trampoline),
                        ctx.cast::<c_void>(),
                        Some(destroy_boxed_ctx::<ProbeCtx>),
                    );
                }
            } else {
                // SAFETY: Read lock holds `raw` live.
                unsafe {
                    ffi::crane_mock_host_set_dialect_capabilities(
                        raw,
                        CraneBytes::from_slice(&bytes),
                        None,
                        ptr::null_mut(),
                        None,
                    );
                }
            }
        });
    }

    pub fn register_dialect_manifest(&self, manifest: &FyreDialectManifest) -> Result<(), c_int> {
        let bytes = encode_dialect_manifest(manifest);
        let status = self
            .with_raw(|raw| {
                // SAFETY: Read lock holds `raw` live and `bytes` lives for the call.
                unsafe {
                    ffi::crane_mock_host_register_dialect_manifest(
                        raw,
                        CraneBytes::from_slice(&bytes),
                    )
                }
            })
            .unwrap_or(CRANE_MOCK_ERR_SHUTDOWN);
        if status == CRANE_MOCK_OK { Ok(()) } else { Err(status) }
    }

    pub fn start_devtools(&self, options: &FyreDevToolsOptions) -> Result<FyreDevToolsInfo, String> {
        let mut w = WireWriter::new();
        w.write_devtools_options(options);
        let bytes = w.into_bytes();
        self.with_raw(|raw| {
            let mut out = CraneOwnedBytes::empty();
            // SAFETY: Read lock holds `raw` live.
            let status = unsafe {
                ffi::crane_mock_host_start_devtools(raw, CraneBytes::from_slice(&bytes), &mut out)
            };
            let guard = OwnedBytes::from_raw(out);
            if status != CRANE_MOCK_OK {
                return Err(format!("crane_mock_host_start_devtools failed with status {status}"));
            }
            WireReader::new(guard.as_slice())
                .read_devtools_info()
                .map_err(|e| format!("failed decoding DevToolsInfo: {e}"))
        })
        .unwrap_or_else(|| Err("host handle has been destroyed".to_owned()))
    }

    pub fn stop_devtools(&self) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_stop_devtools(raw) };
        });
    }

    pub fn set_simulated_offline(&self, offline: bool) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_set_simulated_offline(raw, offline) };
        });
    }

    #[must_use]
    pub fn is_simulated_offline(&self) -> bool {
        self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_is_simulated_offline(raw) }
        })
        .unwrap_or(false)
    }

    pub fn set_network_reachability(&self, state: &FyreReachabilityState) {
        let mut w = WireWriter::new();
        w.write_reachability(state);
        let bytes = w.into_bytes();
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_set_network_reachability(raw, CraneBytes::from_slice(&bytes));
            }
        });
    }

    pub fn set_visibility(&self, tab_id: FyreTabId, visible: bool) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_set_visibility(raw, tab_id.0, visible) };
        });
    }

    pub fn set_viewport(&self, tab_id: FyreTabId, metrics: FyreViewportMetrics) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_set_viewport(raw, tab_id.0, metrics.to_ffi()) };
        });
    }

    pub fn set_css_env(&self, tab_id: FyreTabId, env: FyreCssEnv) {
        let mut w = WireWriter::new();
        w.write_css_env(&env);
        let bytes = w.into_bytes();
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_set_css_env(raw, tab_id.0, CraneBytes::from_slice(&bytes));
            }
        });
    }

    pub fn set_preferences(&self, prefs: FyreUserPreferences) {
        let mut w = WireWriter::new();
        w.write_user_preferences(&prefs);
        let bytes = w.into_bytes();
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_set_preferences(raw, CraneBytes::from_slice(&bytes)) };
        });
    }

    pub fn notify_layout_updated(&self, tab_id: FyreTabId) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_notify_layout_updated(raw, tab_id.0) };
        });
    }

    pub fn notify_memory_pressure(&self, level: FyreMemoryPressureLevel) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_notify_memory_pressure(raw, level as u8) };
        });
    }

    pub fn flush_storage(&self) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_flush_storage(raw) };
        });
    }

    pub fn register_capability_id(&self, capability_id: &str) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_register_capability_id(
                    raw,
                    CraneBytes::from_str(capability_id),
                );
            }
        });
    }

    pub fn unregister_capability_id(&self, capability_id: &str) {
        let _ = self.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_unregister_capability_id(
                    raw,
                    CraneBytes::from_str(capability_id),
                );
            }
        });
    }

    pub fn allocate_node_ids(&self, tab_id: FyreTabId, count: u64) -> Option<FyreNodeId> {
        if count == 0 {
            return None;
        }
        self.with_raw(|raw| {
            let mut base_id = 0u64;
            // SAFETY: Read lock holds `raw` live and `base_id` is valid.
            let status =
                unsafe { ffi::crane_mock_host_allocate_node_ids(raw, tab_id.0, count, &mut base_id) };
            (status == CRANE_MOCK_OK && base_id > 0).then_some(FyreNodeId(base_id))
        })
        .flatten()
    }

    fn query_raw(&self, kind: u32, tab_id: u64) -> Option<OwnedBytes> {
        self.with_raw(|raw| {
            let mut out = CraneOwnedBytes::empty();
            // SAFETY: Read lock holds `raw` live and `out` is a valid stack pointer.
            let status = unsafe { ffi::crane_mock_host_query(raw, kind, tab_id, &mut out) };
            let guard = OwnedBytes::from_raw(out);
            (status == CRANE_MOCK_OK && !guard.as_slice().is_empty()).then_some(guard)
        })
        .flatten()
    }

    /// Query 1 (`CRANE_QUERY_SUMMARY`).
    #[must_use]
    pub fn query_summary(&self) -> Option<WireHostSummary> {
        let guard = self.query_raw(CRANE_QUERY_SUMMARY, 0)?;
        WireReader::new(guard.as_slice()).read_host_summary().ok()
    }

    /// Query 2 (`CRANE_QUERY_OPEN_TABS`).
    #[must_use]
    pub fn query_open_tabs(&self) -> Vec<FyreTabId> {
        self.query_raw(CRANE_QUERY_OPEN_TABS, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_open_tabs().ok())
            .unwrap_or_default()
    }

    /// Query 3 (`CRANE_QUERY_TAB_TREE`).
    #[must_use]
    pub fn query_tab_tree(&self, tab_id: FyreTabId) -> Option<FyreSubtreeNode> {
        let guard = self.query_raw(CRANE_QUERY_TAB_TREE, tab_id.0)?;
        WireReader::new(guard.as_slice())
            .read_subtree_node()
            .ok()
            .map(|w| w.to_fyre())
    }

    /// Query 4 (`CRANE_QUERY_TAB_HISTORY`).
    #[must_use]
    pub fn query_tab_history(&self, tab_id: FyreTabId) -> Option<WireTabHistory> {
        let guard = self.query_raw(CRANE_QUERY_TAB_HISTORY, tab_id.0)?;
        WireReader::new(guard.as_slice()).read_tab_history().ok()
    }

    /// Query 5 (`CRANE_QUERY_LAST_ACCEPT_HEADER`).
    ///
    /// When `tab_id` is `None`, inspects open tabs in reverse order and returns the most recently
    /// recorded `Accept` header.
    #[must_use]
    pub fn query_last_accept_header(&self, tab_id: Option<FyreTabId>) -> Option<String> {
        if let Some(tid) = tab_id {
            let guard = self.query_raw(CRANE_QUERY_LAST_ACCEPT_HEADER, tid.0)?;
            let s = guard.to_string_lossy();
            return (!s.is_empty()).then_some(s);
        }
        for tid in self.query_open_tabs().into_iter().rev() {
            if let Some(guard) = self.query_raw(CRANE_QUERY_LAST_ACCEPT_HEADER, tid.0) {
                let s = guard.to_string_lossy();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        None
    }

    /// Query 6 (`CRANE_QUERY_RECORDED_INPUTS`).
    #[must_use]
    pub fn query_recorded_inputs(&self) -> Vec<(FyreTabId, FyreInputEvent)> {
        self.query_raw(CRANE_QUERY_RECORDED_INPUTS, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_recorded_inputs().ok())
            .unwrap_or_default()
    }

    /// Query 7 (`CRANE_QUERY_RECORDED_NAVS`).
    #[must_use]
    pub fn query_recorded_navs(&self) -> Vec<(FyreTabId, WireRecordedNavAction)> {
        self.query_raw(CRANE_QUERY_RECORDED_NAVS, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_recorded_navs().ok())
            .unwrap_or_default()
    }

    /// Query 8 (`CRANE_QUERY_RECORDED_DIALOGS`).
    #[must_use]
    pub fn query_recorded_dialogs(&self) -> Vec<(u64, FyreDialogResponse)> {
        self.query_raw(CRANE_QUERY_RECORDED_DIALOGS, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_recorded_dialogs().ok())
            .unwrap_or_default()
    }

    /// Query 9 (`CRANE_QUERY_RECORDED_PROFILES`).
    #[must_use]
    pub fn query_recorded_profiles(&self) -> Vec<WireClientProfile> {
        self.query_raw(CRANE_QUERY_RECORDED_PROFILES, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_recorded_profiles().ok())
            .unwrap_or_default()
    }

    /// Query 10 (`CRANE_QUERY_RECORDED_REACHABILITY`).
    #[must_use]
    pub fn query_recorded_reachability(&self) -> Vec<FyreReachabilityState> {
        self.query_raw(CRANE_QUERY_RECORDED_REACHABILITY, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_recorded_reachability().ok())
            .unwrap_or_default()
    }

    /// Query 11 (`CRANE_QUERY_RECORDED_PREFS`).
    #[must_use]
    pub fn query_recorded_prefs(&self) -> Vec<FyreUserPreferences> {
        self.query_raw(CRANE_QUERY_RECORDED_PREFS, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_recorded_prefs().ok())
            .unwrap_or_default()
    }

    /// Query 12 (`CRANE_QUERY_RECORDED_MEMORY`).
    #[must_use]
    pub fn query_recorded_memory(&self) -> Vec<u8> {
        self.query_raw(CRANE_QUERY_RECORDED_MEMORY, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_recorded_memory().ok())
            .unwrap_or_default()
    }

    /// Query 13 (`CRANE_QUERY_CAPABILITY_IDS`).
    #[must_use]
    pub fn query_capability_ids(&self) -> Vec<String> {
        self.query_raw(CRANE_QUERY_CAPABILITY_IDS, 0)
            .and_then(|g| WireReader::new(g.as_slice()).read_str_list().ok())
            .unwrap_or_default()
    }

    /// Query 14 (`CRANE_QUERY_DIALECT_MANIFEST`).
    #[must_use]
    pub fn query_dialect_manifest(&self) -> Option<FyreDialectManifest> {
        let guard = self.query_raw(CRANE_QUERY_DIALECT_MANIFEST, 0)?;
        WireReader::new(guard.as_slice()).read_dialect_manifest().ok()
    }

    /// Query 15 (`CRANE_QUERY_DEVTOOLS_INFO`).
    #[must_use]
    pub fn query_devtools_info(&self) -> Option<FyreDevToolsInfo> {
        let guard = self.query_raw(CRANE_QUERY_DEVTOOLS_INFO, 0)?;
        WireReader::new(guard.as_slice()).read_devtools_info().ok()
    }
}

impl Drop for CraneHostHandle {
    fn drop(&mut self) {
        self.destroy();
    }
}

// ============================================================================
// Per-Tab State Metadata
// ============================================================================

struct TabMeta {
    history: Vec<String>,
    history_index: Option<usize>,
    last_requested_url: Option<String>,
    connection_state: FyreConnectionState,
    active_lifecycle: Option<(FyreLifecycleTemplate, FyreLifecycleTemplateTier)>,
    geometry: Arc<GeometrySnapshot>,
    last_commit: Option<RenderCommit>,
}

impl TabMeta {
    fn new() -> Self {
        Self {
            history: Vec::new(),
            history_index: None,
            last_requested_url: None,
            connection_state: FyreConnectionState::Launch,
            active_lifecycle: None,
            geometry: Arc::new(GeometrySnapshot::new()),
            last_commit: None,
        }
    }

    fn current_url(&self) -> Option<&str> {
        self.history_index
            .and_then(|idx| self.history.get(idx))
            .map(String::as_str)
            .or(self.last_requested_url.as_deref())
    }

    fn can_go_back(&self) -> bool {
        self.history_index.is_some_and(|idx| idx > 0)
    }

    fn can_go_forward(&self) -> bool {
        self.history_index.is_some_and(|idx| idx + 1 < self.history.len())
    }
}

// ============================================================================
// LocalVmlMockHost (CRANE_HOST_MODE_LOCAL_VML = 0)
// ============================================================================

/// Full local VML 2.1 + VSS 1.1 mock host backed by `crane-mock` (`CRANE_HOST_MODE_LOCAL_VML = 0`).
pub struct LocalVmlMockHost {
    handle: Arc<CraneHostHandle>,
    event_sink: Arc<EventSink>,
    outcome_sink: Arc<Mutex<Option<DynamicRouteOutcome>>>,
    profile: FyreClientProfile,
    capabilities: FyreDialectCapabilities,
    lifecycle_store: FyreLifecycleTemplateStore,
    next_dialog_id: u64,
    tabs: BTreeMap<FyreTabId, TabMeta>,
    static_route_vml: BTreeMap<String, String>,
    stylesheets: BTreeMap<String, RegisteredStylesheet>,
    cached_routes: HashSet<String>,
    simulated_route_status: BTreeMap<String, u16>,
    global_simulated_status: Option<u16>,
    pending_dialogs: BTreeMap<u64, FyreDialogRequest>,
    commit_subscribers: Vec<Sender<RenderCommit>>,
    event_subscribers: Vec<Sender<FyreHostEvent>>,
    input_callbacks: Vec<InputCallback>,
    dialog_callbacks: Vec<DialogCallback>,
}

impl Default for LocalVmlMockHost {
    fn default() -> Self {
        Self::new(FyreClientProfile::default())
    }
}

impl LocalVmlMockHost {
    /// Creates a new [`LocalVmlMockHost`] for `profile.dialect` with empty dialect capabilities.
    #[must_use]
    pub fn new(profile: FyreClientProfile) -> Self {
        let caps = FyreDialectCapabilities::empty(&profile.dialect);
        Self::with_capabilities(profile, caps)
    }

    /// Creates a new [`LocalVmlMockHost`] pre-configured with explicit [`FyreDialectCapabilities`].
    #[must_use]
    pub fn with_capabilities(
        profile: FyreClientProfile,
        capabilities: FyreDialectCapabilities,
    ) -> Self {
        let event_sink = Arc::new(EventSink::new());
        let handle = Arc::new(CraneHostHandle::create(
            CRANE_HOST_MODE_LOCAL_VML,
            &profile.dialect,
            &event_sink,
        ));
        let host = Self {
            handle,
            event_sink,
            outcome_sink: Arc::new(Mutex::new(None)),
            profile: profile.clone(),
            capabilities: capabilities.clone(),
            lifecycle_store: FyreLifecycleTemplateStore::new(),
            next_dialog_id: 1,
            tabs: BTreeMap::new(),
            static_route_vml: BTreeMap::new(),
            stylesheets: BTreeMap::new(),
            cached_routes: HashSet::new(),
            simulated_route_status: BTreeMap::new(),
            global_simulated_status: None,
            pending_dialogs: BTreeMap::new(),
            commit_subscribers: Vec::new(),
            event_subscribers: Vec::new(),
            input_callbacks: Vec::new(),
            dialog_callbacks: Vec::new(),
        };
        host.handle.set_client_profile(&profile);
        host.handle.set_dialect_capabilities(&capabilities);
        let _ = host.event_sink.drain();
        host
    }

    /// Returns a cloned shared reference to the lifecycle-locked [`CraneHostHandle`].
    #[must_use]
    pub fn handle(&self) -> Arc<CraneHostHandle> {
        Arc::clone(&self.handle)
    }

    /// Explicitly quiesces and destroys the underlying native engine handle.
    pub fn destroy(&self) {
        self.handle.destroy();
    }

    /// Registers a dynamic route handler receiving `(&FyreClientProfile, accept_header)`.
    pub fn register_route<F>(&mut self, path: impl Into<String>, handler: F)
    where
        F: Fn(&FyreClientProfile, &str) -> FyreRouteResponse + Send + Sync + 'static,
    {
        self.register_route_with_cache(path, handler, false);
    }

    /// Registers a dynamic route handler with explicit `offline_cached` flag.
    pub fn register_route_with_cache<F>(
        &mut self,
        path: impl Into<String>,
        handler: F,
        offline_cached: bool,
    ) where
        F: Fn(&FyreClientProfile, &str) -> FyreRouteResponse + Send + Sync + 'static,
    {
        let key = path.into();
        let arc_handler: RouteHandler = Arc::new(handler);
        self.static_route_vml.remove(&key);
        if offline_cached {
            self.cached_routes.insert(key.clone());
        }
        let outcome_sink = Arc::clone(&self.outcome_sink);
        let _ = self.handle.with_raw(|raw| {
            let ctx = Box::into_raw(Box::new(DynamicRouteCtx {
                handler: arc_handler,
                outcome_sink,
            }));
            // SAFETY: `crane-mock` takes ownership of `ctx` and invokes `destroy_boxed_ctx`
            // on route eviction, host shutdown, invalid argument, or host destruction.
            // Do NOT free `ctx` manually after calling C (that would double-free!).
            unsafe {
                let _ = ffi::crane_mock_host_register_dynamic_route(
                    raw,
                    CraneBytes::from_str(&key),
                    Some(zig_dynamic_route_trampoline),
                    ctx.cast::<c_void>(),
                    Some(destroy_boxed_ctx::<DynamicRouteCtx>),
                    offline_cached,
                );
            }
        });
    }

    pub fn register_static_route(&mut self, path: impl Into<String>, vml: impl Into<String>) {
        let key = path.into();
        let body = vml.into();
        self.static_route_vml.insert(key.clone(), body.clone());
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock keeps `raw` live and slices live for the call.
            unsafe {
                let _ = ffi::crane_mock_host_register_route(
                    raw,
                    CraneBytes::from_str(&key),
                    CraneBytes::from_str(&body),
                    false,
                );
            }
        });
    }

    pub fn register_failing_route(
        &mut self,
        path: impl Into<String>,
        status_code: Option<i32>,
        message: impl Into<String>,
        is_offline: bool,
    ) {
        let key = path.into();
        let msg = message.into();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock keeps `raw` live and slices live for the call.
            unsafe {
                let _ = ffi::crane_mock_host_register_failing_route(
                    raw,
                    CraneBytes::from_str(&key),
                    status_code.is_some(),
                    status_code.unwrap_or(0),
                    CraneBytes::from_str(&msg),
                    is_offline,
                );
            }
        });
    }

    pub fn register_stylesheet(
        &mut self,
        path: impl Into<String>,
        content_type: impl Into<String>,
        body: impl Into<String>,
    ) {
        let (key, ct, text) = (path.into(), content_type.into(), body.into());
        self.stylesheets.insert(
            key.clone(),
            RegisteredStylesheet { content_type: ct.clone(), body: text.clone() },
        );
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Register in both online and offline stylesheet maps for PWA support.
            unsafe {
                for cached in [false, true] {
                    let _ = ffi::crane_mock_host_register_stylesheet(
                        raw,
                        CraneBytes::from_str(&key),
                        CraneBytes::from_str(&ct),
                        CraneBytes::from_str(&text),
                        cached,
                    );
                }
            }
        });
    }

    pub fn register_failing_stylesheet(
        &mut self,
        path: impl Into<String>,
        status_code: i32,
        message: impl Into<String>,
    ) {
        let key = path.into();
        let msg = message.into();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock keeps `raw` live.
            unsafe {
                let _ = ffi::crane_mock_host_register_failing_stylesheet(
                    raw,
                    CraneBytes::from_str(&key),
                    status_code,
                    CraneBytes::from_str(&msg),
                );
            }
        });
    }

    pub fn unregister_stylesheet(&mut self, path: &str) {
        self.stylesheets.remove(path);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock keeps `raw` live.
            unsafe {
                ffi::crane_mock_host_unregister_stylesheet(raw, CraneBytes::from_str(path));
            }
        });
    }

    /// Registers a panic-isolated C-ABI input observer hook (`crane_mock_host_set_input_hook`).
    pub fn set_input_hook(&mut self, hook: Option<InputHookFn>) {
        self.handle.set_input_hook(hook);
    }

    /// Registers a panic-isolated C-ABI dialog response observer hook (`crane_mock_host_set_dialog_hook`).
    pub fn set_dialog_hook(&mut self, hook: Option<DialogHookFn>) {
        self.handle.set_dialog_hook(hook);
    }

    /// Registers a panic-isolated C-ABI profile observer hook (`crane_mock_host_set_profile_hook`).
    pub fn set_profile_hook(&mut self, hook: Option<ProfileHookFn>) {
        self.handle.set_profile_hook(hook);
    }

    pub fn set_simulated_offline(&mut self, offline: bool) {
        self.handle.set_simulated_offline(offline);
    }

    #[must_use]
    pub fn is_simulated_offline(&self) -> bool {
        self.handle.is_simulated_offline()
    }

    pub fn set_simulated_status(&mut self, path: impl Into<String>, status_code: Option<u16>) {
        let key = path.into();
        if let Some(code) = status_code {
            self.simulated_route_status.insert(key, code);
        } else {
            self.simulated_route_status.remove(&key);
        }
    }

    pub fn set_global_simulated_status(&mut self, status_code: Option<u16>) {
        self.global_simulated_status = status_code;
    }

    pub fn mark_cached_route(&mut self, path: impl Into<String>, vml: impl Into<String>) {
        let key = path.into();
        let body = vml.into();
        self.cached_routes.insert(key.clone());
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock keeps `raw` live.
            unsafe {
                let _ = ffi::crane_mock_host_register_route(
                    raw,
                    CraneBytes::from_str(&key),
                    CraneBytes::from_str(&body),
                    true,
                );
            }
        });
    }

    #[must_use]
    pub fn is_route_cached(&self, path: &str) -> bool {
        self.cached_routes.contains(path)
    }

    pub fn clear_cache(&mut self) {
        self.cached_routes.clear();
        let _ = self.handle.with_raw(|raw| {
            for (path, sheet) in &self.stylesheets {
                // SAFETY: Unregister then re-register online-only so offline lookups miss.
                unsafe {
                    ffi::crane_mock_host_unregister_stylesheet(raw, CraneBytes::from_str(path));
                    let _ = ffi::crane_mock_host_register_stylesheet(
                        raw,
                        CraneBytes::from_str(path),
                        CraneBytes::from_str(&sheet.content_type),
                        CraneBytes::from_str(&sheet.body),
                        false,
                    );
                }
            }
        });
    }

    pub fn set_app_bundled_template(&mut self, template: FyreLifecycleTemplate) {
        self.lifecycle_store.set_app_bundled_template(template);
    }

    pub fn on_input<F>(&mut self, callback: F)
    where
        F: FnMut(&mut Self, FyreTabId, &FyreInputEvent) + Send + 'static,
    {
        self.input_callbacks.push(Box::new(callback));
    }

    pub fn on_dialog_response<F>(&mut self, callback: F)
    where
        F: FnMut(&mut Self, u64, &FyreDialogResponse) + Send + 'static,
    {
        self.dialog_callbacks.push(Box::new(callback));
    }

    pub fn request_dialog(&mut self, tab_id: FyreTabId, kind: FyreDialogKind) -> FyreDialogRequest {
        let id = self.next_dialog_id;
        self.next_dialog_id = self.next_dialog_id.saturating_add(1);
        let req = FyreDialogRequest { id, tab_id, kind: kind.clone() };
        let (wire_kind, message, default_text) = match kind {
            FyreDialogKind::Alert(m) => (0u8, m, String::new()),
            FyreDialogKind::Confirm(m) => (1u8, m, String::new()),
            FyreDialogKind::Prompt { message, default_text } => (2u8, message, default_text),
        };
        let mut w = WireWriter::new();
        w.write_dialog_request(&WireDialogRequest {
            id,
            tab_id: tab_id.0,
            kind: wire_kind,
            message,
            default_text,
        });
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_emit_dialog(raw, CraneBytes::from_slice(&bytes)) };
        });
        self.drain_and_dispatch_zig_events(None);
        if let std::collections::btree_map::Entry::Vacant(entry) = self.pending_dialogs.entry(id) {
            entry.insert(req.clone());
            self.broadcast_event(FyreHostEvent::DialogRequested(req.clone()));
        }
        req
    }

    pub fn emit_console(&mut self, level: FyreConsoleLevel, message: &str) {
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_emit_console(raw, level as u8, CraneBytes::from_str(message));
            }
        });
        self.drain_and_dispatch_zig_events(None);
    }

    pub fn emit_font_face(&mut self, font_face: &FyreFontFacePayload) {
        let mut w = WireWriter::new();
        w.write_font_face(font_face);
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_emit_font_face(raw, CraneBytes::from_slice(&bytes)) };
        });
        self.drain_and_dispatch_zig_events(None);
    }

    pub fn simulate_connection_state(&mut self, tab_id: FyreTabId, state: FyreConnectionState) {
        let mut w = WireWriter::new();
        w.write_connection_state(tab_id.0, &state);
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_simulate_connection_state(
                    raw,
                    tab_id.0,
                    CraneBytes::from_slice(&bytes),
                );
            }
        });
        self.drain_and_dispatch_zig_events(None);
    }

    pub fn load_vml(&mut self, tab_id: FyreTabId, url: &str, vml: &str) -> bool {
        self.load_vml_with_hint(tab_id, url, vml, FyrePresentationHint::None)
    }

    #[must_use]
    pub fn allocate_node_ids(&self, tab_id: FyreTabId, count: u64) -> Option<FyreNodeId> {
        self.handle.allocate_node_ids(tab_id, count)
    }

    #[must_use]
    pub fn allocate_node_id(&self, tab_id: FyreTabId) -> Option<FyreNodeId> {
        self.allocate_node_ids(tab_id, 1)
    }

    pub fn emit_ops(&mut self, tab_id: FyreTabId, ops: Vec<RenderOp>) -> Option<RenderCommit> {
        self.emit_ops_inner(tab_id, ops, None)
    }

    pub fn emit_ops_with_sequence(
        &mut self,
        tab_id: FyreTabId,
        ops: Vec<RenderOp>,
        explicit_sequence: u64,
    ) -> Option<RenderCommit> {
        self.emit_ops_inner(tab_id, ops, Some(explicit_sequence))
    }

    fn emit_ops_inner(
        &mut self,
        tab_id: FyreTabId,
        ops: Vec<RenderOp>,
        explicit_seq: Option<u64>,
    ) -> Option<RenderCommit> {
        let wire_ops: Vec<WireRenderOp> = ops.iter().map(WireRenderOp::from_fyre).collect();
        let bytes = encode_ops_list(&wire_ops);
        let status = self
            .handle
            .with_raw(|raw| {
                let mut out_commit = CraneOwnedBytes::empty();
                // SAFETY: Read lock holds `raw` live.
                let st = unsafe {
                    ffi::crane_mock_host_emit_ops(
                        raw,
                        tab_id.0,
                        CraneBytes::from_slice(&bytes),
                        explicit_seq.is_some(),
                        explicit_seq.unwrap_or(0),
                        &mut out_commit,
                    )
                };
                let _guard = OwnedBytes::from_raw(out_commit);
                st
            })
            .unwrap_or(CRANE_MOCK_ERR_SHUTDOWN);
        self.drain_and_dispatch_zig_events(None);
        if status == CRANE_MOCK_OK {
            self.tabs.get(&tab_id).and_then(|t| t.last_commit.clone())
        } else {
            None
        }
    }

    #[must_use]
    pub fn history(&self, tab_id: FyreTabId) -> Option<&[String]> {
        self.tabs.get(&tab_id).map(|m| m.history.as_slice())
    }

    #[must_use]
    pub fn current_url(&self, tab_id: FyreTabId) -> Option<&str> {
        self.tabs.get(&tab_id).and_then(TabMeta::current_url)
    }

    #[must_use]
    pub fn can_go_back(&self, tab_id: FyreTabId) -> bool {
        self.tabs.get(&tab_id).is_some_and(TabMeta::can_go_back)
    }

    #[must_use]
    pub fn can_go_forward(&self, tab_id: FyreTabId) -> bool {
        self.tabs.get(&tab_id).is_some_and(TabMeta::can_go_forward)
    }

    #[must_use]
    pub fn last_commit(&self, tab_id: FyreTabId) -> Option<&RenderCommit> {
        self.tabs.get(&tab_id).and_then(|m| m.last_commit.as_ref())
    }

    #[must_use]
    pub fn active_lifecycle_template(
        &self,
        tab_id: FyreTabId,
    ) -> Option<&(FyreLifecycleTemplate, FyreLifecycleTemplateTier)> {
        self.tabs.get(&tab_id).and_then(|m| m.active_lifecycle.as_ref())
    }

    #[must_use]
    pub fn dialect_capabilities(&self) -> &FyreDialectCapabilities {
        &self.capabilities
    }

    // ---- All 15 Introspection Queries (`CRANE_QUERY_*`) ----

    #[must_use]
    pub fn query_summary(&self) -> Option<WireHostSummary> {
        self.handle.query_summary()
    }

    #[must_use]
    pub fn query_open_tabs(&self) -> Vec<FyreTabId> {
        self.handle.query_open_tabs()
    }

    #[must_use]
    pub fn query_tab_history(&self, tab_id: FyreTabId) -> Option<WireTabHistory> {
        self.handle.query_tab_history(tab_id)
    }

    #[must_use]
    pub fn last_accept_header(&self) -> Option<String> {
        self.handle.query_last_accept_header(None)
    }

    #[must_use]
    pub fn query_last_accept_header(&self) -> Option<String> {
        self.handle.query_last_accept_header(None)
    }

    #[must_use]
    pub fn query_last_accept_header_for_tab(&self, tab_id: FyreTabId) -> Option<String> {
        self.handle.query_last_accept_header(Some(tab_id))
    }

    #[must_use]
    pub fn query_recorded_inputs(&self) -> Vec<(FyreTabId, FyreInputEvent)> {
        self.handle.query_recorded_inputs()
    }

    #[must_use]
    pub fn query_recorded_navs(&self) -> Vec<(FyreTabId, WireRecordedNavAction)> {
        self.handle.query_recorded_navs()
    }

    #[must_use]
    pub fn query_recorded_dialogs(&self) -> Vec<(u64, FyreDialogResponse)> {
        self.handle.query_recorded_dialogs()
    }

    #[must_use]
    pub fn query_recorded_profiles(&self) -> Vec<WireClientProfile> {
        self.handle.query_recorded_profiles()
    }

    #[must_use]
    pub fn query_recorded_reachability(&self) -> Vec<FyreReachabilityState> {
        self.handle.query_recorded_reachability()
    }

    #[must_use]
    pub fn query_recorded_prefs(&self) -> Vec<FyreUserPreferences> {
        self.handle.query_recorded_prefs()
    }

    #[must_use]
    pub fn query_recorded_memory(&self) -> Vec<u8> {
        self.handle.query_recorded_memory()
    }

    #[must_use]
    pub fn query_capability_ids(&self) -> Vec<String> {
        self.handle.query_capability_ids()
    }

    #[must_use]
    pub fn dialect_manifest_to_json(manifest: &FyreDialectManifest) -> Option<String> {
        let bytes = encode_dialect_manifest(manifest);
        ffi::wire_to_json(CRANE_WIRE_KIND_DIALECT_MANIFEST, &bytes).ok()
    }

    fn broadcast_commit(&mut self, commit: RenderCommit) {
        self.commit_subscribers.retain(|tx| tx.send(commit.clone()).is_ok());
        self.broadcast_event(FyreHostEvent::Commit(commit));
    }

    fn broadcast_event(&mut self, event: FyreHostEvent) {
        self.event_subscribers.retain(|tx| tx.send(event.clone()).is_ok());
    }

    fn sync_tab_history(&mut self, tab_id: FyreTabId) {
        if let Some(hist) = self.handle.query_tab_history(tab_id)
            && let Some(meta) = self.tabs.get_mut(&tab_id)
        {
            meta.history = hist.urls;
            meta.history_index = usize::try_from(hist.current_index)
                .ok()
                .filter(|&i| i < meta.history.len());
        }
    }

    fn sync_lifecycle_templates_from_vml(&mut self, url: &str, vml: &str) {
        self.lifecycle_store.set_origin_from_url(url);
        if let Ok(parsed) = LocalVmlParser::parse(vml) {
            if !parsed.head.lifecycle_templates.is_empty() {
                self.lifecycle_store
                    .set_live_templates_for_origin(url, parsed.head.lifecycle_templates, true);
            }
            for ff in parsed.head.font_faces {
                self.broadcast_event(FyreHostEvent::FontFace { tab_id: FyreTabId(0), font: ff });
            }
        }
    }

    fn drain_and_dispatch_zig_events(&mut self, route_url_hint: Option<&str>) {
        if let Some(outcome) = self.outcome_sink.lock().ok().and_then(|mut g| g.take())
            && let DynamicRouteOutcome::Ok { url, vml } = outcome
        {
            self.sync_lifecycle_templates_from_vml(&url, &vml);
        } else if let Some(url) = route_url_hint {
            let path_key = extract_path_key(url);
            if let Some(vml) = self
                .static_route_vml
                .get(&path_key)
                .or_else(|| self.static_route_vml.get(url))
                .cloned()
            {
                self.sync_lifecycle_templates_from_vml(url, &vml);
            }
        }

        let raw_events = self.event_sink.drain();
        for ev in raw_events {
            let tab_id = FyreTabId(ev.tab_id);
            match ev.kind {
                CRANE_EVENT_RENDER_COMMIT => {
                    if let Ok(wire_commit) = WireReader::new(&ev.payload).read_render_commit() {
                        let commit = wire_commit.to_fyre();
                        if let Some(meta) = self.tabs.get_mut(&tab_id) {
                            meta.last_commit = Some(commit.clone());
                        }
                        self.broadcast_commit(commit);
                    }
                }
                CRANE_EVENT_NAVIGATION => {
                    if let Ok(nav) = WireReader::new(&ev.payload).read_navigation_event() {
                        self.sync_tab_history(tab_id);
                        self.lifecycle_store.set_origin_from_url(&nav.url);
                        let (can_back, can_fwd) = self
                            .tabs
                            .get(&tab_id)
                            .map_or((false, false), |m| (m.can_go_back(), m.can_go_forward()));
                        if let Some(meta) = self.tabs.get_mut(&tab_id) {
                            meta.last_requested_url = Some(nav.url.clone());
                            meta.connection_state = FyreConnectionState::Connected;
                            meta.active_lifecycle = None;
                        }
                        self.broadcast_event(FyreHostEvent::Navigation(
                            FyreNavigationEvent::Committed {
                                tab_id,
                                url: nav.url,
                                title: nav.title,
                                entry_index: usize::try_from(nav.entry_index).unwrap_or(0),
                                entry_key: nav.entry_key,
                                can_go_back: can_back,
                                can_go_forward: can_fwd,
                                presentation_hint: nav.presentation_hint,
                                navigation_kind: nav.kind,
                            },
                        ));
                    }
                }
                CRANE_EVENT_DIALOG_REQUEST => {
                    if let Ok(req) = WireReader::new(&ev.payload).read_dialog_request() {
                        let dialog = req.to_fyre();
                        self.pending_dialogs.insert(dialog.id, dialog.clone());
                        self.broadcast_event(FyreHostEvent::DialogRequested(dialog));
                    }
                }
                CRANE_EVENT_CONSOLE => {
                    if let Ok(msg) = WireReader::new(&ev.payload).read_console_event() {
                        self.broadcast_event(FyreHostEvent::Console(msg));
                    }
                }
                CRANE_EVENT_NAVIGATION_FAILURE => {
                    if let Ok(fail) = WireReader::new(&ev.payload).read_navigation_failure() {
                        let status_u16 = fail.status_code.and_then(|c| u16::try_from(c).ok());
                        let kind = if fail.is_offline {
                            FyreLifecycleTemplateKind::Disconnected
                        } else if status_u16 == Some(404) {
                            FyreLifecycleTemplateKind::NotFound
                        } else {
                            FyreLifecycleTemplateKind::Error
                        };
                        let active_tpl = self
                            .lifecycle_store
                            .resolve_for_origin(&fail.url, kind)
                            .map(|(t, tier)| (t.clone(), tier));
                        if let Some(meta) = self.tabs.get_mut(&tab_id) {
                            meta.active_lifecycle.clone_from(&active_tpl);
                            meta.connection_state = if fail.is_offline {
                                FyreConnectionState::Disconnected {
                                    reason: Some(fail.message.clone()),
                                }
                            } else {
                                FyreConnectionState::Error {
                                    status_code: status_u16,
                                    message: fail.message.clone(),
                                    failed_url: (!fail.url.is_empty()).then_some(fail.url.clone()),
                                }
                            };
                        }
                        self.broadcast_event(FyreHostEvent::Navigation(
                            FyreNavigationEvent::Failed {
                                tab_id,
                                url: fail.url,
                                status_code: status_u16,
                                message: fail.message,
                                is_offline: fail.is_offline,
                            },
                        ));
                        self.broadcast_event(FyreHostEvent::LifecycleTemplateChanged {
                            tab_id,
                            active: active_tpl,
                        });
                    }
                }
                CRANE_EVENT_CONNECTION_STATE => {
                    if let Ok(state) = WireReader::new(&ev.payload).read_connection_state() {
                        let tpl_kind = match &state {
                            FyreConnectionState::Launch => Some(FyreLifecycleTemplateKind::Launch),
                            FyreConnectionState::Connecting => {
                                Some(FyreLifecycleTemplateKind::Connecting)
                            }
                            FyreConnectionState::Connected => None,
                            FyreConnectionState::Disconnected { .. } => {
                                Some(FyreLifecycleTemplateKind::Disconnected)
                            }
                            FyreConnectionState::Error { status_code: Some(404), .. } => {
                                Some(FyreLifecycleTemplateKind::NotFound)
                            }
                            FyreConnectionState::Error { .. } => {
                                Some(FyreLifecycleTemplateKind::Error)
                            }
                        };
                        let active_tpl = tpl_kind
                            .and_then(|k| self.lifecycle_store.resolve(k))
                            .map(|(t, tier)| (t.clone(), tier));
                        if let Some(meta) = self.tabs.get_mut(&tab_id) {
                            meta.connection_state = state.clone();
                            meta.active_lifecycle.clone_from(&active_tpl);
                        }
                        self.broadcast_event(FyreHostEvent::ConnectionChanged { tab_id, state });
                        self.broadcast_event(FyreHostEvent::LifecycleTemplateChanged {
                            tab_id,
                            active: active_tpl,
                        });
                    }
                }
                CRANE_EVENT_FONT_FACE => {
                    if let Ok(ff) = WireReader::new(&ev.payload).read_font_face() {
                        self.broadcast_event(FyreHostEvent::FontFace { tab_id, font: ff });
                    }
                }
                _ => {}
            }
        }
    }
}

impl FyreHost for LocalVmlMockHost {
    fn start(&mut self) -> bool {
        self.handle.start()
    }

    fn shutdown(&mut self) {
        self.handle.shutdown();
    }

    fn create_tab(&mut self, initial_url: Option<&str>) -> FyreTabId {
        let raw_id = self
            .handle
            .with_raw(|raw| {
                let mut id = 0u64;
                // SAFETY: Read lock holds `raw` live and `id` is a valid stack out-pointer.
                let status =
                    unsafe { ffi::crane_mock_host_create_tab(raw, CraneBytes::empty(), &mut id) };
                assert_eq!(status, CRANE_MOCK_OK, "crane_mock_host_create_tab failed");
                id
            })
            .expect("host handle destroyed before create_tab");
        let tab_id = FyreTabId(raw_id);
        self.tabs.insert(tab_id, TabMeta::new());
        if let Some(url) = initial_url {
            self.navigate(tab_id, url);
        }
        tab_id
    }

    fn close_tab(&mut self, tab_id: FyreTabId) {
        let to_cancel: Vec<u64> = self
            .pending_dialogs
            .iter()
            .filter_map(|(&id, req)| (req.tab_id == tab_id).then_some(id))
            .collect();
        for id in to_cancel {
            self.respond_dialog(id, FyreDialogResponse::Dismissed);
        }
        self.tabs.remove(&tab_id);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_close_tab(raw, tab_id.0) };
        });
        self.drain_and_dispatch_zig_events(None);
    }

    fn navigate(&mut self, tab_id: FyreTabId, url: &str) {
        if !self.tabs.contains_key(&tab_id) {
            return;
        }
        let path_key = extract_path_key(url);
        if let Some(meta) = self.tabs.get_mut(&tab_id) {
            meta.last_requested_url = Some(url.to_owned());
        }
        self.lifecycle_store.set_origin_from_url(url);
        self.broadcast_event(FyreHostEvent::Navigation(FyreNavigationEvent::Started {
            tab_id,
            url: url.to_owned(),
        }));

        if let Some(code) = self
            .simulated_route_status
            .get(&path_key)
            .copied()
            .or(self.global_simulated_status)
        {
            let fail = WireNavigationFailure {
                tab_id: tab_id.0,
                url: url.to_owned(),
                message: format!("Simulated HTTP {code} failure for '{url}'."),
                status_code: Some(i32::from(code)),
                is_offline: false,
            };
            let mut w = WireWriter::new();
            w.write_navigation_failure(&fail);
            let bytes = w.into_bytes();
            let _ = self.handle.with_raw(|raw| {
                // SAFETY: Read lock holds `raw` live.
                unsafe {
                    ffi::crane_mock_host_emit_navigation_failure(
                        raw,
                        tab_id.0,
                        CraneBytes::from_slice(&bytes),
                    );
                }
            });
            self.drain_and_dispatch_zig_events(None);
            return;
        }

        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_navigate(raw, tab_id.0, CraneBytes::from_str(url)) };
        });
        self.drain_and_dispatch_zig_events(Some(url));
    }

    fn go_back(&mut self, tab_id: FyreTabId) -> bool {
        self.go_history(tab_id, -1)
    }

    fn go_forward(&mut self, tab_id: FyreTabId) -> bool {
        self.go_history(tab_id, 1)
    }

    fn go_history(&mut self, tab_id: FyreTabId, delta: isize) -> bool {
        if delta == 0 {
            return false;
        }
        let clamped = delta.clamp(-MAX_HISTORY_DELTA, MAX_HISTORY_DELTA);
        let prev_idx = self.tabs.get(&tab_id).and_then(|m| m.history_index);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_go_history(raw, tab_id.0, clamped as i64) };
        });
        self.drain_and_dispatch_zig_events(None);
        self.sync_tab_history(tab_id);
        self.tabs.get(&tab_id).and_then(|m| m.history_index) != prev_idx
    }

    fn reload(&mut self, tab_id: FyreTabId) {
        let current_url = self
            .tabs
            .get(&tab_id)
            .and_then(TabMeta::current_url)
            .map(str::to_owned);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_reload(raw, tab_id.0) };
        });
        self.drain_and_dispatch_zig_events(current_url.as_deref());
    }

    fn pop_to_root(&mut self, tab_id: FyreTabId) -> bool {
        let Some(idx) = self.tabs.get(&tab_id).and_then(|m| m.history_index) else {
            return false;
        };
        if idx == 0 {
            return false;
        }
        let delta = -(isize::try_from(idx).unwrap_or(MAX_HISTORY_DELTA));
        self.go_history(tab_id, delta)
    }

    fn request_resync(&mut self, tab_id: FyreTabId) {
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_request_resync(raw, tab_id.0) };
        });
        self.drain_and_dispatch_zig_events(None);
    }

    fn dispatch_input(&mut self, tab_id: FyreTabId, event: FyreInputEvent) {
        if let FyreInputEvent::CustomEvent { node_id, name, detail_json: Some(json) } = &event
            && let Err(diag) = validate_custom_event_json(*node_id, name, json)
        {
            self.broadcast_event(FyreHostEvent::Diagnostic {
                tab_id: Some(tab_id),
                diagnostic: diag,
            });
            return;
        }

        let bytes = encode_input_event(&event);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_dispatch_input(raw, tab_id.0, CraneBytes::from_slice(&bytes));
            }
        });
        self.drain_and_dispatch_zig_events(None);

        let mut callbacks = std::mem::take(&mut self.input_callbacks);
        for cb in &mut callbacks {
            cb(self, tab_id, &event);
        }
        callbacks.append(&mut self.input_callbacks);
        self.input_callbacks = callbacks;
    }

    fn respond_dialog(&mut self, request_id: u64, response: FyreDialogResponse) -> bool {
        if self.pending_dialogs.remove(&request_id).is_none() {
            return false;
        }
        let wire_resp = WireDialogResponse::from_fyre(&response);
        let mut w = WireWriter::new();
        w.write_dialog_response(&wire_resp);
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_respond_dialog(
                    raw,
                    request_id,
                    CraneBytes::from_slice(&bytes),
                );
            }
        });
        self.drain_and_dispatch_zig_events(None);

        let mut callbacks = std::mem::take(&mut self.dialog_callbacks);
        for cb in &mut callbacks {
            cb(self, request_id, &response);
        }
        callbacks.append(&mut self.dialog_callbacks);
        self.dialog_callbacks = callbacks;
        true
    }

    fn set_client_profile(&mut self, profile: FyreClientProfile) {
        self.profile = profile.clone();
        self.handle.set_client_profile(&profile);
        self.drain_and_dispatch_zig_events(None);
    }

    fn client_profile(&self) -> &FyreClientProfile {
        &self.profile
    }

    fn set_preferences(&mut self, prefs: FyreUserPreferences) {
        self.handle.set_preferences(prefs);
        self.drain_and_dispatch_zig_events(None);
    }

    fn set_css_env(&mut self, tab_id: FyreTabId, env: FyreCssEnv) {
        self.handle.set_css_env(tab_id, env);
    }

    fn set_viewport(&mut self, tab_id: FyreTabId, metrics: FyreViewportMetrics) {
        if let Some(meta) = self.tabs.get(&tab_id) {
            meta.geometry.update_viewport(metrics);
        }
        self.handle.set_viewport(tab_id, metrics);
        self.drain_and_dispatch_zig_events(None);
    }

    fn set_visibility(&mut self, tab_id: FyreTabId, visible: bool) {
        self.handle.set_visibility(tab_id, visible);
    }

    fn set_network_reachability(&mut self, state: FyreReachabilityState) {
        self.handle.set_network_reachability(&state);
    }

    fn notify_layout_updated(&mut self, tab_id: FyreTabId) {
        self.handle.notify_layout_updated(tab_id);
    }

    fn notify_memory_pressure(&mut self, level: FyreMemoryPressureLevel) {
        self.handle.notify_memory_pressure(level);
    }

    fn flush_storage(&mut self) {
        self.lifecycle_store.flush_to_disk();
        self.handle.flush_storage();
    }

    fn register_capability_id(&mut self, capability_id: &str) {
        self.handle.register_capability_id(capability_id);
    }

    fn unregister_capability_id(&mut self, capability_id: &str) {
        self.handle.unregister_capability_id(capability_id);
    }

    fn set_capability_hook(&mut self, hook: Option<CapabilityHookFn>) {
        self.handle.set_capability_hook(hook);
    }

    fn invoke_capability(
        &self,
        capability_id: &str,
        method: &str,
        payload_json: &str,
    ) -> Result<String, String> {
        self.handle.invoke_capability(capability_id, method, payload_json)
    }

    fn set_native_function_hook(&mut self, hook: Option<NativeFunctionHookFn>) {
        self.handle.set_native_function_hook(hook);
    }

    fn invoke_native_function(
        &self,
        tab_id: FyreTabId,
        node_id: FyreNodeId,
        fn_name: &str,
        arg_json: &str,
    ) -> Result<String, String> {
        self.handle.invoke_native_function(tab_id, node_id, fn_name, arg_json)
    }

    fn register_dialect_manifest(&mut self, manifest: &FyreDialectManifest) -> Result<(), c_int> {
        self.handle.register_dialect_manifest(manifest)
    }

    fn set_dialect_capabilities(&mut self, capabilities: FyreDialectCapabilities) {
        self.capabilities = capabilities.clone();
        self.handle.set_dialect_capabilities(&capabilities);
        self.drain_and_dispatch_zig_events(None);
    }

    fn query_dialect_manifest(&self) -> Option<FyreDialectManifest> {
        self.handle.query_dialect_manifest()
    }

    fn start_devtools(&mut self, options: &FyreDevToolsOptions) -> Result<FyreDevToolsInfo, String> {
        self.handle.start_devtools(options)
    }

    fn stop_devtools(&mut self) {
        self.handle.stop_devtools();
    }

    fn query_devtools_info(&self) -> Option<FyreDevToolsInfo> {
        self.handle.query_devtools_info()
    }

    fn load_vml_with_hint(
        &mut self,
        tab_id: FyreTabId,
        url: &str,
        vml: &str,
        hint: FyrePresentationHint,
    ) -> bool {
        self.sync_lifecycle_templates_from_vml(url, vml);
        let status = self
            .handle
            .with_raw(|raw| {
                let mut out = CraneOwnedBytes::empty();
                // SAFETY: Read lock holds `raw` live and slices live for the call.
                let st = unsafe {
                    ffi::crane_mock_host_load_vml_ex(
                        raw,
                        tab_id.0,
                        CraneBytes::from_str(url),
                        CraneBytes::from_str(vml),
                        hint as u8,
                        &mut out,
                    )
                };
                let _guard = OwnedBytes::from_raw(out);
                st
            })
            .unwrap_or(CRANE_MOCK_ERR_SHUTDOWN);
        self.drain_and_dispatch_zig_events(None);
        status == CRANE_MOCK_OK
    }

    fn node_snapshot(&self, tab_id: FyreTabId) -> Option<FyreSubtreeNode> {
        self.handle.query_tab_tree(tab_id)
    }

    fn connection_state(&self, tab_id: FyreTabId) -> Option<FyreConnectionState> {
        self.tabs.get(&tab_id).map(|m| m.connection_state.clone())
    }

    fn geometry_snapshot(&self, tab_id: FyreTabId) -> Option<Arc<GeometrySnapshot>> {
        self.tabs.get(&tab_id).map(|m| Arc::clone(&m.geometry))
    }

    fn pending_dialogs(&self) -> Vec<FyreDialogRequest> {
        self.pending_dialogs.values().cloned().collect()
    }

    fn lifecycle_templates(&self) -> &FyreLifecycleTemplateStore {
        &self.lifecycle_store
    }

    fn lifecycle_templates_mut(&mut self) -> &mut FyreLifecycleTemplateStore {
        &mut self.lifecycle_store
    }

    fn subscribe_commits(&mut self) -> Receiver<RenderCommit> {
        let (tx, rx) = mpsc::channel();
        self.commit_subscribers.push(tx);
        rx
    }

    fn subscribe_events(&mut self) -> Receiver<FyreHostEvent> {
        let (tx, rx) = mpsc::channel();
        self.event_subscribers.push(tx);
        rx
    }
}

// ============================================================================
// ProgrammaticMockHost (CRANE_HOST_MODE_PROGRAMMATIC = 1)
// ============================================================================

/// Programmatic test harness host (`CRANE_HOST_MODE_PROGRAMMATIC = 1`) backed by `crane-mock` `v0.3.0`.
pub struct ProgrammaticMockHost {
    handle: Arc<CraneHostHandle>,
    event_sink: Arc<EventSink>,
    profile: FyreClientProfile,
    capabilities: FyreDialectCapabilities,
    lifecycle_store: FyreLifecycleTemplateStore,
    next_dialog_id: u64,
    tabs: BTreeMap<FyreTabId, TabMeta>,
    pending_dialogs: BTreeMap<u64, FyreDialogRequest>,
    commit_subscribers: Vec<Sender<RenderCommit>>,
    event_subscribers: Vec<Sender<FyreHostEvent>>,
}

impl Default for ProgrammaticMockHost {
    fn default() -> Self {
        Self::new(FyreClientProfile::default())
    }
}

impl ProgrammaticMockHost {
    /// Creates a new [`ProgrammaticMockHost`] for `profile.dialect`.
    #[must_use]
    pub fn new(profile: FyreClientProfile) -> Self {
        let caps = FyreDialectCapabilities::empty(&profile.dialect);
        Self::with_capabilities(profile, caps)
    }

    /// Creates a new [`ProgrammaticMockHost`] pre-configured with explicit [`FyreDialectCapabilities`].
    #[must_use]
    pub fn with_capabilities(
        profile: FyreClientProfile,
        capabilities: FyreDialectCapabilities,
    ) -> Self {
        let event_sink = Arc::new(EventSink::new());
        let handle = Arc::new(CraneHostHandle::create(
            CRANE_HOST_MODE_PROGRAMMATIC,
            &profile.dialect,
            &event_sink,
        ));
        let host = Self {
            handle,
            event_sink,
            profile: profile.clone(),
            capabilities: capabilities.clone(),
            lifecycle_store: FyreLifecycleTemplateStore::new(),
            next_dialog_id: 1,
            tabs: BTreeMap::new(),
            pending_dialogs: BTreeMap::new(),
            commit_subscribers: Vec::new(),
            event_subscribers: Vec::new(),
        };
        host.handle.set_client_profile(&profile);
        host.handle.set_dialect_capabilities(&capabilities);
        let _ = host.event_sink.drain();
        host
    }

    #[must_use]
    pub fn handle(&self) -> Arc<CraneHostHandle> {
        Arc::clone(&self.handle)
    }

    pub fn destroy(&self) {
        self.handle.destroy();
    }

    pub fn set_input_hook(&mut self, hook: Option<InputHookFn>) {
        self.handle.set_input_hook(hook);
    }

    pub fn set_dialog_hook(&mut self, hook: Option<DialogHookFn>) {
        self.handle.set_dialog_hook(hook);
    }

    pub fn set_profile_hook(&mut self, hook: Option<ProfileHookFn>) {
        self.handle.set_profile_hook(hook);
    }

    #[must_use]
    pub fn allocate_node_ids(&self, tab_id: FyreTabId, count: u64) -> Option<FyreNodeId> {
        self.handle.allocate_node_ids(tab_id, count)
    }

    pub fn emit_raw_commit(&mut self, commit: &RenderCommit) {
        let bytes = encode_render_commit(commit);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_emit_commit(raw, CraneBytes::from_slice(&bytes)) };
        });
        self.drain_events();
    }

    pub fn emit_ops(&mut self, tab_id: FyreTabId, ops: Vec<RenderOp>) -> Option<RenderCommit> {
        self.emit_ops_inner(tab_id, ops, None)
    }

    pub fn emit_ops_with_sequence(
        &mut self,
        tab_id: FyreTabId,
        ops: Vec<RenderOp>,
        explicit_sequence: u64,
    ) -> Option<RenderCommit> {
        self.emit_ops_inner(tab_id, ops, Some(explicit_sequence))
    }

    fn emit_ops_inner(
        &mut self,
        tab_id: FyreTabId,
        ops: Vec<RenderOp>,
        explicit_seq: Option<u64>,
    ) -> Option<RenderCommit> {
        let wire_ops: Vec<WireRenderOp> = ops.iter().map(WireRenderOp::from_fyre).collect();
        let bytes = encode_ops_list(&wire_ops);
        let status = self
            .handle
            .with_raw(|raw| {
                let mut out_commit = CraneOwnedBytes::empty();
                // SAFETY: Read lock holds `raw` live.
                let st = unsafe {
                    ffi::crane_mock_host_emit_ops(
                        raw,
                        tab_id.0,
                        CraneBytes::from_slice(&bytes),
                        explicit_seq.is_some(),
                        explicit_seq.unwrap_or(0),
                        &mut out_commit,
                    )
                };
                let _guard = OwnedBytes::from_raw(out_commit);
                st
            })
            .unwrap_or(CRANE_MOCK_ERR_SHUTDOWN);
        self.drain_events();
        if status == CRANE_MOCK_OK {
            self.tabs.get(&tab_id).and_then(|t| t.last_commit.clone())
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_navigation(
        &mut self,
        tab_id: FyreTabId,
        kind: FyreNavigationKind,
        url: impl Into<String>,
        title: Option<String>,
        entry_index: i32,
        entry_key: impl Into<String>,
        presentation_hint: FyrePresentationHint,
    ) {
        let nav = WireNavigationEvent {
            tab_id: tab_id.0,
            kind,
            url: url.into(),
            title,
            entry_index,
            entry_key: entry_key.into(),
            presentation_hint,
        };
        let mut w = WireWriter::new();
        w.write_navigation_event(&nav);
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_emit_navigation(raw, CraneBytes::from_slice(&bytes)) };
        });
        self.drain_events();
    }

    pub fn emit_navigation_failure(&mut self, failure: &FyreNavigationFailure) {
        let wire_fail = WireNavigationFailure {
            tab_id: failure.tab_id.0,
            url: failure.url.clone(),
            message: failure.message.clone(),
            status_code: failure.status_code.map(i32::from),
            is_offline: failure.is_offline,
        };
        let mut w = WireWriter::new();
        w.write_navigation_failure(&wire_fail);
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_emit_navigation_failure(
                    raw,
                    failure.tab_id.0,
                    CraneBytes::from_slice(&bytes),
                );
            }
        });
        self.drain_events();
    }

    pub fn emit_dialog(&mut self, tab_id: FyreTabId, kind: FyreDialogKind) -> FyreDialogRequest {
        let id = self.next_dialog_id;
        self.next_dialog_id = self.next_dialog_id.saturating_add(1);
        let req = FyreDialogRequest { id, tab_id, kind: kind.clone() };
        let (wire_kind, message, default_text) = match kind {
            FyreDialogKind::Alert(m) => (0u8, m, String::new()),
            FyreDialogKind::Confirm(m) => (1u8, m, String::new()),
            FyreDialogKind::Prompt { message, default_text } => (2u8, message, default_text),
        };
        let mut w = WireWriter::new();
        w.write_dialog_request(&WireDialogRequest {
            id,
            tab_id: tab_id.0,
            kind: wire_kind,
            message,
            default_text,
        });
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_emit_dialog(raw, CraneBytes::from_slice(&bytes)) };
        });
        self.drain_events();
        req
    }

    pub fn emit_console(&mut self, level: FyreConsoleLevel, message: &str) {
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_emit_console(raw, level as u8, CraneBytes::from_str(message));
            }
        });
        self.drain_events();
    }

    pub fn emit_font_face(&mut self, font_face: &FyreFontFacePayload) {
        let mut w = WireWriter::new();
        w.write_font_face(font_face);
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_emit_font_face(raw, CraneBytes::from_slice(&bytes)) };
        });
        self.drain_events();
    }

    pub fn simulate_connection_state(&mut self, tab_id: FyreTabId, state: FyreConnectionState) {
        let mut w = WireWriter::new();
        w.write_connection_state(tab_id.0, &state);
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_simulate_connection_state(
                    raw,
                    tab_id.0,
                    CraneBytes::from_slice(&bytes),
                );
            }
        });
        self.drain_events();
    }

    pub fn load_vml(&mut self, tab_id: FyreTabId, url: &str, vml: &str) -> bool {
        self.load_vml_with_hint(tab_id, url, vml, FyrePresentationHint::None)
    }

    // ---- All 15 Introspection Queries (`CRANE_QUERY_*`) ----

    #[must_use]
    pub fn query_summary(&self) -> Option<WireHostSummary> {
        self.handle.query_summary()
    }

    #[must_use]
    pub fn query_open_tabs(&self) -> Vec<FyreTabId> {
        self.handle.query_open_tabs()
    }

    #[must_use]
    pub fn query_tab_history(&self, tab_id: FyreTabId) -> Option<WireTabHistory> {
        self.handle.query_tab_history(tab_id)
    }

    #[must_use]
    pub fn query_last_accept_header(&self) -> Option<String> {
        self.handle.query_last_accept_header(None)
    }

    #[must_use]
    pub fn query_recorded_inputs(&self) -> Vec<(FyreTabId, FyreInputEvent)> {
        self.handle.query_recorded_inputs()
    }

    #[must_use]
    pub fn query_recorded_navs(&self) -> Vec<(FyreTabId, WireRecordedNavAction)> {
        self.handle.query_recorded_navs()
    }

    #[must_use]
    pub fn query_recorded_dialogs(&self) -> Vec<(u64, FyreDialogResponse)> {
        self.handle.query_recorded_dialogs()
    }

    #[must_use]
    pub fn query_recorded_profiles(&self) -> Vec<WireClientProfile> {
        self.handle.query_recorded_profiles()
    }

    #[must_use]
    pub fn query_recorded_reachability(&self) -> Vec<FyreReachabilityState> {
        self.handle.query_recorded_reachability()
    }

    #[must_use]
    pub fn query_recorded_prefs(&self) -> Vec<FyreUserPreferences> {
        self.handle.query_recorded_prefs()
    }

    #[must_use]
    pub fn query_recorded_memory(&self) -> Vec<u8> {
        self.handle.query_recorded_memory()
    }

    #[must_use]
    pub fn query_capability_ids(&self) -> Vec<String> {
        self.handle.query_capability_ids()
    }

    fn broadcast_commit(&mut self, commit: RenderCommit) {
        self.commit_subscribers.retain(|tx| tx.send(commit.clone()).is_ok());
        self.broadcast_event(FyreHostEvent::Commit(commit));
    }

    fn broadcast_event(&mut self, event: FyreHostEvent) {
        self.event_subscribers.retain(|tx| tx.send(event.clone()).is_ok());
    }

    fn drain_events(&mut self) {
        for ev in self.event_sink.drain() {
            let tab_id = FyreTabId(ev.tab_id);
            match ev.kind {
                CRANE_EVENT_RENDER_COMMIT => {
                    if let Ok(wc) = WireReader::new(&ev.payload).read_render_commit() {
                        let commit = wc.to_fyre();
                        if let Some(meta) = self.tabs.get_mut(&tab_id) {
                            meta.last_commit = Some(commit.clone());
                        }
                        self.broadcast_commit(commit);
                    }
                }
                CRANE_EVENT_NAVIGATION => {
                    if let Ok(nav) = WireReader::new(&ev.payload).read_navigation_event() {
                        self.lifecycle_store.set_origin_from_url(&nav.url);
                        if let Some(meta) = self.tabs.get_mut(&tab_id) {
                            meta.last_requested_url = Some(nav.url.clone());
                            meta.connection_state = FyreConnectionState::Connected;
                            meta.active_lifecycle = None;
                        }
                        self.broadcast_event(FyreHostEvent::Navigation(
                            FyreNavigationEvent::Committed {
                                tab_id,
                                url: nav.url,
                                title: nav.title,
                                entry_index: usize::try_from(nav.entry_index).unwrap_or(0),
                                entry_key: nav.entry_key,
                                can_go_back: nav.entry_index > 0,
                                can_go_forward: false,
                                presentation_hint: nav.presentation_hint,
                                navigation_kind: nav.kind,
                            },
                        ));
                    }
                }
                CRANE_EVENT_DIALOG_REQUEST => {
                    if let Ok(req) = WireReader::new(&ev.payload).read_dialog_request() {
                        let dialog = req.to_fyre();
                        self.pending_dialogs.insert(dialog.id, dialog.clone());
                        self.broadcast_event(FyreHostEvent::DialogRequested(dialog));
                    }
                }
                CRANE_EVENT_CONSOLE => {
                    if let Ok(msg) = WireReader::new(&ev.payload).read_console_event() {
                        self.broadcast_event(FyreHostEvent::Console(msg));
                    }
                }
                CRANE_EVENT_NAVIGATION_FAILURE => {
                    if let Ok(fail) = WireReader::new(&ev.payload).read_navigation_failure() {
                        let status_u16 = fail.status_code.and_then(|c| u16::try_from(c).ok());
                        self.broadcast_event(FyreHostEvent::Navigation(
                            FyreNavigationEvent::Failed {
                                tab_id,
                                url: fail.url,
                                status_code: status_u16,
                                message: fail.message,
                                is_offline: fail.is_offline,
                            },
                        ));
                    }
                }
                CRANE_EVENT_CONNECTION_STATE => {
                    if let Ok(state) = WireReader::new(&ev.payload).read_connection_state() {
                        if let Some(meta) = self.tabs.get_mut(&tab_id) {
                            meta.connection_state = state.clone();
                        }
                        self.broadcast_event(FyreHostEvent::ConnectionChanged { tab_id, state });
                    }
                }
                CRANE_EVENT_FONT_FACE => {
                    if let Ok(ff) = WireReader::new(&ev.payload).read_font_face() {
                        self.broadcast_event(FyreHostEvent::FontFace { tab_id, font: ff });
                    }
                }
                _ => {}
            }
        }
    }
}

impl FyreHost for ProgrammaticMockHost {
    fn start(&mut self) -> bool {
        self.handle.start()
    }

    fn shutdown(&mut self) {
        self.handle.shutdown();
    }

    fn create_tab(&mut self, initial_url: Option<&str>) -> FyreTabId {
        let raw_id = self
            .handle
            .with_raw(|raw| {
                let mut id = 0u64;
                let url_bytes = initial_url.map_or(CraneBytes::empty(), CraneBytes::from_str);
                // SAFETY: Read lock holds `raw` live.
                let status = unsafe { ffi::crane_mock_host_create_tab(raw, url_bytes, &mut id) };
                assert_eq!(status, CRANE_MOCK_OK, "crane_mock_host_create_tab failed");
                id
            })
            .expect("host handle destroyed before create_tab");
        let tab_id = FyreTabId(raw_id);
        self.tabs.insert(tab_id, TabMeta::new());
        self.drain_events();
        tab_id
    }

    fn close_tab(&mut self, tab_id: FyreTabId) {
        self.tabs.remove(&tab_id);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_close_tab(raw, tab_id.0) };
        });
        self.drain_events();
    }

    fn navigate(&mut self, tab_id: FyreTabId, url: &str) {
        self.lifecycle_store.set_origin_from_url(url);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_navigate(raw, tab_id.0, CraneBytes::from_str(url)) };
        });
        self.drain_events();
    }

    fn go_back(&mut self, tab_id: FyreTabId) -> bool {
        self.go_history(tab_id, -1)
    }

    fn go_forward(&mut self, tab_id: FyreTabId) -> bool {
        self.go_history(tab_id, 1)
    }

    fn go_history(&mut self, tab_id: FyreTabId, delta: isize) -> bool {
        if delta == 0 {
            return false;
        }
        let clamped = delta.clamp(-MAX_HISTORY_DELTA, MAX_HISTORY_DELTA);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_go_history(raw, tab_id.0, clamped as i64) };
        });
        self.drain_events();
        true
    }

    fn reload(&mut self, tab_id: FyreTabId) {
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_reload(raw, tab_id.0) };
        });
        self.drain_events();
    }

    fn pop_to_root(&mut self, tab_id: FyreTabId) -> bool {
        self.go_history(tab_id, -MAX_HISTORY_DELTA)
    }

    fn request_resync(&mut self, tab_id: FyreTabId) {
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe { ffi::crane_mock_host_request_resync(raw, tab_id.0) };
        });
        self.drain_events();
    }

    fn dispatch_input(&mut self, tab_id: FyreTabId, event: FyreInputEvent) {
        if let FyreInputEvent::CustomEvent { node_id, name, detail_json: Some(json) } = &event
            && let Err(diag) = validate_custom_event_json(*node_id, name, json)
        {
            self.broadcast_event(FyreHostEvent::Diagnostic {
                tab_id: Some(tab_id),
                diagnostic: diag,
            });
            return;
        }
        let bytes = encode_input_event(&event);
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_dispatch_input(raw, tab_id.0, CraneBytes::from_slice(&bytes));
            }
        });
        self.drain_events();
    }

    fn respond_dialog(&mut self, request_id: u64, response: FyreDialogResponse) -> bool {
        let existed = self.pending_dialogs.remove(&request_id).is_some();
        let wire_resp = WireDialogResponse::from_fyre(&response);
        let mut w = WireWriter::new();
        w.write_dialog_response(&wire_resp);
        let bytes = w.into_bytes();
        let _ = self.handle.with_raw(|raw| {
            // SAFETY: Read lock holds `raw` live.
            unsafe {
                ffi::crane_mock_host_respond_dialog(
                    raw,
                    request_id,
                    CraneBytes::from_slice(&bytes),
                );
            }
        });
        self.drain_events();
        existed
    }

    fn set_client_profile(&mut self, profile: FyreClientProfile) {
        self.profile = profile.clone();
        self.handle.set_client_profile(&profile);
        self.drain_events();
    }

    fn client_profile(&self) -> &FyreClientProfile {
        &self.profile
    }

    fn set_preferences(&mut self, prefs: FyreUserPreferences) {
        self.handle.set_preferences(prefs);
    }

    fn set_css_env(&mut self, tab_id: FyreTabId, env: FyreCssEnv) {
        self.handle.set_css_env(tab_id, env);
    }

    fn set_viewport(&mut self, tab_id: FyreTabId, metrics: FyreViewportMetrics) {
        if let Some(meta) = self.tabs.get(&tab_id) {
            meta.geometry.update_viewport(metrics);
        }
        self.handle.set_viewport(tab_id, metrics);
    }

    fn set_visibility(&mut self, tab_id: FyreTabId, visible: bool) {
        self.handle.set_visibility(tab_id, visible);
    }

    fn set_network_reachability(&mut self, state: FyreReachabilityState) {
        self.handle.set_network_reachability(&state);
    }

    fn notify_layout_updated(&mut self, tab_id: FyreTabId) {
        self.handle.notify_layout_updated(tab_id);
    }

    fn notify_memory_pressure(&mut self, level: FyreMemoryPressureLevel) {
        self.handle.notify_memory_pressure(level);
    }

    fn flush_storage(&mut self) {
        self.lifecycle_store.flush_to_disk();
        self.handle.flush_storage();
    }

    fn register_capability_id(&mut self, capability_id: &str) {
        self.handle.register_capability_id(capability_id);
    }

    fn unregister_capability_id(&mut self, capability_id: &str) {
        self.handle.unregister_capability_id(capability_id);
    }

    fn set_capability_hook(&mut self, hook: Option<CapabilityHookFn>) {
        self.handle.set_capability_hook(hook);
    }

    fn invoke_capability(
        &self,
        capability_id: &str,
        method: &str,
        payload_json: &str,
    ) -> Result<String, String> {
        self.handle.invoke_capability(capability_id, method, payload_json)
    }

    fn set_native_function_hook(&mut self, hook: Option<NativeFunctionHookFn>) {
        self.handle.set_native_function_hook(hook);
    }

    fn invoke_native_function(
        &self,
        tab_id: FyreTabId,
        node_id: FyreNodeId,
        fn_name: &str,
        arg_json: &str,
    ) -> Result<String, String> {
        self.handle.invoke_native_function(tab_id, node_id, fn_name, arg_json)
    }

    fn register_dialect_manifest(&mut self, manifest: &FyreDialectManifest) -> Result<(), c_int> {
        self.handle.register_dialect_manifest(manifest)
    }

    fn set_dialect_capabilities(&mut self, capabilities: FyreDialectCapabilities) {
        self.capabilities = capabilities.clone();
        self.handle.set_dialect_capabilities(&capabilities);
    }

    fn query_dialect_manifest(&self) -> Option<FyreDialectManifest> {
        self.handle.query_dialect_manifest()
    }

    fn start_devtools(&mut self, options: &FyreDevToolsOptions) -> Result<FyreDevToolsInfo, String> {
        self.handle.start_devtools(options)
    }

    fn stop_devtools(&mut self) {
        self.handle.stop_devtools();
    }

    fn query_devtools_info(&self) -> Option<FyreDevToolsInfo> {
        self.handle.query_devtools_info()
    }

    fn load_vml_with_hint(
        &mut self,
        tab_id: FyreTabId,
        url: &str,
        vml: &str,
        hint: FyrePresentationHint,
    ) -> bool {
        let status = self
            .handle
            .with_raw(|raw| {
                let mut out = CraneOwnedBytes::empty();
                // SAFETY: Read lock holds `raw` live.
                let st = unsafe {
                    ffi::crane_mock_host_load_vml_ex(
                        raw,
                        tab_id.0,
                        CraneBytes::from_str(url),
                        CraneBytes::from_str(vml),
                        hint as u8,
                        &mut out,
                    )
                };
                let _guard = OwnedBytes::from_raw(out);
                st
            })
            .unwrap_or(CRANE_MOCK_ERR_SHUTDOWN);
        self.drain_events();
        status == CRANE_MOCK_OK
    }

    fn node_snapshot(&self, tab_id: FyreTabId) -> Option<FyreSubtreeNode> {
        self.handle.query_tab_tree(tab_id)
    }

    fn connection_state(&self, tab_id: FyreTabId) -> Option<FyreConnectionState> {
        self.tabs.get(&tab_id).map(|m| m.connection_state.clone())
    }

    fn geometry_snapshot(&self, tab_id: FyreTabId) -> Option<Arc<GeometrySnapshot>> {
        self.tabs.get(&tab_id).map(|m| Arc::clone(&m.geometry))
    }

    fn pending_dialogs(&self) -> Vec<FyreDialogRequest> {
        self.pending_dialogs.values().cloned().collect()
    }

    fn lifecycle_templates(&self) -> &FyreLifecycleTemplateStore {
        &self.lifecycle_store
    }

    fn lifecycle_templates_mut(&mut self) -> &mut FyreLifecycleTemplateStore {
        &mut self.lifecycle_store
    }

    fn subscribe_commits(&mut self) -> Receiver<RenderCommit> {
        let (tx, rx) = mpsc::channel();
        self.commit_subscribers.push(tx);
        rx
    }

    fn subscribe_events(&mut self) -> Receiver<FyreHostEvent> {
        let (tx, rx) = mpsc::channel();
        self.event_subscribers.push(tx);
        rx
    }
}

fn extract_path_key(url: &str) -> String {
    let trimmed = url.trim();
    if let Some((_, rest)) = trimmed.split_once("://") {
        if let Some(slash) = rest.find('/') {
            let path = &rest[slash..];
            return path.split(['?', '#']).next().unwrap_or("/").to_owned();
        }
        return "/".to_owned();
    }
    trimmed.split(['?', '#']).next().unwrap_or(trimmed).to_owned()
}
