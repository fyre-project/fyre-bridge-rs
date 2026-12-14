/*
 * Crane Mock Engine C ABI (`crane_mock.h`)
 *
 * Shared Zig 0.16.0 implementation of the dialect-agnostic Fyre VML 2.0 &
 * VSS 1.0 Core mock engine for SwiftUI, Jetpack Compose, Qt Quick, Ratatui,
 * Bubble Tea, and future Fyre clients.
 *
 * Conventions (aligned with Crane's `include/crane.h`):
 *  - Every options struct starts with `struct_size` for ABI evolution.
 *  - Every API call is thread-safe; host delegate callbacks are ALWAYS
 *    dispatched after releasing internal locks (FIFO ordered, deadlock-free).
 *  - Borrowed byte slices passed into callbacks are valid for the duration
 *    of the callback only.
 *  - Owned byte slices returned via `crane_owned_bytes_t` MUST be freed with
 *    `crane_bytes_free`.
 *  - Recursive/variable-length payloads use the `FYRE_WIRE_V1` deterministic
 *    little-endian binary format (lossless u64/f64, zero external deps).
 */
#ifndef CRANE_MOCK_H
#define CRANE_MOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CRANE_MOCK_ABI_VERSION  1u
#define CRANE_MOCK_WIRE_VERSION 1u
#define CRANE_MOCK_WIRE_MAGIC   0x46595201u /* "FYR\x01" */

typedef struct crane_mock_host crane_mock_host_t;
typedef struct crane_geometry  crane_geometry_t;
typedef uint64_t crane_tab_id;
typedef uint64_t crane_node_id;

typedef enum {
    CRANE_MOCK_OK = 0,
    CRANE_MOCK_ERR_INVALID_ARGUMENT = 1,
    CRANE_MOCK_ERR_NO_SUCH_TAB = 2,
    CRANE_MOCK_ERR_OUT_OF_MEMORY = 3,
    CRANE_MOCK_ERR_PARSE_FAILED = 4,
    CRANE_MOCK_ERR_NAVIGATION_FAILED = 5,
    CRANE_MOCK_ERR_SHUTDOWN = 6,
    CRANE_MOCK_ERR_INTERNAL = 7
} crane_mock_status;

typedef struct {
    const uint8_t *ptr;
    size_t len;
} crane_bytes_t;

typedef struct {
    uint8_t *ptr;
    size_t len;
} crane_owned_bytes_t;

/* Free any owned byte buffer returned by crane_mock_* functions. Safe on {NULL, 0}. */
void crane_bytes_free(crane_owned_bytes_t bytes);

/* Returns static version string (e.g. "0.3.0"). */
const char *crane_mock_version(void);

/* ---- Stateless VML 2.0, VSS 1.0, RFC 9110 Accept & Wire Helpers ------- */

/*
 * Parse a VML 2.0 document or fragment (strict XML 1.0, rejects DTD/ENTITY/cycles).
 * - `io_next_node_id`: starting node ID cursor (updated in-place on success; unchanged on error).
 * - `extract_envelope`: if true, extracts `<vml>`/`<head>`/`<body>` metadata (title, stylesheets,
 *   inline `<style>`, `<FontFace>`, lifecycle templates) alongside the parsed body tree; if false,
 *   parses a raw VML subtree node (matching `LocalVMLParser.parse`).
 * - `out_wire`: receives `FYRE_WIRE_V1` encoded `VMLParseResult` (if extract_envelope) or `SubtreeNode`.
 * - `out_err`: optional; receives UTF-8 error message on `CRANE_MOCK_ERR_PARSE_FAILED`.
 */
crane_mock_status crane_vml_parse(
    crane_bytes_t vml,
    crane_node_id *io_next_node_id,
    bool extract_envelope,
    crane_owned_bytes_t *out_wire,
    crane_owned_bytes_t *out_err
);

/* Extended VML parser also returning 1-based line and column on parse failure. */
crane_mock_status crane_vml_parse_ex(
    crane_bytes_t vml,
    crane_node_id *io_next_node_id,
    bool extract_envelope,
    crane_owned_bytes_t *out_wire,
    crane_owned_bytes_t *out_err,
    uint32_t *out_err_line,
    uint32_t *out_err_col
);

/* Iteratively serialize a `FYRE_WIRE_V1` `SubtreeNode` back to XML/VML UTF-8 bytes. */
crane_mock_status crane_vml_serialize(
    crane_bytes_t node_wire,
    crane_owned_bytes_t *out_vml
);

/* Strip UTF-8 BOM and CSS comments from a VSS source buffer. */
crane_mock_status crane_vss_strip_comments(
    crane_bytes_t css,
    crane_owned_bytes_t *out_clean
);

/*
 * Resolve a stylesheet URL relative to `base_url` and enforce VSS 1.0 §2.3 URL scheme safety
 * (rejects `javascript:`, `vbscript:`, remote `file:`, etc.).
 */
crane_mock_status crane_vss_resolve_url(
    crane_bytes_t raw_url,
    crane_bytes_t base_url,
    crane_owned_bytes_t *out_resolved
);

/* Extended URL sanitizer allowing `data:` URLs when `allow_data_scheme` is true (e.g. `@font-face`). */
crane_mock_status crane_vss_resolve_url_ex(
    crane_bytes_t raw_url,
    crane_bytes_t base_url,
    bool allow_data_scheme,
    crane_owned_bytes_t *out_resolved
);

/*
 * Parse a VSS 1.0 stylesheet into `FYRE_WIRE_V1` `VSSParsedStylesheet`
 * (items, fontFaces, diagnostics).
 */
crane_mock_status crane_vss_parse(
    crane_bytes_t css,
    crane_bytes_t base_url,
    crane_owned_bytes_t *out_wire
);

/* Parse an inline `style="..."` string into custom properties + modifier statements (`FYRE_WIRE_V1`). */
crane_mock_status crane_vss_parse_inline_style(
    crane_bytes_t style_text,
    crane_owned_bytes_t *out_wire
);

/* Signature-level `@supports (...)` probe callback supplied by native dialect renderers. */
typedef bool (*crane_supports_probe_fn)(void *ctx, crane_bytes_t modifier_statement);

/*
 * Run the full VSS 1.0 two-pass cascade engine on a `FYRE_WIRE_V1` `VSSResolveRequest`
 * (root subtree, registered stylesheets, inline styles, media environment, dialect capabilities)
 * and return `FYRE_WIRE_V1` `VSSResolveResult` (interned styleTable, per-node indices,
 * fontFaces, diagnostics).
 */
crane_mock_status crane_vss_resolve(
    crane_bytes_t request_wire,
    crane_supports_probe_fn probe_fn,
    void *probe_ctx,
    crane_owned_bytes_t *out_wire
);

/* Parse an RFC 9110 `Accept` header (multiple media ranges, quality weights, quoted params). */
crane_mock_status crane_accept_parse(
    crane_bytes_t header,
    crane_bytes_t dialect_filter, /* e.g. "swiftui" or empty for any text/<d>+vml */
    crane_owned_bytes_t *out_profile_wire
);

/* Extended RFC 9110 Accept parser also returning the matched media range's `q` quality weight. */
crane_mock_status crane_accept_parse_detailed(
    crane_bytes_t header,
    crane_bytes_t dialect_filter,
    crane_owned_bytes_t *out_profile_wire,
    double *out_quality
);

/* Format a `FYRE_WIRE_V1` `ClientProfile` into an RFC 9110 `Accept` header value. */
crane_mock_status crane_accept_format(
    crane_bytes_t profile_wire,
    crane_owned_bytes_t *out_header
);

/* Format a `FYRE_WIRE_V1` payload into human-readable JSON for diagnostics/DevTools. */
typedef enum {
    CRANE_WIRE_KIND_SUBTREE_NODE = 1,
    CRANE_WIRE_KIND_RENDER_COMMIT = 2,
    CRANE_WIRE_KIND_INPUT_EVENT = 3,
    CRANE_WIRE_KIND_NAVIGATION_EVENT = 4,
    CRANE_WIRE_KIND_CLIENT_PROFILE = 5,
    CRANE_WIRE_KIND_DIALECT_MANIFEST = 6
} crane_wire_kind;

crane_mock_status crane_wire_to_json(
    uint32_t kind,
    crane_bytes_t wire,
    crane_owned_bytes_t *out_json
);

/* ---- Thread-Safe GeometrySnapshot ------------------------------------- */

typedef struct {
    double x;
    double y;
    double width;
    double height;
} crane_rect_t;

typedef struct {
    double offset_x;
    double offset_y;
    double content_width;
    double content_height;
    double viewport_width;
    double viewport_height;
} crane_scroll_metrics_t;

typedef struct {
    double width;
    double height;
    double scale_factor;
    double refresh_rate_hz;
} crane_viewport_metrics_t;

crane_geometry_t *crane_geometry_create(void);
void crane_geometry_destroy(crane_geometry_t *g);
void crane_geometry_reset(crane_geometry_t *g);

void crane_geometry_update_node(
    crane_geometry_t *g,
    crane_node_id node_id,
    crane_rect_t frame,
    bool is_rendered,
    int64_t z_order,
    bool has_scroll,
    crane_scroll_metrics_t scroll,
    bool has_rendered_text,
    crane_bytes_t rendered_text
);

void crane_geometry_update_scroll(
    crane_geometry_t *g,
    crane_node_id node_id,
    crane_scroll_metrics_t metrics
);

void crane_geometry_remove_node(crane_geometry_t *g, crane_node_id node_id);
void crane_geometry_update_viewport(crane_geometry_t *g, crane_viewport_metrics_t viewport);
crane_viewport_metrics_t crane_geometry_get_viewport(crane_geometry_t *g);
bool crane_geometry_hit_test(crane_geometry_t *g, double x, double y, crane_node_id *out_node_id);
bool crane_geometry_get_layout_box(crane_geometry_t *g, crane_node_id node_id, crane_rect_t *out_rect);
bool crane_geometry_is_rendered(crane_geometry_t *g, crane_node_id node_id);
bool crane_geometry_get_scroll(crane_geometry_t *g, crane_node_id node_id, crane_scroll_metrics_t *out_scroll);
bool crane_geometry_get_rendered_text(crane_geometry_t *g, crane_node_id node_id, crane_owned_bytes_t *out_text);
size_t crane_geometry_tracked_count(crane_geometry_t *g);

/* ---- Stateful Mock Host Engine (LocalVML + Programmatic) -------------- */

typedef enum {
    CRANE_HOST_MODE_LOCAL_VML = 0,
    CRANE_HOST_MODE_PROGRAMMATIC = 1
} crane_host_mode;

typedef enum {
    CRANE_EVENT_RENDER_COMMIT = 1,       /* FYRE_WIRE_V1 RenderCommit (set_control_state carries u64 acknowledged_edit_revision) */
    CRANE_EVENT_NAVIGATION = 2,
    CRANE_EVENT_DIALOG_REQUEST = 3,
    CRANE_EVENT_CONSOLE = 4,
    CRANE_EVENT_NAVIGATION_FAILURE = 5,
    CRANE_EVENT_CONNECTION_STATE = 6,
    CRANE_EVENT_FONT_FACE = 7            /* { node_id: u64, family: str, weight: u16, style: u8, display: u8, src_url: opt_str, font_bytes: opt_bytes } */
} crane_mock_event_kind;

/* Called outside internal host locks in strict FIFO order. Payload is `FYRE_WIRE_V1`. */
typedef void (*crane_mock_event_fn)(
    void *ctx,
    uint32_t kind,          /* crane_mock_event_kind */
    crane_tab_id tab_id,
    crane_bytes_t payload
);

/* Dynamic/negotiated route callback invoked when a dynamic route is requested.
 * Return owned UTF-8 VML bytes allocated via `crane_alloc_bytes` (or empty on error). */
typedef crane_owned_bytes_t (*crane_dynamic_route_fn)(
    void *ctx,
    crane_bytes_t url,
    crane_bytes_t accept_header,
    crane_bytes_t parsed_profile_wire
);

/* Helper allocator for embedder callbacks returning owned bytes to crane-mock. */
crane_owned_bytes_t crane_alloc_bytes(size_t len);

/* Optional destructor called when a dynamic route or capability context is evicted/destroyed. */
typedef void (*crane_destroy_ctx_fn)(void *ctx);

/* Input / Dialog / Profile notification callbacks registered on a LocalVML host. */
typedef void (*crane_input_hook_fn)(void *ctx, crane_tab_id tab_id, crane_bytes_t input_event_wire);
typedef void (*crane_dialog_hook_fn)(void *ctx, uint64_t request_id, crane_bytes_t dialog_response_wire);
typedef void (*crane_profile_hook_fn)(void *ctx, crane_bytes_t profile_wire);

/* JS->Native Capability & Native Function invocation hooks.
 * Return owned UTF-8 JSON bytes allocated via `crane_alloc_bytes` (or empty `{NULL, 0}`). */
typedef crane_owned_bytes_t (*crane_capability_invoke_fn)(
    void *ctx,
    crane_bytes_t capability_id,
    crane_bytes_t method,
    crane_bytes_t payload_json
);

typedef crane_owned_bytes_t (*crane_native_function_fn)(
    void *ctx,
    crane_tab_id tab_id,
    crane_node_id node_id,
    crane_bytes_t function_name,
    crane_bytes_t argument_json
);

typedef struct {
    uint32_t struct_size;
    uint32_t mode;                  /* crane_host_mode */
    crane_bytes_t dialect;          /* e.g. "swiftui", "jetpack", "qt", "ratatui", "bubbletea" */
    crane_mock_event_fn on_event;
    void *event_ctx;
} crane_mock_host_options_t;

crane_mock_host_t *crane_mock_host_create(const crane_mock_host_options_t *options);
void crane_mock_host_destroy(crane_mock_host_t *host);

void crane_mock_host_set_delegate(
    crane_mock_host_t *host,
    crane_mock_event_fn on_event,
    void *event_ctx
);

crane_mock_status crane_mock_host_start(crane_mock_host_t *host);
void crane_mock_host_shutdown(crane_mock_host_t *host);

/* Route & Stylesheet Registration */
crane_mock_status crane_mock_host_register_route(
    crane_mock_host_t *host,
    crane_bytes_t path_or_url,
    crane_bytes_t vml,
    bool offline_cached
);

crane_mock_status crane_mock_host_register_dynamic_route(
    crane_mock_host_t *host,
    crane_bytes_t path_or_url,
    crane_dynamic_route_fn handler,
    void *handler_ctx,
    crane_destroy_ctx_fn destroy_ctx,
    bool offline_cached
);

crane_mock_status crane_mock_host_register_failing_route(
    crane_mock_host_t *host,
    crane_bytes_t path_or_url,
    bool has_status_code,
    int32_t status_code,
    crane_bytes_t message,
    bool is_offline
);

crane_mock_status crane_mock_host_register_stylesheet(
    crane_mock_host_t *host,
    crane_bytes_t path_or_url,
    crane_bytes_t content_type,
    crane_bytes_t body,
    bool offline_cached
);

crane_mock_status crane_mock_host_register_failing_stylesheet(
    crane_mock_host_t *host,
    crane_bytes_t path_or_url,
    int32_t status_code,
    crane_bytes_t message
);

void crane_mock_host_unregister_stylesheet(crane_mock_host_t *host, crane_bytes_t path_or_url);

/* Hooks */
void crane_mock_host_set_input_hook(
    crane_mock_host_t *host,
    crane_input_hook_fn hook,
    void *ctx,
    crane_destroy_ctx_fn destroy_ctx
);

void crane_mock_host_set_dialog_hook(
    crane_mock_host_t *host,
    crane_dialog_hook_fn hook,
    void *ctx,
    crane_destroy_ctx_fn destroy_ctx
);

void crane_mock_host_set_profile_hook(
    crane_mock_host_t *host,
    crane_profile_hook_fn hook,
    void *ctx,
    crane_destroy_ctx_fn destroy_ctx
);

/* JS->Native Capability & Native Function Invocation Hooks */
void crane_mock_host_set_capability_hook(
    crane_mock_host_t *host,
    crane_capability_invoke_fn hook,
    void *ctx,
    crane_destroy_ctx_fn destroy_ctx
);

crane_mock_status crane_mock_host_invoke_capability(
    crane_mock_host_t *host,
    crane_bytes_t capability_id,
    crane_bytes_t method,
    crane_bytes_t payload_json,
    crane_owned_bytes_t *out_result_json
);

void crane_mock_host_set_native_function_hook(
    crane_mock_host_t *host,
    crane_native_function_fn hook,
    void *ctx,
    crane_destroy_ctx_fn destroy_ctx
);

crane_mock_status crane_mock_host_invoke_native_function(
    crane_mock_host_t *host,
    crane_tab_id tab_id,
    crane_node_id node_id,
    crane_bytes_t function_name,
    crane_bytes_t argument_json,
    crane_owned_bytes_t *out_result_json
);

/* Tabs & Navigation */
crane_mock_status crane_mock_host_create_tab(
    crane_mock_host_t *host,
    crane_bytes_t initial_url, /* len == 0 for none */
    crane_tab_id *out_tab_id
);

void crane_mock_host_close_tab(crane_mock_host_t *host, crane_tab_id tab_id);
void crane_mock_host_navigate(crane_mock_host_t *host, crane_tab_id tab_id, crane_bytes_t url);
void crane_mock_host_reload(crane_mock_host_t *host, crane_tab_id tab_id);
void crane_mock_host_go_history(crane_mock_host_t *host, crane_tab_id tab_id, int64_t delta);
void crane_mock_host_request_resync(crane_mock_host_t *host, crane_tab_id tab_id);

/* Input, Dialogs & Programmatic Emissions
 * InputEvent tags are strictly 0..6: activate=0, edit_control=1 ({ node_id, control_state, edit_revision: u64 }),
 * key=2, ime=3, focus=4, hover=5, custom_event=6. Selection offsets are UTF-16 code units. */
void crane_mock_host_dispatch_input(crane_mock_host_t *host, crane_tab_id tab_id, crane_bytes_t input_wire);
void crane_mock_host_respond_dialog(crane_mock_host_t *host, uint64_t request_id, crane_bytes_t response_wire);

crane_mock_status crane_mock_host_load_vml(
    crane_mock_host_t *host,
    crane_tab_id tab_id,
    crane_bytes_t url,
    crane_bytes_t vml,
    crane_owned_bytes_t *out_commit_wire /* may be NULL */
);

/* Extended load_vml accepting a presentation hint (0=none, 1=push, 2=replace, 3=sheet, 4=fullScreenCover, 5=popToRoot). */
crane_mock_status crane_mock_host_load_vml_ex(
    crane_mock_host_t *host,
    crane_tab_id tab_id,
    crane_bytes_t url,
    crane_bytes_t vml,
    uint8_t presentation_hint,
    crane_owned_bytes_t *out_commit_wire /* may be NULL */
);

/* Reserve `count` contiguous non-zero node IDs from `tab_id`'s monotonic node ID cursor. */
crane_mock_status crane_mock_host_allocate_node_ids(
    crane_mock_host_t *host,
    crane_tab_id tab_id,
    uint64_t count,
    crane_node_id *out_base_id
);

crane_mock_status crane_mock_host_emit_ops(
    crane_mock_host_t *host,
    crane_tab_id tab_id,
    crane_bytes_t ops_wire,
    bool has_explicit_sequence,
    uint64_t explicit_sequence,
    crane_owned_bytes_t *out_commit_wire /* may be NULL */
);

void crane_mock_host_emit_commit(crane_mock_host_t *host, crane_bytes_t commit_wire);
void crane_mock_host_emit_navigation(crane_mock_host_t *host, crane_bytes_t nav_wire);
void crane_mock_host_emit_navigation_failure(crane_mock_host_t *host, crane_tab_id tab_id, crane_bytes_t failure_wire);
void crane_mock_host_emit_dialog(crane_mock_host_t *host, crane_bytes_t dialog_wire);
void crane_mock_host_emit_console(crane_mock_host_t *host, uint8_t level, crane_bytes_t message);
void crane_mock_host_emit_font_face(crane_mock_host_t *host, crane_bytes_t font_face_wire);
void crane_mock_host_simulate_connection_state(crane_mock_host_t *host, crane_tab_id tab_id, crane_bytes_t state_wire);

/* Environment, Capabilities, Offline & Maintenance */
void crane_mock_host_set_client_profile(crane_mock_host_t *host, crane_bytes_t profile_wire);
void crane_mock_host_set_dialect_capabilities(
    crane_mock_host_t *host,
    crane_bytes_t capabilities_wire,
    crane_supports_probe_fn probe_fn,
    void *probe_ctx,
    crane_destroy_ctx_fn destroy_ctx
);

/* Boot-Time / Dynamic Dialect & Custom Element Manifest Registration (`FYRE_WIRE_V1`) */
crane_mock_status crane_mock_host_register_dialect_manifest(
    crane_mock_host_t *host,
    crane_bytes_t manifest_wire
);

/* Mock DevTools & MCP Lifecycle (`FYRE_WIRE_V1` DevToolsOptions / DevToolsInfo) */
crane_mock_status crane_mock_host_start_devtools(
    crane_mock_host_t *host,
    crane_bytes_t options_wire,
    crane_owned_bytes_t *out_info_wire
);
void crane_mock_host_stop_devtools(crane_mock_host_t *host);
void crane_mock_host_set_simulated_offline(crane_mock_host_t *host, bool offline);
bool crane_mock_host_is_simulated_offline(crane_mock_host_t *host);
void crane_mock_host_set_network_reachability(crane_mock_host_t *host, crane_bytes_t reachability_wire);
void crane_mock_host_set_visibility(crane_mock_host_t *host, crane_tab_id tab_id, bool visible);
void crane_mock_host_set_viewport(crane_mock_host_t *host, crane_tab_id tab_id, crane_viewport_metrics_t metrics);
/* CSSEnv wire order: { safe_area_top: f64, safe_area_right: f64, safe_area_bottom: f64, safe_area_left: f64, keyboard_height: f64 } */
void crane_mock_host_set_css_env(crane_mock_host_t *host, crane_tab_id tab_id, crane_bytes_t css_env_wire);
void crane_mock_host_set_preferences(crane_mock_host_t *host, crane_bytes_t prefs_wire);
void crane_mock_host_notify_layout_updated(crane_mock_host_t *host, crane_tab_id tab_id);
void crane_mock_host_notify_memory_pressure(crane_mock_host_t *host, uint8_t level);
void crane_mock_host_flush_storage(crane_mock_host_t *host);
void crane_mock_host_register_capability_id(crane_mock_host_t *host, crane_bytes_t capability_id);
void crane_mock_host_unregister_capability_id(crane_mock_host_t *host, crane_bytes_t capability_id);

/* State Introspection Queries (for unit tests, showcase inspector & DevTools) */
typedef enum {
    CRANE_QUERY_SUMMARY = 1,            /* isStarted, isShutdown, isOffline, openTabs, counts */
    CRANE_QUERY_OPEN_TABS = 2,          /* u32 count + u64[] tabIDs */
    CRANE_QUERY_TAB_TREE = 3,           /* current MutableTree SubtreeNode for tab_id */
    CRANE_QUERY_TAB_HISTORY = 4,        /* current index + url[] */
    CRANE_QUERY_LAST_ACCEPT_HEADER = 5, /* raw Accept header string */
    CRANE_QUERY_RECORDED_INPUTS = 6,    /* (tab_id, InputEvent)[] */
    CRANE_QUERY_RECORDED_NAVS = 7,      /* recorded navigations */
    CRANE_QUERY_RECORDED_DIALOGS = 8,   /* recorded dialog responses */
    CRANE_QUERY_RECORDED_PROFILES = 9,  /* ClientProfile[] history */
    CRANE_QUERY_RECORDED_REACHABILITY = 10, /* ReachabilityState[] */
    CRANE_QUERY_RECORDED_PREFS = 11,    /* UserPreferences[] */
    CRANE_QUERY_RECORDED_MEMORY = 12,   /* u8[] memory pressure levels */
    CRANE_QUERY_CAPABILITY_IDS = 13,    /* str[] registered capability IDs */
    CRANE_QUERY_DIALECT_MANIFEST = 14,  /* FYRE_WIRE_V1 DialectManifest */
    CRANE_QUERY_DEVTOOLS_INFO = 15      /* FYRE_WIRE_V1 DevToolsInfo */
} crane_query_kind;

crane_mock_status crane_mock_host_query(
    crane_mock_host_t *host,
    uint32_t query_kind,
    crane_tab_id tab_id,
    crane_owned_bytes_t *out_wire
);

#ifdef __cplusplus
}
#endif

#endif /* CRANE_MOCK_H */
