//! Real `crane-mock` `v0.3.0` (`libcrane_mock.a`) C ABI integration tests:
//! - Full coverage of `LocalVmlMockHost`, `ProgrammaticMockHost`, `GeometrySnapshot`,
//!   `LocalVmlParser`, `LocalVssParser`, `LocalVssEngine`, RFC 9110 `Accept`, and all 15 queries
//! - Callback panic isolation (`catch_unwind`) across EVERY `extern "C"` trampoline including
//!   panicking `Drop` in `destroy_ctx`
//! - Concurrent multi-threaded `destroy()` safety stress tests on `CraneHostHandle` & `GeometrySnapshot`

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use fyre_bridge::{
    CRANE_MOCK_ERR_INVALID_ARGUMENT, FyreCapabilityProvider, FyreCapabilityRegistry,
    FyreClientProfile, FyreColorScheme, FyreConnectionState, FyreConsoleLevel, FyreControlState,
    FyreCssEnv, FyreDevToolsOptions, FyreDialectCapabilities, FyreDialectManifest, FyreDialogKind,
    FyreDialogResponse, FyreElementDefinitionSpec, FyreFontDisplay, FyreFontFacePayload,
    FyreFontStyle, FyreHost, FyreHostEvent, FyreInputEvent, FyreMemoryPressureLevel,
    FyreNavigationEvent, FyreNavigationFailure, FyreNavigationKind, FyreNodeId,
    FyrePresentationHint, FyreReachabilityState, FyreRect, FyreRouteResponse, FyreScrollMetrics,
    FyreSubtreeNode, FyreUserPreferences, FyreViewportMetrics, GeometrySnapshot, LocalVmlMockHost, LocalVmlParser, LocalVssEngine, LocalVssParser, NodeStore,
    ProgrammaticMockHost, RESERVED_ENVELOPE_TAGS, RenderCommit, RenderOp, VmlParseError,
    VssStylesheetSource, capability_ids, crane_mock_version, diag_codes,
};

#[test]
fn links_real_crane_mock_v0_3_0_and_roundtrips_accept_header() {
    assert_eq!(crane_mock_version(), "0.3.0");

    let mut profile = FyreClientProfile::new("gtk")
        .with_color_scheme(FyreColorScheme::Light)
        .with_viewport(1440, 900, 2.0)
        .with_param("tz", "America/New_York");
    profile.reduced_motion = true;
    profile.theme = Some("adwaita-light".to_owned());

    let accept = profile.accept_header();
    assert!(accept.contains("text/gtk+vml"), "Accept header: {accept}");
    assert!(accept.contains("color-scheme=light"), "Accept header: {accept}");
    assert!(!accept.contains("color-scheme=system"), "Accept must never emit system");
    assert!(
        accept.contains("tz=\"America/New_York\"") || accept.contains("tz=America/New_York"),
        "Accept header: {accept}"
    );

    let (parsed, q) = FyreClientProfile::parse_accept_header_detailed(&accept, "gtk")
        .expect("round-trip parse_accept_header_detailed");
    assert!((q - 1.0).abs() < 1e-6);
    assert_eq!(parsed.dialect, "gtk");
    assert_eq!(parsed.color_scheme, FyreColorScheme::Light);
    assert_eq!(parsed.width, 1440);
    assert_eq!(parsed.height, 900);
    assert!(parsed.reduced_motion);
    assert_eq!(parsed.extra_params.get("tz").map(String::as_str), Some("America/New_York"));
}

#[test]
fn vml_parser_and_vss_engine_roundtrip_and_xxe_guard() {
    let vml = r#"<!doctype iced+vml>
<vml>
  <head>
    <title>Fyre Bridge</title>
    <style type="text/iced+vss">
      .card { padding(16); }
    </style>
    <template name="offline" presentation="overlay"><Text>Offline Now</Text></template>
  </head>
  <body>
    <Column id="root" class="card">
      <Text>Hello World</Text>
      <TextField id="input" value="abc"/>
    </Column>
  </body>
</vml>"#;

    let parsed = LocalVmlParser::parse_for_dialect(vml, Some("iced"), FyreNodeId(1))
        .expect("parse valid iced VML");
    assert_eq!(parsed.doctype.as_deref(), Some("iced+vml"));
    assert_eq!(parsed.head.title.as_deref(), Some("Fyre Bridge"));
    assert_eq!(parsed.head.inline_styles.len(), 1);
    assert_eq!(parsed.head.lifecycle_templates.len(), 1);
    assert_eq!(parsed.root.text_content().trim(), "Hello World");

    let serialized = LocalVmlParser::serialize(&parsed.root).expect("serialize subtree");
    assert!(serialized.contains("Column"));
    assert!(serialized.contains("Hello World"));

    // XXE / DTD entity injection MUST be rejected
    let xxe = r#"<!DOCTYPE vml [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><vml><body><Text>&xxe;</Text></body></vml>"#;
    assert!(matches!(LocalVmlParser::parse(xxe), Err(VmlParseError::DisallowedDtd { .. })));

    // VSS parser & cascade engine with @supports signature probe
    let stripped = LocalVssParser::strip_comments("/* hi */ .a { padding(8); }");
    assert!(!stripped.contains("hi"));
    assert_eq!(
        LocalVssParser::resolve_url("/a.vss", "https://example.com/dir/page", false).as_deref(),
        Some("https://example.com/a.vss")
    );
    assert_eq!(LocalVssParser::resolve_url("javascript:alert(1)", "https://example.com/", false), None);

    let inline = LocalVssParser::parse_inline_style("--gap: 12; padding(var(--gap));");
    assert_eq!(inline.custom_properties.len(), 1);
    assert_eq!(inline.statements.len(), 1);

    let css = r#"
      .card { padding(16); }
      @supports (blur(4)) { .card { blur(4); } }
      @supports (unsupportedModifier(1)) { .card { unsupportedModifier(1); } }
    "#;
    let parsed_sheet = LocalVssParser::parse_stylesheet(css);
    assert!(parsed_sheet.total_rules >= 2);

    let compiled = LocalVssEngine::compile(
        &[VssStylesheetSource::new(css).with_content_type("text/iced+vss")],
        "iced",
        None,
    );
    let caps = FyreDialectCapabilities::new("iced", ["Column", "Text", "TextField"], ["padding", "blur"])
        .with_signature_probe(|stmt| stmt.contains("blur"));
    let profile = FyreClientProfile::new("iced");
    let resolved = LocalVssEngine::resolve(&parsed.root, &compiled, &profile, &caps);
    let col_node = parsed.root.find_by_attr_id("root").expect("find #root");
    let col_styles = resolved.resolved_by_node.get(&col_node.id).expect("styles for #root");
    assert!(col_styles.iter().any(|s| s.contains("padding(16)")), "styles: {col_styles:?}");
    assert!(col_styles.iter().any(|s| s.contains("blur(4)")), "styles: {col_styles:?}");
    assert!(!col_styles.iter().any(|s| s.contains("unsupportedModifier")), "styles: {col_styles:?}");

    let mut root_clone = parsed.root.clone();
    let diff = LocalVssEngine::apply_and_diff(&mut root_clone, &BTreeMap::new(), &resolved);
    assert!(!diff.is_empty());
    assert!(!diff.style_table.is_empty());
}

#[test]
fn local_vml_mock_host_full_lifecycle_and_all_15_queries() {
    let profile = FyreClientProfile::new("gtk").with_color_scheme(FyreColorScheme::Dark);
    let caps = FyreDialectCapabilities::new("gtk", ["VStack", "Label", "Button"], ["padding"]);
    let mut host = LocalVmlMockHost::with_capabilities(profile.clone(), caps);

    // Register dialect manifest: PascalCase Link/Title/Template allowed; all 9 lowercase reserved rejected!
    let mut valid_manifest = FyreDialectManifest::for_dialect("gtk");
    valid_manifest.elements.push(FyreElementDefinitionSpec {
        tag_name: "Link".to_owned(),
        ..Default::default()
    });
    valid_manifest.elements.push(FyreElementDefinitionSpec {
        tag_name: "Title".to_owned(),
        ..Default::default()
    });
    valid_manifest.elements.push(FyreElementDefinitionSpec {
        tag_name: "Template".to_owned(),
        ..Default::default()
    });
    host.register_dialect_manifest(&valid_manifest)
        .expect("PascalCase Link/Title/Template manifest must be accepted");
    let queried_manifest = host.query_dialect_manifest().expect("query_dialect_manifest (14)");
    assert_eq!(queried_manifest.dialect, "gtk");
    assert_eq!(queried_manifest.elements.len(), 3);
    assert!(LocalVmlMockHost::dialect_manifest_to_json(&queried_manifest).is_some());

    for reserved in RESERVED_ENVELOPE_TAGS {
        let mut bad_manifest = FyreDialectManifest::for_dialect("gtk");
        bad_manifest.elements.push(FyreElementDefinitionSpec {
            tag_name: reserved.to_owned(),
            ..Default::default()
        });
        assert_eq!(
            host.register_dialect_manifest(&bad_manifest),
            Err(CRANE_MOCK_ERR_INVALID_ARGUMENT),
            "reserved lowercase tag <{reserved}> must be rejected by crane-mock"
        );
    }

    // Register static route, dynamic route, failing route, stylesheets
    host.register_static_route(
        "/home",
        "<!doctype gtk+vml><vml><head><title>Home</title></head><body><VStack id=\"home\"><Label>Welcome</Label></VStack></body></vml>",
    );
    host.register_route("/profile", |prof, accept| {
        assert!(accept.contains("text/gtk+vml"));
        FyreRouteResponse::vml_for_dialect(
            &prof.dialect,
            "<!doctype gtk+vml><vml><head><title>Profile</title></head><body><VStack id=\"prof\"><Label>User</Label></VStack></body></vml>",
        )
    });
    host.register_failing_route("/boom", Some(500), "Internal Error", false);
    host.register_stylesheet("/app.vss", "text/gtk+vss", "Label { padding(4); }");
    host.register_failing_stylesheet("/broken.vss", 404, "missing");
    host.unregister_stylesheet("/broken.vss");

    // Register capabilities & native function hooks
    struct MockClip;
    impl FyreCapabilityProvider for MockClip {
        fn capability_id(&self) -> &str {
            capability_ids::CLIPBOARD
        }
        fn invoke(&self, method: &str, payload: &str) -> Result<String, String> {
            Ok(format!("{{\"ok\":true,\"method\":\"{method}\",\"payload\":{payload}}}"))
        }
    }
    let cap_reg = FyreCapabilityRegistry::new();
    cap_reg.register(Arc::new(MockClip));
    host.register_capability_id(capability_ids::CLIPBOARD);
    host.set_capability_hook(Some(cap_reg.as_hook()));
    let cap_out = host
        .invoke_capability(capability_ids::CLIPBOARD, "writeText", "{\"text\":\"hi\"}")
        .expect("invoke_capability");
    assert!(cap_out.contains("writeText"));
    assert_eq!(host.query_capability_ids(), vec![capability_ids::CLIPBOARD.to_owned()]);

    host.set_native_function_hook(Some(Arc::new(|tab, node, name, arg| {
        Ok(format!("{{\"tab\":{},\"node\":{},\"fn\":\"{name}\",\"arg\":{arg}}}", tab.0, node.0))
    })));

    // C-ABI hooks: input, dialog, profile
    let input_hook_seen = Arc::new(AtomicUsize::new(0));
    let ih = Arc::clone(&input_hook_seen);
    host.set_input_hook(Some(Arc::new(move |_tab, _ev| {
        ih.fetch_add(1, Ordering::SeqCst);
    })));
    let dialog_hook_seen = Arc::new(AtomicUsize::new(0));
    let dh = Arc::clone(&dialog_hook_seen);
    host.set_dialog_hook(Some(Arc::new(move |_req_id, _resp| {
        dh.fetch_add(1, Ordering::SeqCst);
    })));
    let profile_hook_seen = Arc::new(AtomicUsize::new(0));
    let ph = Arc::clone(&profile_hook_seen);
    host.set_profile_hook(Some(Arc::new(move |_p| {
        ph.fetch_add(1, Ordering::SeqCst);
    })));

    let commits_rx = host.subscribe_commits();
    let events_rx = host.subscribe_events();

    let tab = host.create_tab(Some("https://example.com/home"));
    assert_eq!(host.query_open_tabs(), vec![tab]);
    let c1 = commits_rx.try_recv().expect("initial commit for /home");
    let mut store = NodeStore::new();
    assert!(store.apply_commit(&c1).is_applied());
    assert!(host.node_snapshot(tab).is_some());

    // Navigate to dynamic route, test history back/forward/pop_to_root/reload/resync
    host.navigate(tab, "https://example.com/profile");
    assert!(host.can_go_back(tab));
    assert!(!host.can_go_forward(tab));
    assert!(host.last_accept_header().is_some());
    assert!(host.go_back(tab));
    assert!(host.can_go_forward(tab));
    assert!(host.go_forward(tab));
    assert!(host.pop_to_root(tab));
    host.reload(tab);
    host.request_resync(tab);

    // Emit ops & allocate node IDs
    let new_id = host.allocate_node_id(tab).expect("allocate_node_id");
    let _ = host.emit_ops(
        tab,
        vec![RenderOp::SetAttribute {
            node_id: new_id,
            name: "data-ok".into(),
            value: "1".into(),
        }],
    );

    // Invoke native function
    let nf_out = host
        .invoke_native_function(tab, new_id, "scrollToTop", "{}")
        .expect("invoke_native_function");
    assert!(nf_out.contains("scrollToTop"));

    // Dispatch unidirectional inputs (including EditControl with edit_revision + invalid CustomEvent JSON)
    host.dispatch_input(tab, FyreInputEvent::Activate { node_id: FyreNodeId(1) });
    host.dispatch_input(
        tab,
        FyreInputEvent::EditControl {
            node_id: FyreNodeId(1),
            state: FyreControlState::text("typed"),
            edit_revision: 3,
        },
    );
    host.dispatch_input(
        tab,
        FyreInputEvent::CustomEvent {
            node_id: FyreNodeId(1),
            name: "bad".into(),
            detail_json: Some("{not-json".into()),
        },
    );
    assert_eq!(input_hook_seen.load(Ordering::SeqCst), 2, "invalid CustomEvent JSON must be blocked");

    // Dialog request + response
    let req = host.request_dialog(tab, FyreDialogKind::Confirm("Continue?".into()));
    assert_eq!(host.pending_dialogs().len(), 1);
    assert!(host.respond_dialog(req.id, FyreDialogResponse::Accepted(None)));
    assert_eq!(dialog_hook_seen.load(Ordering::SeqCst), 1);

    // Environment, preferences, reachability, memory pressure, storage flush, console, font face
    host.set_client_profile(profile.with_color_scheme(FyreColorScheme::Light));
    assert!(profile_hook_seen.load(Ordering::SeqCst) >= 1);
    host.set_preferences(FyreUserPreferences {
        color_scheme: FyreColorScheme::Light,
        reduced_motion: true,
        high_contrast: false,
    });
    host.set_css_env(tab, FyreCssEnv::new(47.0, 0.0, 34.0, 0.0, 300.0));
    host.set_viewport(
        tab,
        FyreViewportMetrics { width: 1200.0, height: 800.0, scale_factor: 2.0, refresh_rate_hz: 120.0 },
    );
    host.set_visibility(tab, true);
    host.set_network_reachability(FyreReachabilityState {
        is_connected: true,
        is_expensive: false,
        is_constrained: false,
        interface_kind: "ethernet".into(),
    });
    host.notify_layout_updated(tab);
    host.notify_memory_pressure(FyreMemoryPressureLevel::Warning);
    host.flush_storage();
    host.emit_console(FyreConsoleLevel::Info, "hello console");

    // Emit raw binary non-UTF-8 FontFacePayload (`CRANE_EVENT_FONT_FACE = 7`)
    let raw_sfnt = vec![0x00, 0x01, 0x00, 0x00, 0xFF, 0xFE, 0x80, 0xC0];
    host.emit_font_face(&FyreFontFacePayload {
        node_id: FyreNodeId(77),
        family: "FyreMono".into(),
        weight: 500,
        style: FyreFontStyle::Italic,
        display: FyreFontDisplay::Swap,
        src_url: Some("https://cdn.example/mono.ttf".into()),
        font_bytes: Some(raw_sfnt.clone()),
    });

    // DevTools start / query / stop
    let dt = host
        .start_devtools(&FyreDevToolsOptions::default())
        .expect("start_devtools");
    assert!(dt.active);
    let dt_queried = host.query_devtools_info().expect("query_devtools_info (15)");
    assert!(dt_queried.active);
    host.stop_devtools();

    // Verify all remaining CRANE_QUERY_* introspection queries (1..=15)
    let summary = host.query_summary().expect("query_summary (1)");
    assert!(summary.is_started);
    assert_eq!(summary.open_tab_count, 1);
    assert!(summary.layout_update_count >= 1);
    assert!(summary.flush_storage_count >= 1);
    assert!(summary.resync_request_count >= 1);

    assert!(host.query_tab_history(tab).is_some());
    assert_eq!(host.query_recorded_inputs().len(), 2);
    assert!(host.query_recorded_navs().is_empty(), "LocalVml mode resolves navs directly");
    assert_eq!(host.query_recorded_dialogs().len(), 1);
    assert!(!host.query_recorded_profiles().is_empty());
    assert_eq!(host.query_recorded_reachability().len(), 1);
    assert_eq!(host.query_recorded_prefs().len(), 1);
    assert_eq!(host.query_recorded_memory(), vec![0u8]);

    // Check emitted FontFace & Diagnostic events arrived intact
    let mut saw_font = false;
    let mut saw_evt_diag = false;
    while let Ok(ev) = events_rx.try_recv() {
        match ev {
            FyreHostEvent::FontFace { font, .. } => {
                assert_eq!(font.family, "FyreMono");
                assert_eq!(font.font_bytes.as_deref(), Some(raw_sfnt.as_slice()));
                saw_font = true;
            }
            FyreHostEvent::Diagnostic { diagnostic, .. }
                if diagnostic.code == diag_codes::EVT_INVALID_JSON =>
            {
                saw_evt_diag = true;
            }
            _ => {}
        }
    }
    assert!(saw_font, "expected binary FontFace event");
    assert!(saw_evt_diag, "expected FYRE-EVT-001 diagnostic for invalid CustomEvent JSON");

    host.close_tab(tab);
    assert!(host.query_open_tabs().is_empty());
}

#[test]
fn programmatic_mock_host_and_geometry_snapshot_all_14_functions() {
    let mut host = ProgrammaticMockHost::new(FyreClientProfile::new("gpui"));
    let events = host.subscribe_events();
    let tab = host.create_tab(Some("https://prog.example/"));
    host.navigate(tab, "https://prog.example/nav");
    host.reload(tab);
    let _ = host.go_history(tab, -1);
    let recorded_navs = host.query_recorded_navs();
    assert_eq!(recorded_navs.len(), 3, "CRANE_QUERY_RECORDED_NAVS (7) in Programmatic mode");

    host.emit_raw_commit(&RenderCommit {
        tab_id: tab,
        sequence: 1,
        timestamp_ns: 10,
        style_table: Vec::new(),
        ops: vec![RenderOp::ReplaceRoot {
            root: FyreSubtreeNode::element(FyreNodeId(1), "Div"),
        }],
        diagnostics: Vec::new(),
    });
    host.emit_navigation(
        tab,
        FyreNavigationKind::SameDocumentPush,
        "https://prog.example/step2",
        Some("Step 2".into()),
        1,
        "k1",
        FyrePresentationHint::Push,
    );
    host.emit_navigation_failure(&FyreNavigationFailure {
        tab_id: tab,
        url: "https://prog.example/fail".into(),
        message: "timeout".into(),
        status_code: Some(504),
        is_offline: false,
    });
    let _dlg = host.emit_dialog(tab, FyreDialogKind::Alert("Heads up".into()));
    host.emit_console(FyreConsoleLevel::Warning, "warn msg");
    host.simulate_connection_state(
        tab,
        FyreConnectionState::Disconnected { reason: Some("airplane".into()) },
    );

    let mut saw_nav = false;
    let mut saw_fail = false;
    let mut saw_conn = false;
    while let Ok(ev) = events.try_recv() {
        match ev {
            FyreHostEvent::Navigation(FyreNavigationEvent::Committed { .. }) => saw_nav = true,
            FyreHostEvent::Navigation(FyreNavigationEvent::Failed { status_code: Some(504), .. }) => {
                saw_fail = true;
            }
            FyreHostEvent::ConnectionChanged {
                state: FyreConnectionState::Disconnected { .. },
                ..
            } => saw_conn = true,
            _ => {}
        }
    }
    assert!(saw_nav && saw_fail && saw_conn);

    // Exercise all 14 `crane_geometry_*` C ABI functions
    let geom = GeometrySnapshot::new();
    let vp = FyreViewportMetrics {
        width: 1024.0,
        height: 768.0,
        scale_factor: 2.0,
        refresh_rate_hz: 60.0,
    };
    geom.update_viewport(vp);
    assert_eq!(geom.viewport(), vp);

    let scroll = FyreScrollMetrics {
        offset_x: 0.0,
        offset_y: 40.0,
        content_width: 1024.0,
        content_height: 2400.0,
        viewport_width: 1024.0,
        viewport_height: 768.0,
    };
    geom.update_node(
        FyreNodeId(10),
        FyreRect::new(0.0, 0.0, 200.0, 100.0),
        true,
        1,
        Some(scroll),
        Some("Button Label"),
    );
    geom.update_node(
        FyreNodeId(20),
        FyreRect::new(50.0, 20.0, 100.0, 50.0),
        true,
        10,
        None,
        None,
    );
    assert_eq!(geom.tracked_count(), 2);
    assert_eq!(geom.hit_test(75.0, 40.0), Some(FyreNodeId(20)), "higher z-order wins hit test");
    assert_eq!(geom.hit_test(10.0, 10.0), Some(FyreNodeId(10)));
    assert_eq!(geom.layout_box(FyreNodeId(10)), Some(FyreRect::new(0.0, 0.0, 200.0, 100.0)));
    assert!(geom.is_rendered(FyreNodeId(10)));
    assert_eq!(geom.scroll_metrics(FyreNodeId(10)), Some(scroll));
    assert_eq!(geom.rendered_text(FyreNodeId(10)).as_deref(), Some("Button Label"));

    let scroll2 = FyreScrollMetrics { offset_y: 120.0, ..scroll };
    geom.update_scroll(FyreNodeId(10), scroll2);
    assert_eq!(geom.scroll_metrics(FyreNodeId(10)), Some(scroll2));

    geom.remove_node(FyreNodeId(20));
    assert_eq!(geom.tracked_count(), 1);
    geom.reset();
    assert_eq!(geom.tracked_count(), 0);

    geom.destroy();
    assert!(geom.is_destroyed());
    // Post-destroy operations safely no-op without UAF
    geom.update_node(FyreNodeId(99), FyreRect::default(), true, 0, None, None);
    assert_eq!(geom.tracked_count(), 0);
}

// ============================================================================
// Zero-Unwind FFI Panic Isolation Across EVERY Trampoline
// ============================================================================

struct PanickingDropGuard(Arc<AtomicBool>);

impl Drop for PanickingDropGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
        panic!("intentional panic inside destroy_ctx Drop");
    }
}

#[test]
fn every_ffi_callback_trampoline_isolates_panics_without_aborting() {
    // 1. Panicking `stack_probe_trampoline` (LocalVssEngine::resolve)
    let tree = FyreSubtreeNode::element(FyreNodeId(1), "Box");
    let compiled = LocalVssEngine::compile(
        &[VssStylesheetSource::new("@supports (customMod(1)) { Box { customMod(1); } }")],
        "gtk",
        None,
    );
    let panic_caps = FyreDialectCapabilities::new("gtk", ["Box"], ["customMod"])
        .with_signature_probe(|_stmt| panic!("intentional stack probe panic"));
    let res = LocalVssEngine::resolve(&tree, &compiled, &FyreClientProfile::new("gtk"), &panic_caps);
    assert!(res.resolved_by_node.get(&FyreNodeId(1)).unwrap().is_empty());

    // 2..9. Panicking host callbacks + panicking Drop in destroy_boxed_ctx<T>!
    let drop_called = Arc::new(AtomicBool::new(false));
    {
        let mut host = LocalVmlMockHost::new(FyreClientProfile::new("gtk"));

        // 2. Panicking `zig_probe_trampoline`
        let host_probe_caps = FyreDialectCapabilities::new("gtk", ["Box"], ["customMod"])
            .with_signature_probe(|_| panic!("intentional zig probe panic"));
        host.set_dialect_capabilities(host_probe_caps);

        // 3. Panicking `zig_dynamic_route_trampoline`
        host.register_route("/panic-route", |_, _| -> FyreRouteResponse {
            panic!("intentional dynamic route panic");
        });

        // 4. Panicking `zig_input_hook_trampoline` (also carrying PanickingDropGuard to test destroy_ctx!)
        let drop_flag = Arc::clone(&drop_called);
        let guard = PanickingDropGuard(drop_flag);
        host.set_input_hook(Some(Arc::new(move |_tab, _ev| {
            let _keep_alive = &guard;
            panic!("intentional input hook panic");
        })));

        // 5. Panicking `zig_dialog_hook_trampoline`
        host.set_dialog_hook(Some(Arc::new(|_id, _resp| {
            panic!("intentional dialog hook panic");
        })));

        // 6. Panicking `zig_profile_hook_trampoline`
        host.set_profile_hook(Some(Arc::new(|_prof| {
            panic!("intentional profile hook panic");
        })));

        // 7. Panicking `zig_capability_trampoline`
        host.register_capability_id("fyre.clipboard");
        host.set_capability_hook(Some(Arc::new(|_, _, _| -> Result<String, String> {
            panic!("intentional capability hook panic");
        })));

        // 8. Panicking `zig_native_function_trampoline`
        host.set_native_function_hook(Some(Arc::new(|_, _, _, _| -> Result<String, String> {
            panic!("intentional native function hook panic");
        })));

        let tab = host.create_tab(None);
        host.navigate(tab, "https://example.com/panic-route");
        host.dispatch_input(tab, FyreInputEvent::Activate { node_id: FyreNodeId(1) });
        let req = host.request_dialog(tab, FyreDialogKind::Alert("hi".into()));
        assert!(host.respond_dialog(req.id, FyreDialogResponse::Dismissed));
        host.set_client_profile(FyreClientProfile::new("gtk"));

        let cap_res = host
            .invoke_capability("fyre.clipboard", "readText", "{}")
            .expect("panicking capability trampoline returns JSON error string");
        assert!(cap_res.contains("panicked"), "unexpected capability response: {cap_res}");

        let nf_res = host
            .invoke_native_function(tab, FyreNodeId(1), "boom", "{}")
            .expect("panicking native fn trampoline returns JSON error string");
        assert!(nf_res.contains("panicked"), "unexpected native fn response: {nf_res}");

        // 9. Replace input hook -> triggers `destroy_boxed_ctx<InputHookCtx>` whose Drop panics!
        host.set_input_hook(None);
        assert!(drop_called.load(Ordering::SeqCst), "destroy_ctx must have executed");

        host.destroy();
    }
}

// ============================================================================
// Concurrent Multi-Threaded `destroy()` Stress Tests
// ============================================================================

#[test]
fn concurrent_destroy_stress_host_handle_and_geometry_snapshot() {
    for _round in 0..10 {
        // ---- CraneHostHandle stress ----
        let host = LocalVmlMockHost::new(FyreClientProfile::new("ratatui"));
        let handle = host.handle();
        let workers = 8usize;
        let barrier = Arc::new(Barrier::new(workers + 1));

        let mut threads = Vec::with_capacity(workers + 1);
        for tid in 0..workers {
            let h = Arc::clone(&handle);
            let b = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                b.wait();
                for iter in 0..200 {
                    let _ = h.query_summary();
                    let _ = h.query_open_tabs();
                    let _ = h.is_simulated_offline();
                    if iter % 4 == 0 {
                        h.set_simulated_offline((tid + iter) % 2 == 0);
                    }
                    if iter % 5 == 0 {
                        h.register_capability_id("fyre.clipboard");
                    }
                    if h.is_destroyed() {
                        break;
                    }
                }
            }));
        }
        {
            let h = Arc::clone(&handle);
            let b = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                b.wait();
                thread::yield_now();
                h.destroy();
                // Idempotent repeated destroy calls must be safe too.
                h.destroy();
            }));
        }
        for t in threads {
            t.join().expect("worker thread panicked during concurrent host destroy");
        }
        assert!(handle.is_destroyed());
        drop(host);

        // ---- GeometrySnapshot stress ----
        let geom = Arc::new(GeometrySnapshot::new());
        let g_barrier = Arc::new(Barrier::new(workers + 1));
        let mut g_threads = Vec::with_capacity(workers + 1);
        for tid in 0..workers {
            let g = Arc::clone(&geom);
            let b = Arc::clone(&g_barrier);
            g_threads.push(thread::spawn(move || {
                b.wait();
                for iter in 0..200u64 {
                    let nid = FyreNodeId((tid as u64) * 1000 + iter + 1);
                    g.update_node(
                        nid,
                        FyreRect::new(iter as f64, 0.0, 50.0, 20.0),
                        true,
                        iter as i64,
                        None,
                        Some("cell"),
                    );
                    let _ = g.hit_test(iter as f64 + 5.0, 5.0);
                    let _ = g.layout_box(nid);
                    let _ = g.tracked_count();
                    let _ = g.viewport();
                    if g.is_destroyed() {
                        break;
                    }
                }
            }));
        }
        {
            let g = Arc::clone(&geom);
            let b = Arc::clone(&g_barrier);
            g_threads.push(thread::spawn(move || {
                b.wait();
                thread::yield_now();
                g.destroy();
                g.destroy();
            }));
        }
        for t in g_threads {
            t.join().expect("worker thread panicked during concurrent geometry destroy");
        }
        assert!(geom.is_destroyed());
    }
}
