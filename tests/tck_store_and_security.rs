//! TCK conformance tests for `NodeStore` commit sequencing & atomic rollback,
//! origin-keyed `FyreLifecycleTemplateStore`, all 26 URL & 14 font extension security vectors,
//! debug-only `devtools_guard`, diagnostics, capabilities, and profiles.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use fyre_bridge::{
    CommitOutcome, CommitRejectReason, DraftReconcileAction, FontContainerKind, FyreCapabilityProvider,
    FyreCapabilityRegistry, FyreClientProfile, FyreColorScheme, FyreControlState,
    FyreDeepLinkConfiguration, FyreDeepLinkRouter, FyreDiagnostic, FyreDiagnosticLog,
    FyreLifecyclePresentation, FyreLifecycleTemplate, FyreLifecycleTemplateKind,
    FyreLifecycleTemplateStore, FyreLifecycleTemplateTier, FyreNodeId, FyreRestorableSessionState,
    FyreSubtreeNode, FyreTabId, FyreTarget, FyreTextDraftState, JsonValue,
    MAX_DIAGNOSTIC_DEDUPE_KEYS, MAX_LIFECYCLE_CACHED_ORIGINS, NodeStore, RESERVED_ENVELOPE_TAGS,
    RenderCommit, RenderOp, SequenceCheck, UrlContext, canonical_origin, capability_ids,
    classify_commit_sequence, detect_font_container, diag_codes, is_allowed_font_extension,
    is_reserved_envelope_tag, is_valid_dialect_token, next_commit_sequence, parse_colorfgbg,
    parse_osc11_rgb_response, sanitize_url, utf8_byte_offset_to_utf16, utf16_offset_to_utf8_byte,
    validate_dialect_tag_name,
};

fn find_fixtures_root() -> PathBuf {
    if let Ok(explicit) = std::env::var("FYRE_TCK_FIXTURES_DIR") {
        let p = PathBuf::from(explicit);
        if p.is_dir() {
            return p;
        }
    }
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fyre-tck/fixtures");
    if sibling.is_dir() {
        return sibling;
    }
    let fallback = PathBuf::from("/Users/bcardarella/projects/fyre/fyre-tck/fixtures");
    assert!(fallback.is_dir(), "Could not locate fyre-tck/fixtures");
    fallback
}

fn make_commit(seq: u64, ops: Vec<RenderOp>) -> RenderCommit {
    RenderCommit {
        tab_id: FyreTabId(1),
        sequence: seq,
        timestamp_ns: seq,
        style_table: Vec::new(),
        ops,
        diagnostics: Vec::new(),
    }
}

// ============================================================================
// Security: All 26 URL Vectors + 14 Font Extension Vectors from TCK
// ============================================================================

#[test]
fn tck_all_26_url_vectors_and_14_font_extension_vectors() {
    let path = find_fixtures_root().join("security/url_and_injection.json");
    let raw = fs::read_to_string(&path).expect("read url_and_injection.json");
    let json = JsonValue::parse(&raw).expect("parse url_and_injection.json");

    let url_vectors = json
        .get("url_vectors")
        .and_then(JsonValue::as_array)
        .expect("url_vectors array");
    assert_eq!(url_vectors.len(), 26, "expected all 26 URL security vectors");

    let mut total_checks = 0usize;
    for vector in url_vectors {
        let url = vector.get("url").and_then(JsonValue::as_str).expect("vector url");
        let category = vector.get("category").and_then(JsonValue::as_str).unwrap_or("unknown");

        let allowed = vector
            .get("allowed_contexts")
            .and_then(JsonValue::as_array)
            .expect("allowed_contexts");
        let denied = vector
            .get("denied_contexts")
            .and_then(JsonValue::as_array)
            .expect("denied_contexts");
        assert!(
            !allowed.is_empty() || !denied.is_empty(),
            "at least one context must be classified for {category}"
        );

        for ctx_val in allowed {
            let ctx_name = ctx_val.as_str().expect("ctx name");
            let ctx = UrlContext::from_name(ctx_name).expect("valid UrlContext");
            let res = sanitize_url(url, ctx);
            assert!(
                res.is_ok(),
                "URL vector '{category}' ({ctx_name}, url={url:?}) MUST be ALLOWED, got {res:?}"
            );
            total_checks += 1;
        }
        for ctx_val in denied {
            let ctx_name = ctx_val.as_str().expect("ctx name");
            let ctx = UrlContext::from_name(ctx_name).expect("valid UrlContext");
            let res = sanitize_url(url, ctx);
            assert!(
                res.is_err(),
                "URL vector '{category}' ({ctx_name}, url={url:?}) MUST be DENIED, got {res:?}"
            );
            total_checks += 1;
        }
    }
    assert!(total_checks >= 100, "expected full matrix checks across all 26 vectors, got {total_checks}");

    let font_obj = json
        .get("font_extension_allowlist")
        .and_then(JsonValue::as_object)
        .expect("font_extension_allowlist object");
    let allowed_exts = font_obj
        .get("allowed")
        .and_then(JsonValue::as_array)
        .expect("font allowed array");
    let denied_exts = font_obj
        .get("denied")
        .and_then(JsonValue::as_array)
        .expect("font denied array");
    assert_eq!(allowed_exts.len() + denied_exts.len(), 14, "expected 14 font extension vectors");

    for ext_val in allowed_exts {
        let ext = ext_val.as_str().expect("allowed ext");
        assert!(is_allowed_font_extension(ext), "font ext {ext:?} MUST be allowed");
    }
    for ext_val in denied_exts {
        let ext = ext_val.as_str().expect("denied ext");
        assert!(!is_allowed_font_extension(ext), "font ext {ext:?} MUST be denied");
    }
}

#[test]
fn font_magic_detection_and_deep_link_and_session_state() {
    assert_eq!(detect_font_container(&[0x00, 0x01, 0x00, 0x00, 0xFF]), Some(FontContainerKind::Ttf));
    assert_eq!(detect_font_container(b"true\x00\x00"), Some(FontContainerKind::Ttf));
    assert_eq!(detect_font_container(b"OTTO\x00\x00"), Some(FontContainerKind::Otf));
    assert_eq!(detect_font_container(b"ttcf\x00\x00"), Some(FontContainerKind::Ttc));
    assert_eq!(detect_font_container(b"wOFF\x00\x00"), Some(FontContainerKind::Woff));
    assert_eq!(detect_font_container(b"wOF2\x00\x00"), Some(FontContainerKind::Woff2));
    assert_eq!(detect_font_container(b"<html>"), None);
    assert!(FontContainerKind::Ttf.is_raw_sfnt());
    assert!(!FontContainerKind::Woff2.is_raw_sfnt());

    let mut cfg = FyreDeepLinkConfiguration::default();
    cfg.allowed_hosts.push("app.fyre.dev".to_owned());
    cfg.custom_scheme_to_origin.insert("fyre".to_owned(), "https://app.fyre.dev".to_owned());
    let router = FyreDeepLinkRouter::new(cfg);

    assert_eq!(router.resolve("fyre://inbox/42").unwrap(), "https://app.fyre.dev/inbox/42");
    assert!(router.resolve("fyre://evil:9999/inbox").is_err());
    assert!(router.resolve("https://evil.example/phish").is_err());
    assert!(router.resolve("https://user:pass@app.fyre.dev/").is_err());
    assert!(router.resolve("javascript:alert(1)").is_err());

    let mut session = FyreRestorableSessionState::new("https://app.fyre.dev/home", Some("Home".into()));
    session.scroll_offsets.insert("main".into(), (0.0, 420.5));
    let raw = session.to_json().expect("serialize session");
    let restored = FyreRestorableSessionState::from_json(&raw).expect("restore session");
    assert_eq!(restored, session);

    // Oversized > 64 KiB session must be rejected.
    let huge = "a".repeat(70 * 1024);
    assert!(FyreRestorableSessionState::from_json(&huge).is_err());
}

// ============================================================================
// Store: Sequencing, u64::MAX -> 1 Wraparound, Atomic Rollback & Cycles
// ============================================================================

#[test]
fn store_sequence_zero_duplicate_gap_and_u64_max_wraparound() {
    let mut store = NodeStore::new();
    let base_root = FyreSubtreeNode::element(FyreNodeId(1), "VStack")
        .with_attr("title", "v1")
        .with_children(vec![FyreSubtreeNode::element(FyreNodeId(2), "Text")]);

    // 1. sequence == 0 rejected
    let zero_out = store.apply_commit(&make_commit(0, vec![RenderOp::ReplaceRoot { root: base_root.clone() }]));
    assert!(matches!(
        zero_out,
        CommitOutcome::Rejected { reason: CommitRejectReason::ZeroSequence, needs_resync: true, .. }
    ));
    assert!(store.is_empty());
    assert!(store.needs_resync());

    // 2. sequence == 1 accepted cleanly (clears needs_resync)
    let ok1 = store.apply_commit(&make_commit(1, vec![RenderOp::ReplaceRoot { root: base_root }]));
    assert!(ok1.is_applied());
    assert_eq!(store.last_applied_sequence(), 1);
    assert!(!store.needs_resync());

    // 3. Duplicate sequence == 1 ignored without mutation
    let dup = store.apply_commit(&make_commit(
        1,
        vec![RenderOp::SetAttribute {
            node_id: FyreNodeId(1),
            name: "title".into(),
            value: "should-not-apply".into(),
        }],
    ));
    assert_eq!(dup, CommitOutcome::IgnoredDuplicate { sequence: 1 });
    assert_eq!(store.get(FyreNodeId(1)).unwrap().attr("title"), Some("v1"));

    // 4. Sequence gap (expected 2, got 5) rejected WITHOUT mutating live DOM
    let gap = store.apply_commit(&make_commit(
        5,
        vec![RenderOp::SetAttribute {
            node_id: FyreNodeId(1),
            name: "title".into(),
            value: "corrupted-gap".into(),
        }],
    ));
    assert!(matches!(
        gap,
        CommitOutcome::Rejected {
            reason: CommitRejectReason::SequenceGap { expected: 2, got: 5 },
            needs_resync: true,
            ..
        }
    ));
    assert_eq!(store.get(FyreNodeId(1)).unwrap().attr("title"), Some("v1"));
    assert_eq!(store.last_applied_sequence(), 1);
    assert!(store.needs_resync());

    // 5. Resync recovers cleanly at u64::MAX
    let resync_root = FyreSubtreeNode::element(FyreNodeId(1), "VStack").with_attr("title", "at-max");
    let resynced = store.apply_resync_commit(&make_commit(
        u64::MAX,
        vec![RenderOp::ReplaceRoot { root: resync_root }],
    ));
    assert!(resynced.is_applied());
    assert_eq!(store.last_applied_sequence(), u64::MAX);
    assert!(!store.needs_resync());

    // 6. After u64::MAX, sequence 0 is STILL rejected, and sequence 1 is ACCEPTED (wraps to 1!)
    assert_eq!(next_commit_sequence(u64::MAX), 1);
    assert_eq!(classify_commit_sequence(u64::MAX, 0), SequenceCheck::ZeroInvalid);
    assert_eq!(classify_commit_sequence(u64::MAX, 1), SequenceCheck::Valid);

    let bad_zero_after_max = store.apply_commit(&make_commit(
        0,
        vec![RenderOp::SetAttribute {
            node_id: FyreNodeId(1),
            name: "title".into(),
            value: "zero-after-max".into(),
        }],
    ));
    assert!(matches!(
        bad_zero_after_max,
        CommitOutcome::Rejected { reason: CommitRejectReason::ZeroSequence, needs_resync: true, .. }
    ));
    assert_eq!(store.get(FyreNodeId(1)).unwrap().attr("title"), Some("at-max"));

    let wrapped_one = store.apply_commit(&make_commit(
        1,
        vec![RenderOp::SetAttribute {
            node_id: FyreNodeId(1),
            name: "title".into(),
            value: "wrapped-to-1".into(),
        }],
    ));
    assert!(wrapped_one.is_applied());
    assert_eq!(store.last_applied_sequence(), 1);
    assert_eq!(store.get(FyreNodeId(1)).unwrap().attr("title"), Some("wrapped-to-1"));

    // 7. Replayed u64::MAX right after wrap to 1 is classified as stale duplicate!
    assert_eq!(classify_commit_sequence(1, u64::MAX), SequenceCheck::Duplicate);
    let stale_max = store.apply_commit(&make_commit(u64::MAX, Vec::new()));
    assert_eq!(stale_max, CommitOutcome::IgnoredDuplicate { sequence: u64::MAX });

    // 8. ResetDocument preserves engine sequence (seq 2 does NOT reset sequence to 0)
    let reset_ok = store.apply_commit(&make_commit(
        2,
        vec![RenderOp::ReplaceRoot {
            root: FyreSubtreeNode::element(FyreNodeId(10), "VStack"),
        }],
    ));
    assert!(reset_ok.is_applied());
    assert_eq!(store.last_applied_sequence(), 2);
}

#[test]
fn store_atomic_batch_rollback_on_live_duplicate_id_and_cycle() {
    let mut store = NodeStore::new();
    let initial = FyreSubtreeNode::element(FyreNodeId(1), "VStack")
        .with_attr("title", "initial")
        .with_children(vec![
            FyreSubtreeNode::element(FyreNodeId(2), "Section"),
            FyreSubtreeNode::element(FyreNodeId(3), "Text"),
        ]);
    assert!(store.apply_commit(&make_commit(1, vec![RenderOp::ReplaceRoot { root: initial }])).is_applied());

    // Batch 1: Op 0 mutates attribute on node 1, Op 1 tries to insert colliding live ID 3 under node 2.
    // ENTIRE batch MUST roll back — node 1 keeps "initial", sequence stays 1, needs_resync == true!
    let collide = store.apply_commit(&make_commit(
        2,
        vec![
            RenderOp::SetAttribute {
                node_id: FyreNodeId(1),
                name: "title".into(),
                value: "must-rollback".into(),
            },
            RenderOp::InsertSubtree {
                parent_id: FyreNodeId(2),
                previous_sibling_id: None,
                node: FyreSubtreeNode::element(FyreNodeId(3), "Text"),
            },
        ],
    ));
    assert!(matches!(
        collide,
        CommitOutcome::Rejected {
            reason: CommitRejectReason::DuplicateNodeId(FyreNodeId(3)),
            needs_resync: true,
            ..
        }
    ));
    assert_eq!(store.last_applied_sequence(), 1);
    assert_eq!(store.get(FyreNodeId(1)).unwrap().attr("title"), Some("initial"));
    assert!(store.get(FyreNodeId(2)).unwrap().child_ids.is_empty());

    // Batch 2: Op 0 mutates attribute, Op 1 attempts ancestor cycle (inserting node 1 under node 2).
    let cycle = store.apply_commit(&make_commit(
        2,
        vec![
            RenderOp::SetAttribute {
                node_id: FyreNodeId(1),
                name: "title".into(),
                value: "must-rollback-cycle".into(),
            },
            RenderOp::InsertSubtree {
                parent_id: FyreNodeId(2),
                previous_sibling_id: None,
                node: FyreSubtreeNode::element(FyreNodeId(1), "VStack"),
            },
        ],
    ));
    assert!(matches!(
        cycle,
        CommitOutcome::Rejected {
            reason: CommitRejectReason::CycleDetected(FyreNodeId(1)),
            needs_resync: true,
            ..
        }
    ));
    assert_eq!(store.last_applied_sequence(), 1);
    assert_eq!(store.get(FyreNodeId(1)).unwrap().attr("title"), Some("initial"));

    // Batch 3: Intra-subtree duplicate ID (node 50 contains child 50) rolls back cleanly.
    let intra_dup = store.apply_commit(&make_commit(
        2,
        vec![
            RenderOp::SetAttribute {
                node_id: FyreNodeId(1),
                name: "title".into(),
                value: "must-rollback-intra".into(),
            },
            RenderOp::InsertSubtree {
                parent_id: FyreNodeId(2),
                previous_sibling_id: None,
                node: FyreSubtreeNode::element(FyreNodeId(50), "Box")
                    .with_children(vec![FyreSubtreeNode::element(FyreNodeId(50), "Box")]),
            },
        ],
    ));
    assert!(matches!(
        intra_dup,
        CommitOutcome::Rejected {
            reason: CommitRejectReason::DuplicateNodeId(FyreNodeId(50)),
            needs_resync: true,
            ..
        }
    ));
    assert_eq!(store.get(FyreNodeId(1)).unwrap().attr("title"), Some("initial"));
    assert!(!store.contains(FyreNodeId(50)));
}

#[test]
fn store_unidirectional_draft_reconciliation_and_utf16_offsets() {
    let mut draft = FyreTextDraftState::new("he");
    let rev1 = draft.record_local_edit("hel", Some(3), Some(3));
    let rev2 = draft.record_local_edit("hell", Some(4), Some(4));
    let rev3 = draft.record_local_edit("hello", Some(5), Some(5));
    assert_eq!((rev1, rev2, rev3), (1, 2, 3));

    // Stale echo (ack=1 < local=3) MUST be ignored
    assert_eq!(
        draft.reconcile_server_state(&FyreControlState::text_with_selection("hel", Some(3), Some(3)), 1),
        DraftReconcileAction::IgnoreStaleEcho
    );
    assert_eq!(draft.draft_text, "hello");

    // Matching echo (ack=3 == local=3, same value) preserves native cursor/IME
    assert_eq!(
        draft.reconcile_server_state(&FyreControlState::text_with_selection("hello", Some(5), Some(5)), 3),
        DraftReconcileAction::PreserveCursorAndIme
    );

    // Authoritative server override (ack=0) ALWAYS applies immediately (even during IME)
    draft.ime_active = true;
    assert_eq!(
        draft.reconcile_server_state(&FyreControlState::text_with_selection("RESET", Some(0), Some(5)), 0),
        DraftReconcileAction::ApplyAuthoritative
    );
    assert_eq!(draft.draft_text, "RESET");
    assert!(!draft.ime_active);

    // UTF-8 <-> UTF-16 offset conversion with non-BMP emoji (`🚀` is 4 UTF-8 bytes, 2 UTF-16 code units)
    let sample = "Fyre 🚀";
    assert_eq!(utf8_byte_offset_to_utf16(sample, sample.len()), 7);
    assert_eq!(utf16_offset_to_utf8_byte(sample, 7), sample.len());
    assert_eq!(utf8_byte_offset_to_utf16(sample, 5), 5);
    assert_eq!(utf16_offset_to_utf8_byte(sample, 5), 5);
}

// ============================================================================
// Origin-Keyed LifecycleTemplateStore (Tier 1 & Tier 2 Isolation + LRU + Disk)
// ============================================================================

#[test]
fn lifecycle_template_store_strict_origin_isolation_and_lru_and_disk_recovery() {
    assert_eq!(canonical_origin("https://App.Example:443/a/b"), "https://app.example");
    assert_eq!(canonical_origin("http://App.Example:80/a"), "http://app.example");
    assert_eq!(canonical_origin("http://App.Example:8080/a"), "http://app.example:8080");

    let tmp_dir = std::env::temp_dir().join(format!("fyre-bridge-lc-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);

    let mut store = FyreLifecycleTemplateStore::with_cache_dir(&tmp_dir);

    let make_tpl = |kind: FyreLifecycleTemplateKind, label: &str| FyreLifecycleTemplate {
        kind,
        presentation: FyreLifecyclePresentation::Replace,
        root: FyreSubtreeNode::element(FyreNodeId(1), "Text")
            .with_children(vec![FyreSubtreeNode::text(FyreNodeId(2), label)]),
    };

    // Populate origin A (Tier 1 live + Tier 2 persisted) for all 4 core lifecycle kinds
    store.set_origin_from_url("https://a.example:443/home");
    store.set_live_templates(
        vec![
            make_tpl(FyreLifecycleTemplateKind::Launch, "A-Launch"),
            make_tpl(FyreLifecycleTemplateKind::Connecting, "A-Loading"),
            make_tpl(FyreLifecycleTemplateKind::Disconnected, "A-Offline"),
            make_tpl(FyreLifecycleTemplateKind::Error, "A-Error"),
        ],
        true,
    );

    let (tpl_a, tier_a) = store.resolve(FyreLifecycleTemplateKind::Error).unwrap();
    assert_eq!(tier_a, FyreLifecycleTemplateTier::LiveHead);
    assert_eq!(tpl_a.root.text_content(), "A-Error");

    // Navigate to origin B: MUST NOT bleed origin A's Tier-1 live OR Tier-2 persisted templates!
    store.set_origin_from_url("https://b.example/dashboard");
    let (tpl_b, tier_b) = store.resolve(FyreLifecycleTemplateKind::Error).unwrap();
    assert_eq!(tier_b, FyreLifecycleTemplateTier::BuiltIn);
    assert_ne!(tpl_b.root.text_content(), "A-Error");

    // Non-destructive merge: empty live list on origin A preserves Tier-2 persisted template!
    store.set_origin_from_url("https://a.example/other");
    store.set_live_templates(Vec::new(), false);
    let (tpl_a2, tier_a2) = store.resolve(FyreLifecycleTemplateKind::Disconnected).unwrap();
    assert_eq!(tier_a2, FyreLifecycleTemplateTier::PersistedHead);
    assert_eq!(tpl_a2.root.text_content(), "A-Offline");

    // Reload from disk in a fresh store instance
    let mut reloaded = FyreLifecycleTemplateStore::with_cache_dir(&tmp_dir);
    reloaded.set_origin_from_url("https://a.example/reload");
    let (tpl_disk, tier_disk) = reloaded.resolve(FyreLifecycleTemplateKind::Launch).unwrap();
    assert_eq!(tier_disk, FyreLifecycleTemplateTier::PersistedHead);
    assert_eq!(tpl_disk.root.text_content(), "A-Launch");

    // Corrupt disk cache triggers FYRE-LIFECYCLE-001 recovery without panicking
    let corrupt_path = FyreLifecycleTemplateStore::cache_path_for_origin(&tmp_dir, "https://corrupt.example");
    fs::write(&corrupt_path, b"{not-valid-json").expect("write corrupt cache");
    reloaded.set_origin_from_url("https://corrupt.example/");
    let diags = reloaded.take_diagnostics();
    assert!(diags.iter().any(|d| d.code == diag_codes::LIFECYCLE_CACHE_ERROR));
    assert!(!corrupt_path.exists(), "corrupt cache file must be purged");

    // Bounded 32-origin LRU eviction for BOTH Tier 1 and Tier 2
    for i in 0..40 {
        let origin = format!("https://origin-{i}.example");
        store.set_live_templates_for_origin(
            &origin,
            vec![make_tpl(FyreLifecycleTemplateKind::Error, &format!("Err-{i}"))],
            true,
        );
    }
    assert_eq!(store.live_origin_count(), MAX_LIFECYCLE_CACHED_ORIGINS);
    assert_eq!(store.cached_origin_count(), MAX_LIFECYCLE_CACHED_ORIGINS);

    let _ = fs::remove_dir_all(&tmp_dir);
}

// ============================================================================
// Debug-Only Hardened DevTools Guard (`#[cfg(debug_assertions)]`)
// ============================================================================

#[cfg(debug_assertions)]
#[test]
fn devtools_guard_enforces_loopback_csprng_bearer_and_403_origin() {
    use fyre_bridge::devtools_guard::{
        BEARER_TOKEN_HEX_LEN, DevToolsGuardError, DevToolsHttpRejection, DevToolsSecurityGuard,
        constant_time_eq, is_loopback_host,
    };

    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("[::1]"));
    assert!(is_loopback_host("localhost"));
    assert!(!is_loopback_host("0.0.0.0"));
    assert!(!is_loopback_host("::"));
    assert!(!is_loopback_host("192.168.1.42"));
    assert!(!is_loopback_host("10.0.0.1"));

    assert!(matches!(
        DevToolsSecurityGuard::new("0.0.0.0", 9222),
        Err(DevToolsGuardError::NonLoopbackBind(_))
    ));
    assert!(matches!(
        DevToolsSecurityGuard::new("::", 9222),
        Err(DevToolsGuardError::NonLoopbackBind(_))
    ));

    let g1 = DevToolsSecurityGuard::new("127.0.0.1", 9222).expect("loopback v4");
    let g2 = DevToolsSecurityGuard::new("::1", 9222).expect("loopback v6");
    assert_eq!(g1.bearer_token().len(), BEARER_TOKEN_HEX_LEN);
    assert_eq!(g2.bearer_token().len(), BEARER_TOKEN_HEX_LEN);
    assert_ne!(g1.bearer_token(), g2.bearer_token(), "256-bit CSPRNG tokens must be unique");
    assert!(g1.bearer_token().bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(constant_time_eq(g1.bearer_token().as_bytes(), g1.bearer_token().as_bytes()));
    assert!(!constant_time_eq(g1.bearer_token().as_bytes(), g2.bearer_token().as_bytes()));

    let valid_auth = format!("Bearer {}", g1.bearer_token());
    assert_eq!(
        g1.authorize_request(Some(&valid_auth), None, Some("127.0.0.1:9222")),
        Ok(())
    );
    assert_eq!(
        g1.authorize_request(Some(&valid_auth), Some("http://127.0.0.1:9222"), Some("127.0.0.1:9222")),
        Ok(())
    );

    // 401 Unauthorized on missing or wrong Bearer token
    let unauth = g1
        .authorize_request(None, None, Some("127.0.0.1:9222"))
        .expect_err("missing auth must fail");
    assert_eq!(unauth, DevToolsHttpRejection::Unauthorized);
    assert_eq!(unauth.status_code(), 401);

    let wrong = g1
        .authorize_request(Some("Bearer deadbeef"), None, Some("127.0.0.1:9222"))
        .expect_err("wrong token must fail");
    assert_eq!(wrong.status_code(), 401);

    // 403 Forbidden on cross-origin Origin header (even with valid Bearer token!)
    let xorigin = g1
        .authorize_request(Some(&valid_auth), Some("https://evil.example"), Some("127.0.0.1:9222"))
        .expect_err("cross-origin must be 403");
    assert_eq!(xorigin, DevToolsHttpRejection::ForbiddenCrossOrigin);
    assert_eq!(xorigin.status_code(), 403);

    // 403 Forbidden on `Origin: null` and DNS-rebinding `Host`
    assert_eq!(
        g1.authorize_request(Some(&valid_auth), Some("null"), Some("127.0.0.1:9222")),
        Err(DevToolsHttpRejection::ForbiddenCrossOrigin)
    );
    assert_eq!(
        g1.authorize_request(Some(&valid_auth), None, Some("rebind.evil.example:9222")),
        Err(DevToolsHttpRejection::ForbiddenCrossOrigin)
    );
}

// ============================================================================
// Normative Diagnostics, Reserved Envelope Tags, Capabilities & Profiles
// ============================================================================

#[test]
fn diagnostics_reserved_tags_capabilities_and_profiles() {
    // All 23 normative diagnostic codes
    assert_eq!(diag_codes::ALL.len(), 23);
    assert!(diag_codes::ALL.contains(&"FYRE-TAG-004"));

    // 1,024-key dedupe ring + observer
    let mut log = FyreDiagnosticLog::with_capacity(MAX_DIAGNOSTIC_DEDUPE_KEYS);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let token = log.add_observer(Arc::new(move |_| {
        hits_clone.fetch_add(1, Ordering::SeqCst);
    }));
    assert!(log.record(FyreDiagnostic::warning(diag_codes::TAG_UNKNOWN, "Unknown <Foo>")));
    assert!(!log.record(FyreDiagnostic::warning(diag_codes::TAG_UNKNOWN, "Unknown <Foo>")));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    log.remove_observer(token);

    // 9 exact lowercase reserved envelope tags vs PascalCase UI elements
    assert_eq!(RESERVED_ENVELOPE_TAGS.len(), 9);
    for tag in RESERVED_ENVELOPE_TAGS {
        assert!(is_reserved_envelope_tag(tag));
        let err = validate_dialect_tag_name(tag).expect_err("reserved lowercase tag must fail");
        assert_eq!(err.code, diag_codes::TAG_RESERVED);
    }
    for ok_tag in ["Link", "Title", "Template", "VStack", "TextField"] {
        assert!(!is_reserved_envelope_tag(ok_tag));
        assert!(validate_dialect_tag_name(ok_tag).is_ok());
    }

    // Capabilities registry & canonical 7 IDs
    assert_eq!(capability_ids::ALL_CANONICAL.len(), 7);
    for id in capability_ids::ALL_CANONICAL {
        assert!(capability_ids::is_canonical(id));
    }

    struct EchoCap;
    impl FyreCapabilityProvider for EchoCap {
        fn capability_id(&self) -> &str {
            capability_ids::CLIPBOARD
        }
        fn invoke(&self, method: &str, payload_json: &str) -> Result<String, String> {
            Ok(format!("{{\"method\":\"{method}\",\"payload\":{payload_json}}}"))
        }
    }
    let reg = FyreCapabilityRegistry::new();
    reg.register(Arc::new(EchoCap));
    assert_eq!(reg.capability_ids(), vec![capability_ids::CLIPBOARD.to_owned()]);
    assert!(reg.invoke(capability_ids::CLIPBOARD, "readText", "{}").unwrap().contains("readText"));

    // All 19 canonical targets & dialect token validation & OSC-11 / COLORFGBG helpers
    assert_eq!(FyreTarget::ALL_CANONICAL.len(), 19);
    for token_str in FyreTarget::ALL_CANONICAL {
        let parsed = FyreTarget::from_wire(token_str).expect("parse canonical target");
        assert_eq!(parsed.as_str(), token_str);
    }
    assert!(is_valid_dialect_token("gtk"));
    assert!(is_valid_dialect_token("ratatui"));
    assert!(!is_valid_dialect_token("GTK"));
    assert!(!is_valid_dialect_token("swift_ui"));

    assert_eq!(
        parse_osc11_rgb_response("\x1b]11;rgb:ffff/ffff/ffff\x07"),
        Some(FyreColorScheme::Light)
    );
    assert_eq!(
        parse_osc11_rgb_response("\x1b]11;rgb:1111/1616/2222\x1b\\"),
        Some(FyreColorScheme::Dark)
    );
    assert_eq!(parse_colorfgbg("15;0"), Some(FyreColorScheme::Dark));
    assert_eq!(parse_colorfgbg("0;15"), Some(FyreColorScheme::Light));

    let term = FyreClientProfile::terminal("ratatui", 120, 40);
    assert_eq!(term.target, FyreTarget::Terminal);
    assert_eq!(term.vml_media_type(), "text/ratatui+vml");
    assert_eq!(term.vss_media_type(), "text/ratatui+vss");
}
