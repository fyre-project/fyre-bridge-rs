//! Golden binary `FYRE_WIRE_V1` TCK fixture conformance tests.
//!
//! Verifies ALL 15 binary fixtures in `fyre-tck/fixtures/wire/` (7 valid + 8 invalid),
//! byte-for-byte re-encoding identity, SHA-256 verification, commit-wide `DecodeBudget`,
//! 2,000-depth iterative stack safety, strict UTF-8 validation, raw binary `font_bytes`,
//! and strict unidirectional `InputEvent` tags `0..=6`.

use std::fs;
use std::path::{Path, PathBuf};

use fyre_bridge::{
    DecodeBudget, FyreControlState, FyreCssEnv, FyreFontDisplay, FyreFontStyle, FyreImePhase,
    FyreNodeId, FyreNodeKind, FyreScrollAnchor, FyreSubtreeNode, FyreTabId, JsonValue,
    RenderCommit, RenderOp, WIRE_MAGIC, WireControlState, WireError, WireInputEvent, WireNodeKind, WireReader, WireRenderCommit, WireRenderOp,
    WireSubtreeNode, WireWriter, decode_css_env, decode_dialect_manifest, decode_font_face,
    decode_input_event, decode_render_commit, decode_render_commit_with_budget, decode_subtree_node,
    decode_wire_input_event, decode_wire_render_commit, encode_css_env, encode_dialect_manifest,
    encode_font_face, encode_input_event, encode_render_commit, encode_subtree_node,
    encode_subtree_node_checked, sha256_hex, wire_kind, wire_to_json,
};

fn find_wire_fixtures_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("FYRE_TCK_FIXTURES_DIR") {
        let p = PathBuf::from(explicit).join("wire");
        if p.is_dir() {
            return p;
        }
    }
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fyre-tck/fixtures/wire");
    if sibling.is_dir() {
        return sibling;
    }
    let fallback = PathBuf::from("/Users/bcardarella/projects/fyre/fyre-tck/fixtures/wire");
    assert!(
        fallback.is_dir(),
        "Could not locate fyre-tck/fixtures/wire (checked FYRE_TCK_FIXTURES_DIR, sibling, and default path)"
    );
    fallback
}

fn wire_error_name(err: &WireError) -> &'static str {
    match err {
        WireError::UnexpectedEof => "UnexpectedEof",
        WireError::InvalidMagic => "InvalidMagic",
        WireError::InvalidTag => "InvalidTag",
        WireError::InvalidUtf8 => "InvalidUtf8",
        WireError::TrailingBytes => "TrailingBytes",
        WireError::LimitExceeded => "LimitExceeded",
        WireError::DuplicateNodeId(_) => "DuplicateNodeId",
    }
}

#[test]
fn tck_all_15_golden_wire_fixtures() {
    let dir = find_wire_fixtures_dir();
    let manifest_raw = fs::read_to_string(dir.join("manifest.json")).expect("read manifest.json");
    let manifest = JsonValue::parse(&manifest_raw).expect("parse manifest.json");

    assert_eq!(manifest.get("magic_u32").and_then(JsonValue::as_u64), Some(u64::from(WIRE_MAGIC)));

    let valid_entries = manifest
        .get("valid")
        .and_then(JsonValue::as_array)
        .expect("manifest.valid array");
    let invalid_entries = manifest
        .get("invalid")
        .and_then(JsonValue::as_array)
        .expect("manifest.invalid array");

    assert_eq!(valid_entries.len(), 7, "expected 7 valid golden wire fixtures");
    assert_eq!(invalid_entries.len(), 8, "expected 8 invalid golden wire fixtures");

    // ---- Verify all 7 valid fixtures (SHA-256 + decode + field checks + byte-identical re-encode) ----
    for entry in valid_entries {
        let name = entry.get("name").and_then(JsonValue::as_str).expect("valid name");
        let bin_name = entry.get("bin").and_then(JsonValue::as_str).expect("valid bin");
        let record_kind = entry
            .get("record_kind")
            .and_then(JsonValue::as_str)
            .expect("valid record_kind");
        let expected_len = entry
            .get("byte_length")
            .and_then(JsonValue::as_u64)
            .expect("valid byte_length") as usize;
        let expected_sha = entry.get("sha256").and_then(JsonValue::as_str).expect("valid sha256");

        let bytes = fs::read(dir.join(bin_name)).unwrap_or_else(|e| panic!("read {bin_name}: {e}"));
        assert_eq!(bytes.len(), expected_len, "byte_length mismatch for {name}");
        assert_eq!(sha256_hex(&bytes), expected_sha, "sha256 mismatch for {name}");

        match record_kind {
            "RenderCommit" => {
                let wire_commit = decode_wire_render_commit(&bytes)
                    .unwrap_or_else(|e| panic!("decode {name} failed: {e}"));
                let mut w = WireWriter::new();
                w.write_render_commit(&wire_commit);
                let reencoded = w.into_bytes();
                assert_eq!(reencoded, bytes, "byte-for-byte re-encode mismatch for {name}");

                let commit = decode_render_commit(&bytes).expect("high-level decode_render_commit");
                match name {
                    "render_commit_basic" => {
                        assert_eq!(commit.tab_id, FyreTabId(1));
                        assert_eq!(commit.sequence, 1);
                        assert_eq!(commit.timestamp_ns, 1_734_192_000_000_000_000);
                        assert_eq!(
                            commit.style_table,
                            vec!["padding(16)", "foregroundStyle(#007AFF)", "cornerRadius(12)"]
                        );
                        assert_eq!(commit.ops.len(), 5);
                        match &commit.ops[2] {
                            RenderOp::SetControlState {
                                node_id,
                                state: FyreControlState::Text { value, selection_start, selection_end },
                                acknowledged_edit_revision,
                            } => {
                                assert_eq!(*node_id, FyreNodeId(4));
                                assert_eq!(value, "Fyre 🚀");
                                assert_eq!(*selection_start, Some(7));
                                assert_eq!(*selection_end, Some(7));
                                assert_eq!(*acknowledged_edit_revision, 42);
                            }
                            other => panic!("unexpected op[2]: {other:?}"),
                        }
                        match &commit.ops[3] {
                            RenderOp::SetControlState {
                                node_id,
                                state: FyreControlState::Checked(true),
                                acknowledged_edit_revision,
                            } => {
                                assert_eq!(*node_id, FyreNodeId(5));
                                assert_eq!(*acknowledged_edit_revision, 0);
                            }
                            other => panic!("unexpected op[3]: {other:?}"),
                        }
                    }
                    "render_commit_u64_max" => {
                        assert_eq!(commit.tab_id, FyreTabId(u64::MAX));
                        assert_eq!(commit.sequence, u64::MAX);
                        assert_eq!(commit.timestamp_ns, u64::MAX);
                        assert_eq!(commit.ops.len(), 2);
                        match &commit.ops[1] {
                            RenderOp::SetControlState {
                                node_id,
                                state: FyreControlState::Numeric { value, min, max, step },
                                acknowledged_edit_revision,
                            } => {
                                assert_eq!(*node_id, FyreNodeId(u64::MAX));
                                assert_eq!(*value, 99.5);
                                assert_eq!(*min, Some(0.0));
                                assert_eq!(*max, Some(100.0));
                                assert_eq!(*step, Some(0.5));
                                assert_eq!(*acknowledged_edit_revision, u64::MAX);
                            }
                            other => panic!("unexpected u64_max op[1]: {other:?}"),
                        }
                    }
                    "deep_tree_2000" => {
                        assert_eq!(commit.ops.len(), 1);
                        let RenderOp::ReplaceRoot { root } = &commit.ops[0] else {
                            panic!("expected ReplaceRoot in deep_tree_2000");
                        };
                        assert_eq!(root.id, FyreNodeId(1));
                        assert_eq!(root.tag, "VStack");
                        assert_eq!(root.node_count(), 2001);
                        let mut cur = root;
                        let mut depth = 0usize;
                        while let Some(child) = cur.children.first() {
                            cur = child;
                            depth += 1;
                        }
                        assert_eq!(depth, 2000);
                        assert_eq!(cur.id, FyreNodeId(2001));
                        assert_eq!(cur.kind, FyreNodeKind::Text);
                        assert_eq!(cur.text, "deep-leaf-2000");
                    }
                    other => panic!("unhandled RenderCommit fixture {other}"),
                }
            }
            "InputEventBundle" => {
                let mut r = WireReader::new(&bytes);
                let events = r.read_input_event_bundle().expect("decode input_events_all_7_tags");
                assert_eq!(events.len(), 7);
                assert_eq!(events[0], WireInputEvent::Activate(42));
                assert_eq!(
                    events[1],
                    WireInputEvent::EditControl {
                        node_id: 4,
                        state: WireControlState::Text {
                            value: "hello".to_owned(),
                            selection_start: Some(5),
                            selection_end: Some(5),
                        },
                        edit_revision: 7,
                    }
                );
                assert_eq!(
                    events[2],
                    WireInputEvent::Key {
                        node_id: Some(4),
                        key: "Enter".to_owned(),
                        code: "Enter".to_owned(),
                        is_down: true,
                        modifiers: 9,
                    }
                );
                assert_eq!(
                    events[3],
                    WireInputEvent::Ime {
                        node_id: 4,
                        phase: FyreImePhase::Update,
                        text: "にほん".to_owned(),
                    }
                );
                assert_eq!(events[4], WireInputEvent::Focus(None));
                assert_eq!(events[5], WireInputEvent::Hover { node_id: 42, is_hovering: true });
                assert_eq!(
                    events[6],
                    WireInputEvent::CustomEvent {
                        node_id: 99,
                        name: "dismiss".to_owned(),
                        detail_json: Some("{\"reason\":\"escape\"}".to_owned()),
                    }
                );

                // Re-encode full framed bundle and assert byte-for-byte equality.
                let mut bw = WireWriter::new();
                bw.write_u32(events.len() as u32);
                for ev in &events {
                    let frame = encode_input_event(&ev.to_fyre());
                    bw.write_u32(frame.len() as u32);
                    for b in frame {
                        bw.write_u8(b);
                    }
                }
                assert_eq!(bw.into_bytes(), bytes, "InputEventBundle re-encode mismatch");
            }
            "FontFacePayload" => {
                let ff = decode_font_face(&bytes).expect("decode font_face_binary");
                assert_eq!(ff.node_id, FyreNodeId(77));
                assert_eq!(ff.family, "FyreSans");
                assert_eq!(ff.weight, 600);
                assert_eq!(ff.style, FyreFontStyle::Normal);
                assert_eq!(ff.display, FyreFontDisplay::Swap);
                assert_eq!(
                    ff.src_url.as_deref(),
                    Some("https://cdn.fyre.dev/fonts/fyre-sans-semibold.ttf")
                );
                let expected_raw: Vec<u8> = vec![
                    0x00, 0x01, 0x00, 0x00, 0xff, 0xfe, 0x80, 0xc0, 0x00, 0x0c, 0x00, 0x80, 0x00,
                    0x03, 0x00, 0x40, 0xde, 0xad, 0xbe, 0xef,
                ];
                assert_eq!(ff.font_bytes.as_deref(), Some(expected_raw.as_slice()));
                assert!(
                    std::str::from_utf8(ff.font_bytes.as_deref().unwrap()).is_err(),
                    "font_bytes must preserve arbitrary non-UTF-8 binary data"
                );
                assert_eq!(encode_font_face(&ff), bytes, "FontFacePayload re-encode mismatch");
            }
            "CSSEnv" => {
                let env = decode_css_env(&bytes).expect("decode css_env_physical");
                assert_eq!(
                    env,
                    FyreCssEnv {
                        safe_area_top: 59.0,
                        safe_area_right: 0.0,
                        safe_area_bottom: 34.0,
                        safe_area_left: 12.5,
                        keyboard_height: 336.25,
                    }
                );
                assert_eq!(encode_css_env(&env), bytes, "CSSEnv re-encode mismatch");
            }
            "DialectManifest" => {
                let dm = decode_dialect_manifest(&bytes).expect("decode dialect_manifest_basic");
                assert_eq!(dm.dialect, "swiftui");
                assert_eq!(dm.content_type, "text/swiftui+vml");
                assert_eq!(dm.vss_media_type, "text/swiftui+vss");
                assert_eq!(dm.elements.len(), 4);
                assert_eq!(dm.elements[1].tag_name, "Link");
                assert_eq!(dm.elements[2].tag_name, "Title");
                assert_eq!(dm.elements[3].tag_name, "TextField");
                assert!(dm.elements[3].form_associated);
                assert_eq!(dm.modifiers, vec!["padding", "foregroundStyle", "cornerRadius", "font"]);
                assert_eq!(dm.native_functions, vec!["hapticFeedback"]);
                assert_eq!(
                    dm.capability_ids,
                    vec!["fyre.clipboard", "fyre.filePicker", "fyre.share", "fyre.haptics"]
                );
                assert_eq!(
                    encode_dialect_manifest(&dm),
                    bytes,
                    "DialectManifest re-encode mismatch"
                );
            }
            other => panic!("unexpected valid record_kind {other}"),
        }
    }

    // ---- Verify all 8 invalid fixtures fail with their exact normative WireError ----
    for entry in invalid_entries {
        let name = entry.get("name").and_then(JsonValue::as_str).expect("invalid name");
        let bin_name = entry.get("bin").and_then(JsonValue::as_str).expect("invalid bin");
        let record_kind = entry
            .get("record_kind")
            .and_then(JsonValue::as_str)
            .expect("invalid record_kind");
        let expected_len = entry
            .get("byte_length")
            .and_then(JsonValue::as_u64)
            .expect("invalid byte_length") as usize;
        let expected_sha = entry.get("sha256").and_then(JsonValue::as_str).expect("invalid sha256");
        let expected_errors: Vec<&str> = entry
            .get("expected_errors")
            .and_then(JsonValue::as_array)
            .expect("expected_errors array")
            .iter()
            .filter_map(JsonValue::as_str)
            .collect();

        let bytes = fs::read(dir.join(bin_name)).unwrap_or_else(|e| panic!("read {bin_name}: {e}"));
        assert_eq!(bytes.len(), expected_len, "byte_length mismatch for invalid fixture {name}");
        assert_eq!(sha256_hex(&bytes), expected_sha, "sha256 mismatch for invalid fixture {name}");

        let err = match record_kind {
            "RenderCommit" => decode_render_commit(&bytes).expect_err(&format!("{name} must fail")),
            "InputEvent" => decode_input_event(&bytes).expect_err(&format!("{name} must fail")),
            "DialectManifest" => {
                decode_dialect_manifest(&bytes).expect_err(&format!("{name} must fail"))
            }
            other => panic!("unexpected invalid record_kind {other}"),
        };
        let actual = wire_error_name(&err);
        assert!(
            expected_errors.contains(&actual),
            "fixture {name} produced {actual:?}, expected one of {expected_errors:?}"
        );
    }
}

#[test]
fn rejects_all_input_event_tags_at_or_above_7() {
    for tag in 7u8..=255u8 {
        let buf = [tag, 1, 0, 0, 0, 0, 0, 0, 0];
        let err = decode_wire_input_event(&buf).expect_err("tag >= 7 must be rejected");
        assert_eq!(err, WireError::InvalidTag, "tag {tag} must yield InvalidTag");
    }
}

#[test]
fn enforces_commit_wide_aggregate_node_budget() {
    // Build a RenderCommit with 3 InsertSubtree ops of 4 nodes each = 12 aggregate nodes.
    let make_subtree = |base: u64| {
        FyreSubtreeNode::element(FyreNodeId(base), "VStack").with_children(vec![
            FyreSubtreeNode::text(FyreNodeId(base + 1), "a"),
            FyreSubtreeNode::text(FyreNodeId(base + 2), "b"),
            FyreSubtreeNode::text(FyreNodeId(base + 3), "c"),
        ])
    };
    let commit = RenderCommit {
        tab_id: FyreTabId(1),
        sequence: 1,
        timestamp_ns: 100,
        style_table: Vec::new(),
        ops: vec![
            RenderOp::ReplaceRoot { root: make_subtree(1) },
            RenderOp::InsertSubtree {
                parent_id: FyreNodeId(1),
                previous_sibling_id: None,
                node: make_subtree(10),
            },
            RenderOp::InsertSubtree {
                parent_id: FyreNodeId(1),
                previous_sibling_id: Some(FyreNodeId(10)),
                node: make_subtree(20),
            },
        ],
        diagnostics: Vec::new(),
    };
    let wire = encode_render_commit(&commit);

    // Budget of 12 nodes succeeds.
    let ok_budget = DecodeBudget { max_nodes: 12, ..DecodeBudget::default() };
    assert!(decode_render_commit_with_budget(&wire, ok_budget).is_ok());

    // Budget of 11 aggregate nodes fails cleanly across ops with LimitExceeded.
    let tight_budget = DecodeBudget { max_nodes: 11, ..DecodeBudget::default() };
    assert_eq!(
        decode_render_commit_with_budget(&wire, tight_budget),
        Err(WireError::LimitExceeded)
    );
}

#[test]
fn rejects_intra_subtree_duplicate_node_ids_on_encode_and_decode() {
    let dup = WireSubtreeNode {
        id: 1,
        kind: WireNodeKind::Element,
        tag_name: "VStack".to_owned(),
        text_value: String::new(),
        attributes: Vec::new(),
        control_state: WireControlState::None,
        interaction_states: 0,
        resolved_style_statements: None,
        children: vec![
            WireSubtreeNode {
                id: 2,
                kind: WireNodeKind::Element,
                tag_name: "Text".to_owned(),
                text_value: String::new(),
                attributes: Vec::new(),
                control_state: WireControlState::None,
                interaction_states: 0,
                resolved_style_statements: None,
                children: Vec::new(),
            },
            WireSubtreeNode {
                id: 2,
                kind: WireNodeKind::Text,
                tag_name: String::new(),
                text_value: "dup".to_owned(),
                attributes: Vec::new(),
                control_state: WireControlState::None,
                interaction_states: 0,
                resolved_style_statements: None,
                children: Vec::new(),
            },
        ],
    };

    assert_eq!(encode_subtree_node_checked(&dup), Err(WireError::DuplicateNodeId(2)));
    let raw = encode_subtree_node(&dup);
    assert_eq!(decode_subtree_node(&raw), Err(WireError::DuplicateNodeId(2)));
}

#[test]
fn roundtrips_all_13_render_ops_and_wire_to_json() {
    let commit = WireRenderCommit {
        tab_id: 9,
        sequence: 17,
        timestamp_ns: 987_654_321,
        style_table: vec!["padding(8)".to_owned(), "bold()".to_owned()],
        ops: vec![
            WireRenderOp::ResetDocument(WireSubtreeNode {
                id: 1,
                kind: WireNodeKind::Element,
                tag_name: "VStack".to_owned(),
                text_value: String::new(),
                attributes: vec![("id".to_owned(), "root".to_owned())],
                control_state: WireControlState::None,
                interaction_states: 0,
                resolved_style_statements: None,
                children: Vec::new(),
            }),
            WireRenderOp::InsertSubtree {
                parent_id: 1,
                previous_sibling_id: None,
                node: WireSubtreeNode {
                    id: 2,
                    kind: WireNodeKind::Text,
                    tag_name: String::new(),
                    text_value: "Hi".to_owned(),
                    attributes: Vec::new(),
                    control_state: WireControlState::None,
                    interaction_states: 0,
                    resolved_style_statements: None,
                    children: Vec::new(),
                },
            },
            WireRenderOp::RemoveNode(2),
            WireRenderOp::SetAttribute {
                node_id: 1,
                name: "class".to_owned(),
                value: "hero".to_owned(),
            },
            WireRenderOp::RemoveAttribute { node_id: 1, name: "class".to_owned() },
            WireRenderOp::SetText { node_id: 1, text: "updated".to_owned() },
            WireRenderOp::SetControlState {
                node_id: 1,
                state: WireControlState::Selection(vec!["a".to_owned(), "b".to_owned()]),
                acknowledged_edit_revision: 5,
            },
            WireRenderOp::SetFocus(Some(1)),
            WireRenderOp::SetInteractionStates { node_id: 1, states: 0b0010_0101 },
            WireRenderOp::ScrollTo { node_id: 1, x: 10.5, y: 200.25, animated: true },
            WireRenderOp::ScrollIntoView {
                node_id: 1,
                anchor: FyreScrollAnchor::Center,
                animated: false,
            },
            WireRenderOp::SetResolvedStyles {
                node_id: 1,
                statements: Some(vec!["opacity(0.8)".to_owned()]),
            },
            WireRenderOp::SetInternedStyles { node_id: 1, indices: vec![0, 1] },
        ],
    };

    let mut w = WireWriter::new();
    w.write_render_commit(&commit);
    let bytes = w.into_bytes();

    let decoded = decode_wire_render_commit(&bytes).expect("decode all 13 ops");
    assert_eq!(decoded, commit);

    // Exercise C ABI `crane_wire_to_json` on the same wire payload.
    let json_text = wire_to_json(wire_kind::CRANE_WIRE_KIND_RENDER_COMMIT, &bytes)
        .expect("crane_wire_to_json must succeed");
    let parsed = JsonValue::parse(&json_text).expect("valid JSON from crane_wire_to_json");
    assert_eq!(parsed.get("sequence").and_then(JsonValue::as_u64), Some(17));
}

#[test]
fn handles_2000_depth_iterative_encode_and_decode_on_small_stack_thread() {
    // Run on a small 512 KiB stack thread to prove zero recursion!
    let handle = std::thread::Builder::new()
        .name("small-stack-wire-2000".to_owned())
        .stack_size(512 * 1024)
        .spawn(|| {
            let mut cur = FyreSubtreeNode::text(FyreNodeId(2001), "leaf");
            for i in (1u64..=2000).rev() {
                cur = FyreSubtreeNode::element(FyreNodeId(i), "Box").with_children(vec![cur]);
            }
            let commit = RenderCommit {
                tab_id: FyreTabId(1),
                sequence: 1,
                timestamp_ns: 0,
                style_table: Vec::new(),
                ops: vec![RenderOp::ReplaceRoot { root: cur }],
                diagnostics: Vec::new(),
            };
            let bytes = encode_render_commit(&commit);
            let decoded = decode_render_commit(&bytes).expect("decode 2000-deep commit");
            let RenderOp::ReplaceRoot { root } = &decoded.ops[0] else {
                panic!("expected ReplaceRoot");
            };
            assert_eq!(root.node_count(), 2001);
            assert_eq!(root.text_content(), "leaf");
        })
        .expect("spawn small stack thread");
    handle.join().expect("2000-deep thread must not overflow stack");
}
