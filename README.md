# fyre-bridge-rs (`fyre-bridge` v0.3.0)

Shared, hardened, zero-dependency Layer-1 Rust bridge crate implementing Fyre `client-spec` v1.2.0,
VML 2.1.0, VSS 1.1.0, and the deterministic `FYRE_WIRE_V1` (`0x46595201`) binary codec backed by
the shared Zig `crane-mock` `v0.3.0` static library.

`fyre-bridge` serves all Rust Fyre native clients (`fyre-ratatui`, `fyre-gtk`, `fyre-iced`,
`fyre-gpui`) from a single canonical codebase with **zero external runtime crate dependencies**
(Rust `std` + vendored `libcrane_mock.a` only).

## Architecture & Security Guarantees

1. **Strict Unidirectional Data Flow (`client-spec` §4.2)**
   - `FyreInputEvent` encodes and decodes ONLY the 7 canonical upward input tags (`0..=6`):
     `Activate`, `EditControl` (with monotonic `edit_revision`), `Key`, `Ime`, `Focus`, `Hover`,
     and `CustomEvent`.
   - Any wire `InputEvent` carrying discriminant tag `>= 7` is unconditionally rejected with
     `WireError::InvalidTag`.
   - `RenderOp::SetControlState` (`tag = 6`) carries `acknowledged_edit_revision` for echo
     reconciliation (`FyreTextDraftState`), with `0` treated as an authoritative server override.
   - `FyreFontFacePayload` (`CRANE_EVENT_FONT_FACE = 7`) carries `node_id` and preserves raw
     binary font bytes (`font_bytes: Option<Vec<u8>>`) without UTF-8 loss.
   - `FyreCssEnv` (`CssEnv`) uses physical TRBL safe-area insets
     (`safe_area_top`, `safe_area_right`, `safe_area_bottom`, `safe_area_left`, `keyboard_height`).

2. **Zero-Unwind, Stacked-Borrows-Clean FFI**
   - Every `unsafe extern "C"` trampoline (`on_event`, `probe_fn`, `dynamic_route_fn`,
     `input_hook`, `dialog_hook`, `profile_hook`, `capability_invoke`, `native_function`, and
     `destroy_ctx`) is wrapped in `std::panic::catch_unwind`.
   - Shared callback state uses `Arc::into_raw` / `Arc::from_raw` (no `Box` aliasing pointers
     across FFI) and `RwLock`-guarded lifecycle quiescence in `CraneHostHandle::destroy` and
     `GeometrySnapshot::destroy`.

3. **Hardened `FYRE_WIRE_V1` Binary Codec**
   - Iterative heap-stack `SubtreeNode` encoder & decoder (verified on 2,000-deep trees).
   - Commit-wide `DecodeBudget`: max `64 MiB` frame, `500,000` aggregate `SubtreeNode`s,
     `100,000` ops, `500,000` list items, `32 MiB` strings/bytes.
   - Pre-allocation remaining-byte checks (`count * min_item_bytes <= remaining()`) before every
     `Vec::with_capacity`.
   - Strict UTF-8 validation (`WireError::InvalidUtf8`) on all `str` fields and exact EOF checks
     (`WireError::TrailingBytes`) on framed `RenderCommit` and `DialectManifest` payloads.
   - O(N) intra-subtree duplicate node ID rejection (`WireError::DuplicateNodeId`).

4. **Transactional `NodeStore` & Origin-Keyed `LifecycleTemplateStore`**
   - Enforces non-zero monotonic commit sequences (`0` rejected, duplicates ignored cleanly,
     `u64::MAX -> 1` wraparound, sequence gaps rejected without mutating live tree with
     `needs_resync = true`).
   - Undo-log transactional rollback on invalid operations (duplicate IDs, ancestor cycles,
     missing parent/sibling, node limit exceeded) and sequence preservation across `ResetDocument`.
   - `FyreLifecycleTemplateStore` partitions BOTH Tier-1 live `<head>` templates and Tier-2
     disk-persisted templates by canonical `scheme://host[:port]` origin with bounded 32-origin
     LRU eviction.

5. **Security Helpers**
   - Per-context `sanitize_url(url, UrlContext)` and `is_allowed_font_extension` (`ttf`, `otf`,
     `woff2`, `ttc`) + SFNT/WOFF magic-byte detection.
   - Debug-only `devtools_guard` (`#[cfg(debug_assertions)]`, stripped from Release builds) with
     loopback-only bind validation, 256-bit OS CSPRNG Bearer tokens, constant-time comparison,
     and strict cross-origin `Origin` / DNS-rebinding `Host` `403 Forbidden` rejection.

## `crane-mock` Discovery & Sync

`build.rs` resolves the static library `libcrane_mock.a` for `macos-arm64`, `macos-x86_64`,
`linux-x86_64`, `linux-aarch64`, `windows-x86_64`, and `windows-aarch64` in order:

1. `FYRE_CRANE_MOCK_DIR` environment variable
2. `CARGO_MANIFEST_DIR/third_party/crane-mock/native/<target>` (bundled in the crate)
3. Workspace ancestor `third_party/crane-mock/native/<target>`

To refresh vendored `crane-mock` artifacts with SHA-256 verification:

```bash
./scripts/sync-crane-mock.sh
```

## Quick Example

```rust
use fyre_bridge::{
    FyreClientProfile, FyreHost, FyreInputEvent, FyreNodeId, LocalVmlMockHost, NodeStore,
};

let profile = FyreClientProfile::new("gtk");
let mut host = LocalVmlMockHost::new(profile);
host.register_static_route(
    "/",
    "<!doctype gtk+vml><vml><head><title>Hello</title></head><body><Label id=\"greeting\">Hi</Label></body></vml>",
);

let commits = host.subscribe_commits();
let tab = host.create_tab(Some("https://example.com/"));
let commit = commits.recv().expect("initial commit");

let mut store = NodeStore::new();
assert!(store.apply_commit(&commit).is_applied());
host.dispatch_input(tab, FyreInputEvent::Activate { node_id: FyreNodeId(1) });
```

## License

MIT License — Copyright (c) 2026 Brian Cardarella. See [LICENSE](LICENSE).
