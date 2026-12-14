#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export FYRE_TCK_DIR="${FYRE_TCK_DIR:-${ROOT_DIR}/../fyre-tck}"

cd "${ROOT_DIR}"
cargo test --test tck_wire_fixtures --test tck_store_and_security --test ffi_and_host_conformance
