#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEST_DIR="${REPO_ROOT}/third_party/crane-mock"

resolve_source_dist() {
    if [[ -n "${1:-}" ]]; then
        echo "$1"
        return 0
    fi
    if [[ -n "${CRANE_MOCK_DIST_DIR:-}" ]]; then
        echo "${CRANE_MOCK_DIST_DIR}"
        return 0
    fi
    local candidates=(
        "${REPO_ROOT}/../../crane-mock/dist"
        "${REPO_ROOT}/../crane-mock/dist"
        "${REPO_ROOT}/../../../crane-mock/dist"
    )
    for c in "${candidates[@]}"; do
        if [[ -d "$c" && -f "$c/SHA256SUMS" ]]; then
            (cd "$c" && pwd)
            return 0
        fi
    done
    echo "error: could not locate crane-mock dist/ directory containing SHA256SUMS." >&2
    echo "Pass the path as an argument or set CRANE_MOCK_DIST_DIR." >&2
    return 1
}

verify_sha256_manifest() {
    local dir="$1"
    local manifest="$2"
    if command -v shasum >/dev/null 2>&1; then
        (cd "$dir" && shasum -a 256 -c "$manifest")
    elif command -v sha256sum >/dev/null 2>&1; then
        (cd "$dir" && sha256sum -c "$manifest")
    else
        echo "error: neither shasum nor sha256sum is available for SHA256 verification." >&2
        return 1
    fi
}

SOURCE_DIST="$(resolve_source_dist "${1:-}")"
echo "Syncing crane-mock v0.3.0 artifacts from: ${SOURCE_DIST}"

PLATFORMS=(
    "macos-arm64"
    "macos-x86_64"
    "linux-x86_64"
    "linux-aarch64"
    "windows-x86_64"
    "windows-aarch64"
)

REQUIRED_REL_FILES=(
    "./include/crane_mock.h"
)
if [[ -f "${SOURCE_DIST}/include/module.modulemap" ]]; then
    REQUIRED_REL_FILES+=("./include/module.modulemap")
fi
for plat in "${PLATFORMS[@]}"; do
    REQUIRED_REL_FILES+=("./native/${plat}/libcrane_mock.a")
done

TMP_MANIFEST="$(mktemp)"
trap 'rm -f "${TMP_MANIFEST}"' EXIT

for rel in "${REQUIRED_REL_FILES[@]}"; do
    if [[ ! -f "${SOURCE_DIST}/${rel#./}" ]]; then
        echo "error: missing required artifact '${SOURCE_DIST}/${rel#./}'" >&2
        exit 1
    fi
    line="$(grep -F "  ${rel}" "${SOURCE_DIST}/SHA256SUMS" || true)"
    if [[ -z "${line}" ]]; then
        echo "error: artifact '${rel}' is missing from ${SOURCE_DIST}/SHA256SUMS" >&2
        exit 1
    fi
    printf '%s\n' "${line}" >> "${TMP_MANIFEST}"
done

echo "Verifying source SHA256SUMS before copying..."
verify_sha256_manifest "${SOURCE_DIST}" "${TMP_MANIFEST}"

rm -rf "${DEST_DIR}"
mkdir -p "${DEST_DIR}/include"
cp "${SOURCE_DIST}/include/crane_mock.h" "${DEST_DIR}/include/crane_mock.h"
if [[ -f "${SOURCE_DIST}/include/module.modulemap" ]]; then
    cp "${SOURCE_DIST}/include/module.modulemap" "${DEST_DIR}/include/module.modulemap"
fi

for plat in "${PLATFORMS[@]}"; do
    mkdir -p "${DEST_DIR}/native/${plat}"
    cp "${SOURCE_DIST}/native/${plat}/libcrane_mock.a" "${DEST_DIR}/native/${plat}/libcrane_mock.a"
done

cp "${TMP_MANIFEST}" "${DEST_DIR}/SHA256SUMS"

echo "Verifying installed SHA256SUMS in ${DEST_DIR}..."
verify_sha256_manifest "${DEST_DIR}" "${DEST_DIR}/SHA256SUMS"
echo "Successfully synced and verified crane-mock v0.3.0 artifacts into ${DEST_DIR}."
