#!/bin/bash
# Build each bundle once and replay it under multiple installed Wine roots.
# Usage: bash cargo-winelib/tests/tool_matrix.sh /path/to/wine10 /path/to/wine11 ...
set -euo pipefail
[[ $# -ge 1 && $(uname -sm) == 'Linux x86_64' ]] || exit 2
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
cli=${WINELIB_CLI:-"$repo/target/debug/cargo-winelib"}
export CARGO_TARGET_DIR
CARGO_TARGET_DIR=$(mktemp -d "${TMPDIR:-/tmp}/winelib-matrix.XXXXXXXX")
trap 'rm -rf -- "$CARGO_TARGET_DIR"' EXIT
unset WINE_LIBDIR WINELOADER WINESERVER WINELIB_RUNNER_LOADER WINELIB_RUNNER_SERVER WINELIB_RUNNER_LIBDIR
export WINELIB_WINE_ROOT=$1
export WINELIB_MEMORY_STATS=trace
replay() {
    local app=$1 exe=$2 arch=$3 backend=$4 root=$5 log
    log="$CARGO_TARGET_DIR/$backend.log"
    WINELIB_TEST_BACKEND=$backend bash "$repo/cargo-winelib/src/isolated-run.sh" "$app" "$exe" "$arch" "$root" >"$log" 2>&1 &&
        grep -Fq clean-exit "$log" && grep -Fq '1 passed; 0 failed' "$log" &&
        # Only WoW64 initializes the low allocator in Linux x86-64 mixed mode.
        { [[ $backend != wow64 ]] || grep -Fq 'low memory trace:' "$log"; } || {
            printf 'FAIL: %s %s %s\n' "$root" "$exe" "$backend" >&2
            tail -20 "$log" >&2
            return 1
        }
    printf 'PASS: %s %s %s\n' "$root" "$exe" "$backend"
}
for variant in i386 dual single; do
    opts=()
    if [[ $variant == i386 ]]; then
        target=i386; manifest="$repo/hello-wine/Cargo.toml"; arch=win32
        app="$CARGO_TARGET_DIR/winelib/i386/tests/release/hello_wine/app"; exe=hello_wine.exe
        backends=(i386)
    else
        target=dual; manifest="$repo/cargo-winelib/tests/dual/Cargo.toml"; arch=dual
        base="$CARGO_TARGET_DIR/winelib/dual/tests/release/dual_check"
        app="$base/app"; exe=launch; backends=(win64 wow64)
        if [[ $variant == single ]]; then opts+=(--single-elf); app="$base/single/app"; exe=dual_check.dll; fi
    fi
    "$cli" test --list --release --optimize-size --target "$target" --frozen --manifest-path "$manifest" "${opts[@]}"
    find "$app" -type f -exec sha256sum {} + > "$CARGO_TARGET_DIR/checksums"
    for root in "$@"; do
        pids=()
        for backend in "${backends[@]}"; do
            replay "$app" "$exe" "$arch" "$backend" "$root" & pids+=("$!")
        done
        failed=0
        for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
        (( failed == 0 )) || exit 1
        sha256sum --quiet -c "$CARGO_TARGET_DIR/checksums"
    done
done
