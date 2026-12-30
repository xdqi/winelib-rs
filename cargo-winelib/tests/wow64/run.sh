#!/bin/bash
# All probes build real application bindings and run in disposable prefixes.
set -euo pipefail
cd "$(dirname "$0")/../../.."
unset WINELIB_TEST_MIXED_SOURCE
case ${1:-} in
    --mixed)  WINELIB_TEST_MIXED_SOURCE=$(realpath -e "${WINE_SOURCE:?Set WINE_SOURCE to a trusted Wine 12.0-rc3 source tree}"); export WINELIB_TEST_MIXED_SOURCE;;
    --dll|'') ;;
    *) echo 'Usage: run.sh [--mixed|--dll]' >&2; exit 2;;
esac
(( $# <= 1 )) || exit 2
cargo test --frozen -p cargo-winelib --test wow64_gates -- --ignored --nocapture
if [[ ${1:-} == --dll ]]; then
    cargo test --frozen -p cargo-winelib --test wow64_runtime -- --ignored --test-threads=2
fi
