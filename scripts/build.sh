#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GG_DIR="$ROOT/vendor/golden-gate"
GG_COMMIT="b8a6f2552e12aaf92c1549dc88a41c9b7e73f1aa"

if [[ ! -f "$GG_DIR/xp/CMakeLists.txt" ]]; then
    echo "Fetching Google-Health-API/golden-gate ($GG_COMMIT)..."
    mkdir -p "$ROOT/vendor"
    git clone --filter=blob:none https://github.com/Google-Health-API/golden-gate.git "$GG_DIR"
    git -C "$GG_DIR" checkout "$GG_COMMIT"
    git -C "$GG_DIR" submodule update --init --depth 1 external/lwip external/mbedtls
fi

echo "Building libgg_explorer.dylib..."
cmake -S "$ROOT" -B "$ROOT/build" \
    -C "$GG_DIR/xp/config/profiles/macOS_cmdline.cmake" \
    -DGG_CONFIG_MBEDTLS_VERSION=2 \
    -DGG_ENABLE_UNIT_TESTS=OFF \
    -DGG_ENABLE_APPS=OFF \
    -DGG_ENABLE_EXAMPLES=OFF \
    -DGG_BUILD_SHARED_LIBRARY=OFF \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DCMAKE_BUILD_TYPE=Release

cmake --build "$ROOT/build" --target gg_explorer --parallel 8

echo ""
echo "Built: $ROOT/build/libgg_explorer.dylib"
