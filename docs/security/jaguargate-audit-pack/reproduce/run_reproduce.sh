#!/usr/bin/env bash
# JaguarGate Gate 5 — Self-Contained Isolated 4-Stage Bilateral Audit Runner
set -euo pipefail

GATEWAY_PORT="${1:-4010}"
MOCK_PORT="${2:-4020}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
FIXTURE_CFG="${JAGUARGATE_FIXTURE_CFG:-$SCRIPT_DIR/jaguargate.audit.yaml}"

MOCK_PID=""
GATE_PID=""

# Explicit separation between effective input paths and runner-owned temporary artifacts.
# cleanup() ONLY removes files whose *_OWNED flag was set to 1 immediately after mktemp.
EFFECTIVE_CFG=""
BINARY_PATH=""

OWNED_TMP_CFG=""
OWNED_TMP_CFG_CREATED=0
OWNED_TMP_BIN=""
OWNED_TMP_BIN_CREATED=0
OWNED_TMP_LOG=""
OWNED_TMP_LOG_CREATED=0

cleanup() {
    if [[ -n "$GATE_PID" ]]; then
        kill "$GATE_PID" 2>/dev/null || true
        wait "$GATE_PID" 2>/dev/null || true
    fi
    if [[ -n "$MOCK_PID" ]]; then
        kill "$MOCK_PID" 2>/dev/null || true
        wait "$MOCK_PID" 2>/dev/null || true
    fi
    if [[ "$OWNED_TMP_CFG_CREATED" == "1" && -n "$OWNED_TMP_CFG" && -f "$OWNED_TMP_CFG" ]]; then
        rm -f "$OWNED_TMP_CFG"
    fi
    if [[ "$OWNED_TMP_BIN_CREATED" == "1" && -n "$OWNED_TMP_BIN" && -f "$OWNED_TMP_BIN" ]]; then
        rm -f "$OWNED_TMP_BIN"
    fi
    if [[ "$OWNED_TMP_LOG_CREATED" == "1" && -n "$OWNED_TMP_LOG" && -f "$OWNED_TMP_LOG" ]]; then
        rm -f "$OWNED_TMP_LOG"
    fi
}
trap cleanup EXIT

if [[ "${JAGUARGATE_EXTERNAL_TARGET:-0}" == "1" ]]; then
    echo "[i] External target mode enabled (gateway on :$GATEWAY_PORT, mock on :$MOCK_PORT)."
    BINARY_PATH="${JAGUARGATE_BINARY_PATH:-$REPO_ROOT/jgate}"
    EFFECTIVE_CFG="${JAGUARGATE_RUNTIME_CFG:-$FIXTURE_CFG}"
else
    # Fail loudly if ports are occupied by uncontrolled processes instead of silently reusing unknown binaries
    if (exec 3<>"/dev/tcp/127.0.0.1/$MOCK_PORT") 2>/dev/null; then
        echo "[!] Port 127.0.0.1:$MOCK_PORT is already in use. Stop existing process or choose an unused port."
        exit 1
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/$GATEWAY_PORT") 2>/dev/null; then
        echo "[!] Port 127.0.0.1:$GATEWAY_PORT is already in use. Stop existing process or choose an unused port."
        exit 1
    fi

    # Compile a fresh isolated binary into a runner-owned temporary file
    OWNED_TMP_BIN="$(mktemp /tmp/jgate-audit-bin-XXXXXX)"
    OWNED_TMP_BIN_CREATED=1
    if [[ -n "${JAGUARGATE_BUILDER_BIN:-}" ]]; then
        "$JAGUARGATE_BUILDER_BIN" "$OWNED_TMP_BIN"
    else
        echo "[i] Building fresh isolated JaguarGate binary ($OWNED_TMP_BIN)..."
        (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$OWNED_TMP_BIN" ./cmd/jgate)
    fi
    BINARY_PATH="$OWNED_TMP_BIN"

    MOCK_SCRIPT="${JAGUARGATE_MOCK_SCRIPT:-$SCRIPT_DIR/mock_upstream.py}"
    echo "[i] Starting controlled bilateral mock ($MOCK_SCRIPT) on 127.0.0.1:$MOCK_PORT..."
    python3 "$MOCK_SCRIPT" "$MOCK_PORT" &
    MOCK_PID=$!

    OWNED_TMP_CFG="$(mktemp /tmp/jaguargate-audit-runtime-XXXXXX.yaml)"
    OWNED_TMP_CFG_CREATED=1
    sed -e "s/127.0.0.1:4010/127.0.0.1:$GATEWAY_PORT/g" \
        -e "s/127.0.0.1:4020/127.0.0.1:$MOCK_PORT/g" \
        "$FIXTURE_CFG" > "$OWNED_TMP_CFG"
    EFFECTIVE_CFG="$OWNED_TMP_CFG"

    OWNED_TMP_LOG="$(mktemp /tmp/jaguargate-gate5-serve-XXXXXX.log)"
    OWNED_TMP_LOG_CREATED=1
    echo "[i] Starting controlled JaguarGate ($BINARY_PATH) on 127.0.0.1:$GATEWAY_PORT..."
    "$BINARY_PATH" serve -c "$EFFECTIVE_CFG" >"$OWNED_TMP_LOG" 2>&1 &
    GATE_PID=$!
fi

READY=0
for _ in $(seq 1 50); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$GATEWAY_PORT") 2>/dev/null && (exec 3<>"/dev/tcp/127.0.0.1/$MOCK_PORT") 2>/dev/null; then
        READY=1
        break
    fi
    sleep 0.1
done

if [[ "$READY" -ne 1 ]]; then
    echo "[!] Timeout waiting for gateway (127.0.0.1:$GATEWAY_PORT) or mock (127.0.0.1:$MOCK_PORT)."
    if [[ "$OWNED_TMP_LOG_CREATED" == "1" && -f "$OWNED_TMP_LOG" ]]; then
        cat "$OWNED_TMP_LOG" >&2 || true
    fi
    exit 1
fi

VERIFIER_SCRIPT="${JAGUARGATE_VERIFIER_SCRIPT:-$SCRIPT_DIR/reproduce_audit.py}"
python3 "$VERIFIER_SCRIPT" \
    "http://127.0.0.1:$GATEWAY_PORT" \
    "http://127.0.0.1:$MOCK_PORT" \
    "$BINARY_PATH" \
    "$EFFECTIVE_CFG" \
    "$FIXTURE_CFG"
