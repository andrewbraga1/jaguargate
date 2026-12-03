#!/usr/bin/env bash
# JaguarGate — End-to-End 3-Phase Pilot Validation Runner
set -euo pipefail

GATEWAY_PORT="${1:-4110}"
MOCK_PORT="${2:-4120}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MOCK_SCRIPT="$REPO_ROOT/docs/security/jaguargate-audit-pack/reproduce/mock_upstream.py"

MOCK_PID=""
GATE_PID=""
OWNED_TMP_BIN=""
OWNED_TMP_BIN_CREATED=0
OWNED_TMP_CFG=""
OWNED_TMP_CFG_CREATED=0
OWNED_TMP_LOG=""
OWNED_TMP_LOG_CREATED=0

stop_gateway() {
    if [[ -n "$GATE_PID" ]]; then
        kill "$GATE_PID" 2>/dev/null || true
        wait "$GATE_PID" 2>/dev/null || true
        GATE_PID=""
    fi
    if [[ "$OWNED_TMP_CFG_CREATED" == "1" && -n "$OWNED_TMP_CFG" && -f "$OWNED_TMP_CFG" ]]; then
        rm -f "$OWNED_TMP_CFG"
        OWNED_TMP_CFG=""
        OWNED_TMP_CFG_CREATED=0
    fi
    if [[ "$OWNED_TMP_LOG_CREATED" == "1" && -n "$OWNED_TMP_LOG" && -f "$OWNED_TMP_LOG" ]]; then
        rm -f "$OWNED_TMP_LOG"
        OWNED_TMP_LOG=""
        OWNED_TMP_LOG_CREATED=0
    fi
}

cleanup() {
    stop_gateway
    if [[ -n "$MOCK_PID" ]]; then
        kill "$MOCK_PID" 2>/dev/null || true
        wait "$MOCK_PID" 2>/dev/null || true
    fi
    if [[ "$OWNED_TMP_BIN_CREATED" == "1" && -n "$OWNED_TMP_BIN" && -f "$OWNED_TMP_BIN" ]]; then
        rm -f "$OWNED_TMP_BIN"
    fi
}
trap cleanup EXIT

if (exec 3<>"/dev/tcp/127.0.0.1/$MOCK_PORT") 2>/dev/null; then
    echo "[!] Port 127.0.0.1:$MOCK_PORT is already in use."
    exit 1
fi
if (exec 3<>"/dev/tcp/127.0.0.1/$GATEWAY_PORT") 2>/dev/null; then
    echo "[!] Port 127.0.0.1:$GATEWAY_PORT is already in use."
    exit 1
fi

OWNED_TMP_BIN="$(mktemp /tmp/jgate-pilot-bin-XXXXXX)"
OWNED_TMP_BIN_CREATED=1
echo "[i] Building fresh isolated JaguarGate binary ($OWNED_TMP_BIN)..."
(cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$OWNED_TMP_BIN" ./cmd/jgate)

echo "[i] Starting bilateral mock upstream on 127.0.0.1:$MOCK_PORT..."
python3 "$MOCK_SCRIPT" "$MOCK_PORT" &
MOCK_PID=$!

run_pilot_phase() {
    local phase_name="$1"
    local template_cfg="$2"

    echo ""
    echo "==================================================================="
    echo "  PILOT VALIDATION PHASE: $phase_name ($(basename "$template_cfg"))"
    echo "==================================================================="

    "$OWNED_TMP_BIN" check -c "$template_cfg" --lang pt-BR

    OWNED_TMP_CFG="$(mktemp /tmp/jaguargate-pilot-XXXXXX.yaml)"
    OWNED_TMP_CFG_CREATED=1
    sed -e "s/127.0.0.1:4010/127.0.0.1:$GATEWAY_PORT/g" \
        -e "s/127.0.0.1:4020/127.0.0.1:$MOCK_PORT/g" \
        "$template_cfg" > "$OWNED_TMP_CFG"

    OWNED_TMP_LOG="$(mktemp /tmp/jaguargate-pilot-log-XXXXXX.log)"
    OWNED_TMP_LOG_CREATED=1
    "$OWNED_TMP_BIN" serve -c "$OWNED_TMP_CFG" >"$OWNED_TMP_LOG" 2>&1 &
    GATE_PID=$!

    local ready=0
    for _ in $(seq 1 50); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$GATEWAY_PORT") 2>/dev/null && (exec 3<>"/dev/tcp/127.0.0.1/$MOCK_PORT") 2>/dev/null; then
            ready=1
            break
        fi
        sleep 0.1
    done

    if [[ "$ready" -ne 1 ]]; then
        echo "[!] Timeout waiting for JaguarGate on 127.0.0.1:$GATEWAY_PORT"
        cat "$OWNED_TMP_LOG" >&2 || true
        exit 1
    fi

    python3 "$SCRIPT_DIR/verify_pilot_use_cases.py" \
        "$phase_name" \
        "http://127.0.0.1:$GATEWAY_PORT" \
        "http://127.0.0.1:$MOCK_PORT"

    stop_gateway
}

run_pilot_phase "shadow"   "$REPO_ROOT/examples/pilot/01-pilot-shadow-telemetry.yaml"
run_pilot_phase "balanced" "$REPO_ROOT/examples/pilot/02-pilot-corporate-lgpd-gateway.yaml"
run_pilot_phase "strict"   "$REPO_ROOT/examples/pilot/03-pilot-strict-agent-mcp-firewall.yaml"

echo ""
echo "[SUCCESS] All 3 progressive pilot phases (shadow -> balanced -> strict) passed end-to-end!"
