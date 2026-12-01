#!/usr/bin/env bash
# Synthetic self-test for run_reproduce.sh ownership & file-preservation guarantees.
# Exercises external-target and controlled modes using synthetic fixtures, dummy TCP
# listeners, and a substitute verifier (both pass and fail outcomes) without touching
# real repository configs or building the real gateway.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNNER="$SCRIPT_DIR/run_reproduce.sh"

WORK_DIR="$(mktemp -d /tmp/jgate-runner-test-XXXXXX)"
EXT_GW_PID=""
EXT_MOCK_PID=""

cleanup_test() {
    if [[ -n "$EXT_GW_PID" ]]; then
        kill "$EXT_GW_PID" 2>/dev/null || true
        wait "$EXT_GW_PID" 2>/dev/null || true
    fi
    if [[ -n "$EXT_MOCK_PID" ]]; then
        kill "$EXT_MOCK_PID" 2>/dev/null || true
        wait "$EXT_MOCK_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup_test EXIT

sha256_of() {
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
}

find_two_free_ports() {
    python3 -c '
import socket
s1 = socket.socket(); s1.bind(("127.0.0.1", 0))
s2 = socket.socket(); s2.bind(("127.0.0.1", 0))
print(s1.getsockname()[1], s2.getsockname()[1])
s1.close(); s2.close()
'
}

# Create synthetic fixture, operator runtime config, dummy listener, and substitute verifier
SYNTH_FIXTURE="$WORK_DIR/synth_fixture.yaml"
cat <<'EOF' > "$SYNTH_FIXTURE"
# synthetic fixture
listen_addr: "127.0.0.1:4010"
upstream_url: "http://127.0.0.1:4020"
EOF
FIXTURE_HASH_ORIG="$(sha256_of "$SYNTH_FIXTURE")"

OPERATOR_CFG="$WORK_DIR/operator_custom.yaml"
cat <<'EOF' > "$OPERATOR_CFG"
# synthetic operator-provided runtime config
mode: "external_custom"
EOF
OPERATOR_HASH_ORIG="$(sha256_of "$OPERATOR_CFG")"

DUMMY_SERVER_PY="$WORK_DIR/dummy_tcp_server.py"
cat <<'EOF' > "$DUMMY_SERVER_PY"
import socket, sys, time
port = int(sys.argv[1])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(16)
while True:
    try:
        conn, _ = srv.accept()
        conn.close()
    except Exception:
        time.sleep(0.05)
EOF

SUB_VERIFIER_PY="$WORK_DIR/sub_verifier.py"
cat <<'EOF' > "$SUB_VERIFIER_PY"
import json, os, sys
# argv: gateway_url mock_url binary_path effective_cfg fixture_cfg
record_out = os.environ.get("TEST_RECORD_PATHS", "")
if record_out:
    with open(record_out, "w", encoding="utf-8") as f:
        json.dump({
            "binary_path": sys.argv[3],
            "effective_cfg": sys.argv[4],
            "fixture_cfg": sys.argv[5],
            "binary_exists_during_run": os.path.exists(sys.argv[3]),
            "effective_exists_during_run": os.path.exists(sys.argv[4]),
        }, f)
sys.exit(int(os.environ.get("TEST_VERIFIER_EXIT", "0")))
EOF

BUILD_STUB_SH="$WORK_DIR/build_stub.sh"
cat <<EOF > "$BUILD_STUB_SH"
#!/usr/bin/env bash
set -euo pipefail
OUT_BIN="\$1"
cat <<'INNER' > "\$OUT_BIN"
#!/usr/bin/env bash
# Synthetic gateway stub: extract listen port from runtime YAML and listen on TCP
CFG_FILE="\$3"
PORT=\$(python3 -c 'import re,sys; m=re.search(r"127\.0\.0\.1:(\d+)", open(sys.argv[1]).read()); print(m.group(1))' "\$CFG_FILE")
exec python3 "$DUMMY_SERVER_PY" "\$PORT"
INNER
chmod +x "\$OUT_BIN"
EOF
chmod +x "$BUILD_STUB_SH"

echo "=== [Test 1] External Target + Custom Operator YAML (Verifier PASS & FAIL) ==="
read -r P_GW P_MOCK <<< "$(find_two_free_ports)"
python3 "$DUMMY_SERVER_PY" "$P_GW" &
EXT_GW_PID=$!
python3 "$DUMMY_SERVER_PY" "$P_MOCK" &
EXT_MOCK_PID=$!

JAGUARGATE_EXTERNAL_TARGET=1 \
JAGUARGATE_FIXTURE_CFG="$SYNTH_FIXTURE" \
JAGUARGATE_RUNTIME_CFG="$OPERATOR_CFG" \
JAGUARGATE_VERIFIER_SCRIPT="$SUB_VERIFIER_PY" \
TEST_VERIFIER_EXIT=0 \
bash "$RUNNER" "$P_GW" "$P_MOCK" >/dev/null

[[ -f "$OPERATOR_CFG" ]] || { echo "[FAIL] Operator YAML deleted after external PASS!"; exit 1; }
[[ "$(sha256_of "$OPERATOR_CFG")" == "$OPERATOR_HASH_ORIG" ]] || { echo "[FAIL] Operator YAML hash mutated!"; exit 1; }

set +e
JAGUARGATE_EXTERNAL_TARGET=1 \
JAGUARGATE_FIXTURE_CFG="$SYNTH_FIXTURE" \
JAGUARGATE_RUNTIME_CFG="$OPERATOR_CFG" \
JAGUARGATE_VERIFIER_SCRIPT="$SUB_VERIFIER_PY" \
TEST_VERIFIER_EXIT=1 \
bash "$RUNNER" "$P_GW" "$P_MOCK" >/dev/null
RC=$?
set -e
[[ "$RC" -eq 1 ]] || { echo "[FAIL] Expected exit 1 on verifier failure, got $RC"; exit 1; }
[[ -f "$OPERATOR_CFG" ]] || { echo "[FAIL] Operator YAML deleted after external FAIL!"; exit 1; }
[[ "$(sha256_of "$OPERATOR_CFG")" == "$OPERATOR_HASH_ORIG" ]] || { echo "[FAIL] Operator YAML hash mutated after FAIL!"; exit 1; }
echo "  [OK] Operator YAML preserved across PASS and FAIL."

echo "=== [Test 2] External Target without Custom YAML — Default Fixture Preserved (PASS & FAIL) ==="
JAGUARGATE_EXTERNAL_TARGET=1 \
JAGUARGATE_FIXTURE_CFG="$SYNTH_FIXTURE" \
JAGUARGATE_VERIFIER_SCRIPT="$SUB_VERIFIER_PY" \
TEST_VERIFIER_EXIT=0 \
bash "$RUNNER" "$P_GW" "$P_MOCK" >/dev/null

set +e
JAGUARGATE_EXTERNAL_TARGET=1 \
JAGUARGATE_FIXTURE_CFG="$SYNTH_FIXTURE" \
JAGUARGATE_VERIFIER_SCRIPT="$SUB_VERIFIER_PY" \
TEST_VERIFIER_EXIT=1 \
bash "$RUNNER" "$P_GW" "$P_MOCK" >/dev/null
RC=$?
set -e
[[ "$RC" -eq 1 ]] || { echo "[FAIL] Expected exit 1, got $RC"; exit 1; }
[[ -f "$SYNTH_FIXTURE" ]] || { echo "[FAIL] Default fixture deleted in external mode!"; exit 1; }
[[ "$(sha256_of "$SYNTH_FIXTURE")" == "$FIXTURE_HASH_ORIG" ]] || { echo "[FAIL] Default fixture hash mutated!"; exit 1; }

kill "$EXT_GW_PID" "$EXT_MOCK_PID" 2>/dev/null || true
wait "$EXT_GW_PID" "$EXT_MOCK_PID" 2>/dev/null || true
EXT_GW_PID=""
EXT_MOCK_PID=""
echo "  [OK] Default fixture preserved across PASS and FAIL."

echo "=== [Test 3] Controlled Mode — Temp Binary & Temp Config Removed, Fixture Intact (PASS & FAIL) ==="
for EXIT_CODE in 0 1; do
    read -r C_GW C_MOCK <<< "$(find_two_free_ports)"
    REC_JSON="$WORK_DIR/recorded_${EXIT_CODE}.json"
    set +e
    JAGUARGATE_FIXTURE_CFG="$SYNTH_FIXTURE" \
    JAGUARGATE_BUILDER_BIN="$BUILD_STUB_SH" \
    JAGUARGATE_MOCK_SCRIPT="$DUMMY_SERVER_PY" \
    JAGUARGATE_VERIFIER_SCRIPT="$SUB_VERIFIER_PY" \
    TEST_RECORD_PATHS="$REC_JSON" \
    TEST_VERIFIER_EXIT="$EXIT_CODE" \
    bash "$RUNNER" "$C_GW" "$C_MOCK" >/dev/null
    RC=$?
    set -e
    [[ "$RC" -eq "$EXIT_CODE" ]] || { echo "[FAIL] Expected controlled exit $EXIT_CODE, got $RC"; exit 1; }

    python3 -c '
import json, os, sys
rec = json.load(open(sys.argv[1]))
bp = rec["binary_path"]
ec = rec["effective_cfg"]
fc = rec["fixture_cfg"]
assert rec["binary_exists_during_run"] is True, "temp binary did not exist during run"
assert rec["effective_exists_during_run"] is True, "temp config did not exist during run"
assert ec != fc, "controlled mode reused fixture path instead of temp file"
assert not os.path.exists(bp), f"temp binary leaked after exit: {bp}"
assert not os.path.exists(ec), f"temp config leaked after exit: {ec}"
' "$REC_JSON"

    [[ -f "$SYNTH_FIXTURE" ]] || { echo "[FAIL] Fixture deleted in controlled mode (exit=$EXIT_CODE)!"; exit 1; }
    [[ "$(sha256_of "$SYNTH_FIXTURE")" == "$FIXTURE_HASH_ORIG" ]] || { echo "[FAIL] Fixture hash mutated in controlled mode!"; exit 1; }
done
echo "  [OK] Controlled mode cleaned up temporary artifacts and preserved input fixture across PASS and FAIL."
echo "[PASS] All runner ownership and preservation checks succeeded."
