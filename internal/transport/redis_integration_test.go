package transport

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andrewbraga1/jaguargate/internal/config"
	"github.com/andrewbraga1/jaguargate/internal/telemetry"
)

// TestRealRedisIntegration_GLOBAL04_GLOBAL05 validates fail-closed Redis behavior (GLOBAL-04)
// and multi-replica TTL expiration without L1 extension (GLOBAL-05) against a live Redis instance
// when JAGUARGATE_TEST_REDIS_URL is set (e.g., redis://127.0.0.1:6379).
func TestRealRedisIntegration_GLOBAL04_GLOBAL05(t *testing.T) {
	redisURL := strings.TrimSpace(os.Getenv("JAGUARGATE_TEST_REDIS_URL"))
	if redisURL == "" {
		t.Skip("set JAGUARGATE_TEST_REDIS_URL (e.g. redis://127.0.0.1:6379) to run real Redis integration tests")
	}

	t.Setenv("JG_REAL_REDIS_KEY", "0123456789abcdef0123456789abcdef")

	tokenRe := regexp.MustCompile(`<JG_PII_CPF_[A-Za-z0-9]+>`)
	var upstreamHits atomic.Int32
	var lastToken atomic.Value

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply := "OK"
		if echo := r.Header.Get("X-Mock-Echo"); echo != "" {
			reply = "Ecoando token: " + echo
		} else if tok := tokenRe.FindString(string(raw)); tok != "" {
			lastToken.Store(tok)
			reply = "Recebi seu CPF: " + tok
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"chatcmpl-real-redis","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}]}`, reply)
	}))
	defer upstream.Close()

	makeReplica := func(targetRedisURL string, failOpen bool) *GatewayServer {
		t.Helper()
		cfgPath := filepath.Join(t.TempDir(), "jaguargate.yaml")
		yamlStr := fmt.Sprintf(`
core:
  version: "1.0"
  preset: "balanced"
network:
  egress:
    upstream_url: %q
guards:
  pii_vault:
    enabled: true
    restore_on_output: true
    ttl_seconds: 2
extensions:
  state_store:
    driver: "redis"
    redis_url: %q
    aes_gcm_key_env: "JG_REAL_REDIS_KEY"
    fail_open_to_local_memory: %v
`, upstream.URL, targetRedisURL, failOpen)
		if err := os.WriteFile(cfgPath, []byte(yamlStr), 0600); err != nil {
			t.Fatal(err)
		}
		mgr, err := config.NewManager(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		gw, err := NewGatewayServer(mgr, telemetry.NewZeroTrustLoggerWithConfig(io.Discard, config.LoggingConfig{}))
		if err != nil {
			t.Fatal(err)
		}
		return gw
	}

	// 1. GLOBAL-04: Unreachable Redis + fail_open_to_local_memory=false -> HTTP 503 + JG-EXT-602 + 0 upstream hits.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadRedisURL := "redis://" + closedLn.Addr().String()
	_ = closedLn.Close()

	gwDead := makeReplica(deadRedisURL, false)
	reqDead := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"Meu CPF 52998224725"}]}`))
	reqDead.Header.Set("Content-Type", "application/json")
	reqDead.Header.Set("X-JaguarGate-Session-ID", fmt.Sprintf("sess-real-dead-%d", time.Now().UnixNano()))
	wDead := httptest.NewRecorder()
	gwDead.Handler().ServeHTTP(wDead, reqDead)

	if wDead.Code != http.StatusServiceUnavailable || upstreamHits.Load() != 0 {
		t.Fatalf("GLOBAL-04 failed: expected HTTP 503 and 0 upstream hits, got status=%d hits=%d body=%s", wDead.Code, upstreamHits.Load(), wDead.Body.String())
	}
	if !strings.Contains(wDead.Header().Get("X-JaguarGate-Codes"), "JG-EXT-602") {
		t.Fatalf("GLOBAL-04 failed: expected JG-EXT-602 in X-JaguarGate-Codes, got %q", wDead.Header().Get("X-JaguarGate-Codes"))
	}

	// 2. GLOBAL-05: 2 replicas sharing real Redis with ttl_seconds=2.
	replicaA := makeReplica(redisURL, false)
	replicaB := makeReplica(redisURL, false)
	sessionID := fmt.Sprintf("sess-real-cluster-%d", time.Now().UnixNano())

	reqA := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"Meu CPF 52998224725"}]}`))
	reqA.Header.Set("Content-Type", "application/json")
	reqA.Header.Set("X-JaguarGate-Session-ID", sessionID)
	wA := httptest.NewRecorder()
	replicaA.Handler().ServeHTTP(wA, reqA)

	if wA.Code != http.StatusOK || !strings.Contains(wA.Body.String(), "52998224725") {
		t.Fatalf("GLOBAL-05 failed on replicaA: status=%d body=%s", wA.Code, wA.Body.String())
	}
	tok, _ := lastToken.Load().(string)
	if tok == "" {
		t.Fatalf("GLOBAL-05 failed: upstream did not receive masked CPF token")
	}

	// At t=1.2s (near end of ttl_seconds=2), replicaB (fresh L1) must restore from real Redis L2
	// and populate its L1 bounded by remaining PTTL (~0.8s, NOT extending another 2s to t=3.2s).
	time.Sleep(1200 * time.Millisecond)
	reqB := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"Ola"}]}`))
	reqB.Header.Set("Content-Type", "application/json")
	reqB.Header.Set("X-JaguarGate-Session-ID", sessionID)
	reqB.Header.Set("X-Mock-Echo", tok)
	wB := httptest.NewRecorder()
	replicaB.Handler().ServeHTTP(wB, reqB)

	if wB.Code != http.StatusOK || !strings.Contains(wB.Body.String(), "52998224725") {
		t.Fatalf("GLOBAL-05 failed: replicaB did not restore CPF from real Redis L2 at t=1.2s: status=%d body=%s", wB.Code, wB.Body.String())
	}

	// Wait until t~2.25s (past t=0 + 2s, well before t=1.2s + 2s): neither replicaA nor replicaB may restore.
	time.Sleep(1050 * time.Millisecond)
	for name, gw := range map[string]*GatewayServer{"replicaA": replicaA, "replicaB": replicaB} {
		reqExp := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"Ola"}]}`))
		reqExp.Header.Set("Content-Type", "application/json")
		reqExp.Header.Set("X-JaguarGate-Session-ID", sessionID)
		reqExp.Header.Set("X-Mock-Echo", tok)
		wExp := httptest.NewRecorder()
		gw.Handler().ServeHTTP(wExp, reqExp)

		if wExp.Code != http.StatusOK {
			t.Fatalf("GLOBAL-05 failed on %s after TTL: status=%d body=%s", name, wExp.Code, wExp.Body.String())
		}
		if strings.Contains(wExp.Body.String(), "52998224725") {
			t.Fatalf("GLOBAL-05 failed: %s L1 extended expiration beyond Redis TTL! body=%s", name, wExp.Body.String())
		}
		if !strings.Contains(wExp.Body.String(), tok) {
			t.Fatalf("GLOBAL-05 failed: expected echoed opaque token %q in %s response after TTL, got body=%s", tok, name, wExp.Body.String())
		}
	}

	// 3. GLOBAL-04 (post-warmup drop): Connectivity loss AFTER a successful write must fail closed (HTTP 503 + JG-EXT-602 + 0 new upstream calls).
	parsedRedis, err := url.Parse(redisURL)
	if err != nil || parsedRedis.Host == "" {
		t.Fatalf("invalid JAGUARGATE_TEST_REDIS_URL %q: %v", redisURL, err)
	}
	fwdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var dropTraffic atomic.Bool
	var connsMu sync.Mutex
	var activeConns []net.Conn
	closeAllFwd := func() {
		dropTraffic.Store(true)
		_ = fwdLn.Close()
		connsMu.Lock()
		for _, c := range activeConns {
			_ = c.Close()
		}
		activeConns = nil
		connsMu.Unlock()
	}
	defer closeAllFwd()

	go func() {
		for {
			cIn, aErr := fwdLn.Accept()
			if aErr != nil {
				return
			}
			if dropTraffic.Load() {
				_ = cIn.Close()
				continue
			}
			cOut, dErr := net.DialTimeout("tcp", parsedRedis.Host, 2*time.Second)
			if dErr != nil {
				_ = cIn.Close()
				continue
			}
			connsMu.Lock()
			activeConns = append(activeConns, cIn, cOut)
			connsMu.Unlock()
			go func(a, b net.Conn) {
				_, _ = io.Copy(a, b)
				_ = a.Close()
				_ = b.Close()
			}(cIn, cOut)
			go func(a, b net.Conn) {
				_, _ = io.Copy(b, a)
				_ = a.Close()
				_ = b.Close()
			}(cIn, cOut)
		}
	}()

	fwdURL := "redis://" + fwdLn.Addr().String()
	gwDrop := makeReplica(fwdURL, false)
	dropSess := fmt.Sprintf("sess-real-drop-%d", time.Now().UnixNano())

	reqWarm := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"Meu CPF 52998224725"}]}`))
	reqWarm.Header.Set("Content-Type", "application/json")
	reqWarm.Header.Set("X-JaguarGate-Session-ID", dropSess)
	wWarm := httptest.NewRecorder()
	gwDrop.Handler().ServeHTTP(wWarm, reqWarm)
	if wWarm.Code != http.StatusOK || !strings.Contains(wWarm.Body.String(), "52998224725") {
		t.Fatalf("post-warmup test setup failed: expected initial write/restore 200, got status=%d body=%s", wWarm.Code, wWarm.Body.String())
	}

	// Simulate Redis network drop after successful write
	closeAllFwd()
	hitsBeforeDrop := upstreamHits.Load()

	reqAfterDrop := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"Outro CPF 52998224725"}]}`))
	reqAfterDrop.Header.Set("Content-Type", "application/json")
	reqAfterDrop.Header.Set("X-JaguarGate-Session-ID", dropSess+"-2")
	wAfterDrop := httptest.NewRecorder()
	gwDrop.Handler().ServeHTTP(wAfterDrop, reqAfterDrop)

	if wAfterDrop.Code != http.StatusServiceUnavailable || upstreamHits.Load() != hitsBeforeDrop {
		t.Fatalf("GLOBAL-04 post-warmup drop failed: expected HTTP 503 and 0 new upstream calls, got status=%d hitsBefore=%d hitsAfter=%d body=%s",
			wAfterDrop.Code, hitsBeforeDrop, upstreamHits.Load(), wAfterDrop.Body.String())
	}
	if !strings.Contains(wAfterDrop.Header().Get("X-JaguarGate-Codes"), "JG-EXT-602") {
		t.Fatalf("GLOBAL-04 post-warmup drop failed: expected JG-EXT-602, got %q", wAfterDrop.Header().Get("X-JaguarGate-Codes"))
	}
}
