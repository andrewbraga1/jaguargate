package state

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andrewbraga1/jaguargate/internal/config"
)

func TestHybridStoreAESGCMAndRedisFailOpen(t *testing.T) {
	t.Setenv("JAGUARGATE_TEST_AES_KEY", "chave-secreta-curta-que-sera-esticada-via-sha256")

	// Configure Redis pointing to an unreachable port (127.0.0.1:6399) with FailOpenToLocalMemory=true
	cfg := config.StateStoreConfig{
		Driver:                "redis",
		RedisURL:              "redis://127.0.0.1:6399/0",
		AESGCMKeyEnv:          "JAGUARGATE_TEST_AES_KEY",
		FailOpenToLocalMemory: true,
	}

	store, err := NewHybridStore(cfg)
	if err != nil {
		t.Fatalf("failed to create HybridStore: %v", err)
	}

	// 1. Set should fail open to L1 memory and return warning code JG-EXT-602
	warnCode, err := store.Set("token_cpf_1", "123.456.789-01", 60*time.Second)
	if err != nil {
		t.Fatalf("expected Fail-Open Set to succeed without error, got %v", err)
	}
	if warnCode != "JG-EXT-602" {
		t.Errorf("expected warning code 'JG-EXT-602' on unreachable Redis, got %q", warnCode)
	}

	// 2. Verify L1 stored value is encrypted with AES-256-GCM at rest, not plaintext
	rawCipher, ok := store.getL1("token_cpf_1")
	if !ok || rawCipher == "123.456.789-01" {
		t.Fatalf("SECURITY FAILURE: value in L1/L2 store was not encrypted with AES-256-GCM: %q", rawCipher)
	}

	// 3. Get should decrypt from L1 cache seamlessly
	decrypted, _, err := store.Get("token_cpf_1")
	if err != nil {
		t.Fatalf("unexpected Get error: %v", err)
	}
	if decrypted != "123.456.789-01" {
		t.Errorf("expected decrypted value '123.456.789-01', got %q", decrypted)
	}

	// 4. Tamper with ciphertext in L1 cache and verify Get fails closed (never returning corrupted ciphertext)
	store.setL1("token_tampered", "corrupted_base64_ciphertext", 60*time.Second)
	if val, _, err := store.Get("token_tampered"); err == nil || val != "" {
		t.Fatalf("SECURITY FAILURE: corrupted AES-GCM ciphertext did not fail closed (val=%q, err=%v)", val, err)
	}
}

func TestHybridStoreMultiInstanceAndValidation(t *testing.T) {
	// 1. Missing key for redis must fail
	_, err := NewHybridStore(config.StateStoreConfig{
		Driver:       "redis",
		RedisURL:     "redis://127.0.0.1:6379",
		AESGCMKeyEnv: "NON_EXISTENT_ENV_KEY",
	})
	if err == nil {
		t.Fatal("expected error when redis driver is configured without a valid key in env")
	}

	// 2. Multi-instance simulation: two independent instances sharing the same key
	t.Setenv("SHARED_CLUSTER_AES_KEY", "super-secret-production-cluster-key-32b!")
	inst1, err := NewHybridStore(config.StateStoreConfig{
		Driver:       "memory",
		AESGCMKeyEnv: "SHARED_CLUSTER_AES_KEY",
	})
	if err != nil {
		t.Fatalf("inst1 creation failed: %v", err)
	}

	inst2, err := NewHybridStore(config.StateStoreConfig{
		Driver:       "memory",
		AESGCMKeyEnv: "SHARED_CLUSTER_AES_KEY",
	})
	if err != nil {
		t.Fatalf("inst2 creation failed: %v", err)
	}

	// Instance 1 encrypts
	cipherText, err := inst1.Encrypt("session_secret_data_42")
	if err != nil {
		t.Fatalf("inst1 encryption failed: %v", err)
	}

	// Instance 2 decrypts
	plainText, err := inst2.Decrypt(cipherText)
	if err != nil {
		t.Fatalf("inst2 decryption failed: %v", err)
	}
	if plainText != "session_secret_data_42" {
		t.Errorf("expected 'session_secret_data_42', got %q", plainText)
	}

	// Instance 3 with different key must fail to decrypt
	t.Setenv("DIFFERENT_CLUSTER_AES_KEY", "different-secret-key-that-will-fail!!")
	inst3, _ := NewHybridStore(config.StateStoreConfig{
		Driver:       "memory",
		AESGCMKeyEnv: "DIFFERENT_CLUSTER_AES_KEY",
	})
	if _, err := inst3.Decrypt(cipherText); err == nil {
		t.Fatal("expected inst3 with different key to fail decryption")
	}
}

type mockRedisEntry struct {
	val       string
	expiresAt time.Time
}

// mockRESPServer is a deterministic, controllable-clock RESP server for testing L2 Redis interactions.
type mockRESPServer struct {
	ln      net.Listener
	mu      sync.Mutex
	now     time.Time
	entries map[string]mockRedisEntry
}

func startMockRESPServer(t *testing.T, initialNow time.Time) *mockRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock RESP: %v", err)
	}
	srv := &mockRESPServer{
		ln:      ln,
		now:     initialNow,
		entries: make(map[string]mockRedisEntry),
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go srv.handleConn(conn)
		}
	}()
	return srv
}

func (m *mockRESPServer) Addr() string {
	return m.ln.Addr().String()
}

func (m *mockRESPServer) Advance(d time.Duration) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = m.now.Add(d)
	return m.now
}

func (m *mockRESPServer) Now() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.now
}

func (m *mockRESPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		args, err := readRESPArray(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		m.mu.Lock()
		now := m.now
		switch cmd {
		case "AUTH":
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "PSETEX":
			if len(args) == 4 {
				ms, _ := strconv.ParseInt(args[2], 10, 64)
				m.entries[args[1]] = mockRedisEntry{
					val:       args[3],
					expiresAt: now.Add(time.Duration(ms) * time.Millisecond),
				}
				_, _ = io.WriteString(conn, "+OK\r\n")
			} else {
				_, _ = io.WriteString(conn, "-ERR wrong arity\r\n")
			}
		case "SETEX":
			if len(args) == 4 {
				sec, _ := strconv.ParseInt(args[2], 10, 64)
				m.entries[args[1]] = mockRedisEntry{
					val:       args[3],
					expiresAt: now.Add(time.Duration(sec) * time.Second),
				}
				_, _ = io.WriteString(conn, "+OK\r\n")
			} else {
				_, _ = io.WriteString(conn, "-ERR wrong arity\r\n")
			}
		case "GET":
			entry, ok := m.entries[args[1]]
			if !ok || !now.Before(entry.expiresAt) {
				delete(m.entries, args[1])
				_, _ = io.WriteString(conn, "$-1\r\n")
			} else {
				_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(entry.val), entry.val)
			}
		case "PTTL":
			entry, ok := m.entries[args[1]]
			if !ok || !now.Before(entry.expiresAt) {
				delete(m.entries, args[1])
				_, _ = io.WriteString(conn, ":-2\r\n")
			} else {
				remMs := max(int64(1), entry.expiresAt.Sub(now).Milliseconds())
				_, _ = fmt.Fprintf(conn, ":%d\r\n", remMs)
			}
		default:
			_, _ = io.WriteString(conn, "-ERR unknown command\r\n")
		}
		m.mu.Unlock()
	}
}

func readRESPArray(r *bufio.Reader) ([]string, error) {
	hdr, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	hdr = strings.TrimSpace(hdr)
	if len(hdr) < 2 || hdr[0] != '*' {
		return nil, errors.New("expected RESP array")
	}
	n, err := strconv.Atoi(hdr[1:])
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, n)
	for range n {
		lenLine, lErr := r.ReadString('\n')
		if lErr != nil {
			return nil, lErr
		}
		lenLine = strings.TrimSpace(lenLine)
		sz, aErr := strconv.Atoi(lenLine[1:])
		if aErr != nil {
			return nil, aErr
		}
		buf := make([]byte, sz+2)
		if _, rErr := io.ReadFull(r, buf); rErr != nil {
			return nil, rErr
		}
		out = append(out, string(buf[:sz]))
	}
	return out, nil
}

func TestGLOBAL04_HybridStoreFailClosedNeverPopulatesL1WhenRedisDown(t *testing.T) {
	t.Setenv("JG_FAILCLOSED_KEY", "enterprise-shared-key-256-bit-material")

	store, err := NewHybridStore(config.StateStoreConfig{
		Driver:                "redis",
		RedisURL:              "redis://127.0.0.1:6398/0",
		AESGCMKeyEnv:          "JG_FAILCLOSED_KEY",
		FailOpenToLocalMemory: false,
	})
	if err != nil {
		t.Fatalf("NewHybridStore failed: %v", err)
	}

	warnCode, setErr := store.Set("tok_strict_1", "52998224725", 30*time.Second)
	if setErr == nil {
		t.Fatalf("expected Fail-Closed Set to return error when Redis is unreachable")
	}
	if warnCode != "JG-EXT-602" {
		t.Fatalf("expected code JG-EXT-602, got %q", warnCode)
	}
	if _, existsInL1 := store.getL1("tok_strict_1"); existsInL1 {
		t.Fatalf("SECURITY FAILURE (GLOBAL-04): L1 cache was populated despite FailOpenToLocalMemory=false and failed Redis write!")
	}
}

func TestGLOBAL05_TwoReplicaRedisL1CacheNeverExtendsTTL(t *testing.T) {
	t.Setenv("JG_REPLICA_KEY", "cluster-wide-aes-256-gcm-secret-material")
	t0 := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)
	redisMock := startMockRESPServer(t, t0)

	cfg := config.StateStoreConfig{
		Driver:                "redis",
		RedisURL:              "redis://" + redisMock.Addr(),
		AESGCMKeyEnv:          "JG_REPLICA_KEY",
		FailOpenToLocalMemory: false,
	}

	replicaA, err := NewHybridStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	replicaB, err := NewHybridStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	replicaA.SetClock(redisMock.Now)
	replicaB.SetClock(redisMock.Now)

	// 1. Replica A stores a short-lived token (TTL = 2s -> expires at t0 + 2000ms)
	if _, err := replicaA.Set("tok_short_ttl", "52998224725", 2*time.Second); err != nil {
		t.Fatalf("replicaA.Set failed: %v", err)
	}

	// 2. Advance to t0 + 1800ms (200ms remaining in Redis). Replica B reads it, warming B's L1 cache.
	redisMock.Advance(1800 * time.Millisecond)
	gotNearExpiry, _, err := replicaB.Get("tok_short_ttl")
	if err != nil || gotNearExpiry != "52998224725" {
		t.Fatalf("expected replicaB to read valid token 200ms before expiry, got val=%q err=%v", gotNearExpiry, err)
	}

	// 3. Advance +300ms to t0 + 2100ms (100ms AFTER original 2s TTL expired; previously B's 60s L1 cache kept it alive!)
	redisMock.Advance(300 * time.Millisecond)

	if valA, _, errA := replicaA.Get("tok_short_ttl"); !errors.Is(errA, ErrKeyNotFound) || valA != "" {
		t.Fatalf("SECURITY FAILURE (GLOBAL-05): replicaA returned expired token: val=%q err=%v", valA, errA)
	}
	if valB, _, errB := replicaB.Get("tok_short_ttl"); !errors.Is(errB, ErrKeyNotFound) || valB != "" {
		t.Fatalf("SECURITY FAILURE (GLOBAL-05): replicaB L1 cache extended Redis token lifetime past original TTL: val=%q err=%v", valB, errB)
	}
}

func TestReadRESPReply_BoundsValidation(t *testing.T) {
	t.Run("nil_bulk_string", func(t *testing.T) {
		val, err := readRESPReply(bufio.NewReader(strings.NewReader("$-1\r\n")))
		if !errors.Is(err, ErrKeyNotFound) || val != "" {
			t.Fatalf("expected ErrKeyNotFound for $-1, got val=%q err=%v", val, err)
		}
	})

	t.Run("negative_bulk_length_no_panic", func(t *testing.T) {
		for _, raw := range []string{"$-2\r\n", "$-999\r\n"} {
			if _, err := readRESPReply(bufio.NewReader(strings.NewReader(raw))); err == nil {
				t.Fatalf("expected error for malformed bulk reply %q, got nil", raw)
			}
		}
	})

	t.Run("oversized_bulk_length_no_oom", func(t *testing.T) {
		raw := fmt.Sprintf("$%d\r\n", maxRESPBulkBytes+1)
		if _, err := readRESPReply(bufio.NewReader(strings.NewReader(raw))); err == nil {
			t.Fatalf("expected error for oversized bulk reply %q, got nil", raw)
		}
	})

	t.Run("valid_bulk_string", func(t *testing.T) {
		val, err := readRESPReply(bufio.NewReader(strings.NewReader("$2\r\nok\r\n")))
		if err != nil || val != "ok" {
			t.Fatalf("expected 'ok' with nil err, got val=%q err=%v", val, err)
		}
	})
}

func BenchmarkAESGCMSealOpen(b *testing.B) {
	b.Setenv("BENCH_AES_KEY", "jaguargate-benchmark-aes-256-gcm-secret-key")
	store, err := NewHybridStore(config.StateStoreConfig{
		Driver:       "memory",
		AESGCMKeyEnv: "BENCH_AES_KEY",
	})
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			enc, _ := store.Encrypt("123.456.789-01")
			_, _ = store.Decrypt(enc)
		}
	})
}
