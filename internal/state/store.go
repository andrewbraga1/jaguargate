package state

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andrewbraga1/jaguargate/internal/config"
)

const (
	maxL1Entries    = 16384
	defaultStoreTTL = 5 * time.Minute
	maxL1CacheTTL   = 60 * time.Second
	redisIOTimeout  = 25 * time.Millisecond
	maxRESPBulkBytes = 16 * 1024 * 1024 // 16 MiB cap prevents OOM/panic on malformed RESP bulk lengths
)

var (
	ErrKeyNotFound      = errors.New("key not found or expired")
	ErrRedisUnavailable = errors.New("redis state store unreachable")
	ErrDecryptionFailed = errors.New("state store AES-256-GCM decryption failed")
)

type memItem struct {
	val       string
	expiresAt time.Time
}

// HybridStore provides an L1 in-memory store backed by an optional L2 Redis/Valkey server
// using AES-256-GCM encryption and explicit Fail-Open / Fail-Closed semantics (JG-EXT-602).
type HybridStore struct {
	mu        sync.RWMutex
	l1        map[string]memItem
	driver    string
	redisAddr string
	redisUser string
	redisPass string
	redisTLS  bool
	failOpen  bool
	aead      cipher.AEAD
	nowFunc   func() time.Time
}

// NewHybridStore initializes the L1/L2 state store from configuration.
func NewHybridStore(cfg config.StateStoreConfig) (*HybridStore, error) {
	drv := strings.ToLower(strings.TrimSpace(cfg.Driver))
	switch drv {
	case "":
		drv = "memory"
	case "valkey":
		drv = "redis"
	}

	s := &HybridStore{
		l1:       make(map[string]memItem, 512),
		driver:   drv,
		failOpen: cfg.FailOpenToLocalMemory,
		nowFunc:  time.Now,
	}

	// Initialize AES-256-GCM cipher if key environment variable is set or driver is redis
	rawKey := ""
	if cfg.AESGCMKeyEnv != "" {
		rawKey = os.Getenv(cfg.AESGCMKeyEnv)
	}
	if s.driver == "redis" && rawKey == "" {
		return nil, fmt.Errorf("redis state store requires non-empty shared encryption key via environment variable %q", cfg.AESGCMKeyEnv)
	}
	if rawKey != "" {
		aead, err := newAES256GCM(rawKey)
		if err != nil {
			return nil, err
		}
		s.aead = aead
	}

	if s.driver == "redis" && cfg.RedisURL != "" {
		addr, user, pass, useTLS := parseRedisURL(cfg.RedisURL)
		s.redisAddr = addr
		s.redisUser = user
		s.redisPass = pass
		s.redisTLS = useTLS
	}

	return s, nil
}

// SetClock injects a custom clock function for deterministic TTL boundary testing.
func (s *HybridStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	if fn == nil {
		s.nowFunc = time.Now
	} else {
		s.nowFunc = fn
	}
	s.mu.Unlock()
}

func (s *HybridStore) now() time.Time {
	s.mu.RLock()
	fn := s.nowFunc
	s.mu.RUnlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

// Set stores a key-value pair with TTL.
// When driver=="redis" and fail_open_to_local_memory==false, L2 persistence MUST succeed before
// writing to L1; on L2 failure, L1 is left untouched and ErrRedisUnavailable / network error is returned.
func (s *HybridStore) Set(key, value string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = defaultStoreTTL
	}

	storedVal := value
	if s.aead != nil {
		enc, err := s.Encrypt(value)
		if err != nil {
			return "", err
		}
		storedVal = enc
	}

	if s.driver == "redis" {
		if s.redisAddr == "" {
			if s.failOpen {
				s.setL1(key, storedVal, ttl)
				return config.CodeEXTStateDegraded, nil
			}
			return config.CodeEXTStateDegraded, ErrRedisUnavailable
		}
		if err := s.redisPSetEx(key, storedVal, ttl); err != nil {
			if s.failOpen {
				s.setL1(key, storedVal, ttl)
				return config.CodeEXTStateDegraded, nil
			}
			return config.CodeEXTStateDegraded, err
		}
		s.setL1(key, storedVal, ttl)
		return "", nil
	}

	s.setL1(key, storedVal, ttl)
	return "", nil
}

// Get retrieves and decrypts a key. Checks L1 first, then L2 Redis if configured.
// L1 cache population on L2 hits is strictly bounded by the remaining Redis PTTL so L1 never extends TTL.
func (s *HybridStore) Get(key string) (string, string, error) {
	if raw, ok := s.getL1(key); ok {
		if s.aead != nil {
			dec, err := s.Decrypt(raw)
			if err != nil {
				return "", "", fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
			}
			return dec, "", nil
		}
		return raw, "", nil
	}

	if s.driver == "redis" {
		if s.redisAddr == "" {
			if s.failOpen {
				return "", config.CodeEXTStateDegraded, ErrKeyNotFound
			}
			return "", config.CodeEXTStateDegraded, ErrRedisUnavailable
		}
		raw, remTTL, hasRemTTL, err := s.redisGetWithTTL(key)
		if err != nil {
			if errors.Is(err, ErrKeyNotFound) {
				return "", "", ErrKeyNotFound
			}
			if s.failOpen {
				return "", config.CodeEXTStateDegraded, ErrKeyNotFound
			}
			return "", config.CodeEXTStateDegraded, err
		}

		// If Redis reports the key expired between GET and PTTL (<= 0), do not return or cache it
		if hasRemTTL && remTTL <= 0 {
			return "", "", ErrKeyNotFound
		}

		dec := raw
		if s.aead != nil {
			decrypted, decErr := s.Decrypt(raw)
			if decErr != nil {
				return "", "", fmt.Errorf("%w: %v", ErrDecryptionFailed, decErr)
			}
			dec = decrypted
		}

		l1TTL := maxL1CacheTTL
		if hasRemTTL && remTTL < l1TTL {
			l1TTL = remTTL
		}
		if l1TTL > 0 {
			s.setL1(key, raw, l1TTL)
		}
		return dec, "", nil
	}

	return "", "", ErrKeyNotFound
}

// Encrypt seals plaintext using AES-256-GCM with a random 12-byte nonce and returns Base64.
func (s *HybridStore) Encrypt(plaintext string) (string, error) {
	if s.aead == nil {
		return plaintext, nil
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := s.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens Base64 ciphertext sealed with AES-256-GCM.
func (s *HybridStore) Decrypt(encoded string) (string, error) {
	if s.aead == nil {
		return encoded, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	nonceSize := s.aead.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("ciphertext too short")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := s.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *HybridStore) setL1(key, val string, ttl time.Duration) {
	now := s.now()
	s.mu.Lock()
	if len(s.l1) >= 8192 {
		for k, v := range s.l1 {
			if !now.Before(v.expiresAt) {
				delete(s.l1, k)
			}
		}
		if len(s.l1) >= maxL1Entries {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range s.l1 {
				if oldestKey == "" || v.expiresAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.expiresAt
				}
			}
			if oldestKey != "" {
				delete(s.l1, oldestKey)
			}
		}
	}
	s.l1[key] = memItem{
		val:       val,
		expiresAt: now.Add(ttl),
	}
	s.mu.Unlock()
}

func (s *HybridStore) getL1(key string) (string, bool) {
	now := s.now()
	s.mu.RLock()
	item, ok := s.l1[key]
	s.mu.RUnlock()
	if !ok || !now.Before(item.expiresAt) {
		return "", false
	}
	return item.val, true
}

func newAES256GCM(secret string) (cipher.AEAD, error) {
	// Derive deterministic 32-byte (256-bit) key via SHA-256 so any user secret length is valid
	keyHash := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(keyHash[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func parseRedisURL(rawURL string) (string, string, string, bool) {
	if !strings.Contains(rawURL, "://") {
		return rawURL, "", "", false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL, "", "", false
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":6379"
	}
	useTLS := strings.EqualFold(u.Scheme, "rediss")
	return host, user, pass, useTLS
}

func (s *HybridStore) dialRedis() (net.Conn, error) {
	dialer := &net.Dialer{Timeout: redisIOTimeout}
	if s.redisTLS {
		return tls.DialWithDialer(dialer, "tcp", s.redisAddr, &tls.Config{
			MinVersion: tls.VersionTLS12,
		})
	}
	return dialer.Dial("tcp", s.redisAddr)
}

func (s *HybridStore) authRedisIfNeeded(conn net.Conn, reader *bufio.Reader) error {
	if s.redisPass == "" {
		return nil
	}
	var authErr error
	if s.redisUser != "" {
		authErr = writeRESPCommand(conn, "AUTH", s.redisUser, s.redisPass)
	} else {
		authErr = writeRESPCommand(conn, "AUTH", s.redisPass)
	}
	if authErr != nil {
		return authErr
	}
	_, err := readRESPReply(reader)
	return err
}

// Zero-dependency Redis Serialization Protocol (RESP) client with 25ms strict timeout and millisecond PSETEX.
func (s *HybridStore) redisPSetEx(key, val string, ttl time.Duration) error {
	ttlMs := ttl.Milliseconds()
	if ttlMs <= 0 {
		ttlMs = 60000
	}
	conn, err := s.dialRedis()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(redisIOTimeout))

	reader := bufio.NewReader(conn)
	if err := s.authRedisIfNeeded(conn, reader); err != nil {
		return err
	}

	if err := writeRESPCommand(conn, "PSETEX", key, strconv.FormatInt(ttlMs, 10), val); err != nil {
		return err
	}
	_, err = readRESPReply(reader)
	return err
}

// redisGetWithTTL pipelines GET and PTTL on a single connection so L1 caching never outlives L2 TTL.
func (s *HybridStore) redisGetWithTTL(key string) (string, time.Duration, bool, error) {
	conn, err := s.dialRedis()
	if err != nil {
		return "", 0, false, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(redisIOTimeout))

	reader := bufio.NewReader(conn)
	if err := s.authRedisIfNeeded(conn, reader); err != nil {
		return "", 0, false, err
	}

	if err := writeRESPCommand(conn, "GET", key); err != nil {
		return "", 0, false, err
	}
	if err := writeRESPCommand(conn, "PTTL", key); err != nil {
		return "", 0, false, err
	}

	raw, getErr := readRESPReply(reader)
	pttlStr, pttlErr := readRESPReply(reader)
	if getErr != nil {
		return "", 0, false, getErr
	}
	if pttlErr != nil {
		return raw, 0, false, pttlErr
	}

	pttlMs, parseErr := strconv.ParseInt(strings.TrimSpace(pttlStr), 10, 64)
	if parseErr != nil {
		return raw, 0, false, parseErr
	}
	if pttlMs == -2 {
		// Key expired immediately after GET
		return "", 0, true, ErrKeyNotFound
	}
	if pttlMs == -1 {
		// Key exists in Redis without an associated TTL
		return raw, 0, false, nil
	}
	return raw, time.Duration(pttlMs) * time.Millisecond, true, nil
}

func writeRESPCommand(w io.Writer, args ...string) error {
	var b strings.Builder
	b.WriteString("*")
	b.WriteString(strconv.Itoa(len(args)))
	b.WriteString("\r\n")
	for _, arg := range args {
		b.WriteString("$")
		b.WriteString(strconv.Itoa(len(arg)))
		b.WriteString("\r\n")
		b.WriteString(arg)
		b.WriteString("\r\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func readRESPReply(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(line) == 0 {
		return "", errors.New("empty RESP reply")
	}

	switch line[0] {
	case '+': // Simple string (+OK)
		return line[1:], nil
	case '-': // Error (-ERR ...)
		return "", fmt.Errorf("redis error: %s", line[1:])
	case ':': // Integer reply (:1500)
		return line[1:], nil
	case '$': // Bulk string ($len\r\npayload\r\n)
		length, err := strconv.Atoi(line[1:])
		if err != nil {
			return "", err
		}
		if length == -1 {
			return "", ErrKeyNotFound
		}
		if length < 0 || length > maxRESPBulkBytes {
			return "", fmt.Errorf("invalid RESP bulk length: %d", length)
		}
		buf := make([]byte, length+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf[:length]), nil
	default:
		return line[1:], nil
	}
}
