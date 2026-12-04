package guards

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/andrewbraga1/jaguargate/internal/config"
)

var customRegexCache sync.Map

func getOrCompileRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := customRegexCache.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	customRegexCache.Store(pattern, re)
	return re, nil
}

func resolvePattern(override string, fallback *regexp.Regexp) *regexp.Regexp {
	trimmed := strings.TrimSpace(override)
	if trimmed == "" {
		return fallback
	}
	re, err := getOrCompileRegex(trimmed)
	if err != nil {
		return fallback
	}
	return re
}

func sanitizeLabel(name string) string {
	name = strings.ToUpper(strings.TrimSpace(name))
	if name == "" {
		return "CUSTOM"
	}
	var b strings.Builder
	for _, r := range name {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "CUSTOM"
	}
	return b.String()
}

const (
	maxVaultEntries = 16384
	defaultVaultTTL = 5 * time.Minute
)

// ExternalKV allows PIIVault to replicate masked tokens into the Stage 4 Hybrid L1/L2 State Store.
type ExternalKV interface {
	Set(key, value string, ttl time.Duration) (string, error)
	Get(key string) (string, string, error)
}

type vaultEntry struct {
	sessionID     string
	originalValue string
	entityType    string
	isSecret      bool
	expiresAt     time.Time
}

// vaultEnvelope is the structured payload persisted in the L2 ExternalKV (Redis)
// so that secret classification, entity metadata, and absolute expiration survive restarts and failovers.
type vaultEnvelope struct {
	SessionID         string `json:"s"`
	OriginalValue     string `json:"v"`
	IsSecret          bool   `json:"sec"`
	EntityType        string `json:"t,omitempty"`
	ExpiresAtUnixNano int64  `json:"exp,omitempty"`
}

// PIIVault provides a concurrency-safe, reversible masking store with optional L2 Redis backing.
type PIIVault struct {
	mu       sync.RWMutex
	entries  map[string]vaultEntry
	extStore ExternalKV
	nowFunc  func() time.Time
}

// NewPIIVault creates an initialized local PII masking vault.
func NewPIIVault() *PIIVault {
	return &PIIVault{
		entries: make(map[string]vaultEntry, 256),
		nowFunc: time.Now,
	}
}

// SetClock injects a custom clock function for deterministic TTL boundary testing.
func (v *PIIVault) SetClock(fn func() time.Time) {
	v.mu.Lock()
	if fn == nil {
		v.nowFunc = time.Now
	} else {
		v.nowFunc = fn
	}
	v.mu.Unlock()
}

func (v *PIIVault) now() time.Time {
	v.mu.RLock()
	fn := v.nowFunc
	v.mu.RUnlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

// SetExternalStore attaches an optional Stage 4 HybridStore (L1/L2 Redis with AES-GCM).
func (v *PIIVault) SetExternalStore(store ExternalKV) {
	v.mu.Lock()
	v.extStore = store
	v.mu.Unlock()
}

// MaskText replaces configured PII and secret entities with reversible tokens under the default session scope.
func (v *PIIVault) MaskText(input string, cfg config.PIIVaultConfig, redactOnly bool) (string, []string, int) {
	return v.MaskTextWithSession("default_session", input, cfg, redactOnly)
}

// MaskTextWithSession replaces configured PII and secret entities with 128-bit session-bound tokens.
func (v *PIIVault) MaskTextWithSession(sessionID, input string, cfg config.PIIVaultConfig, redactOnly bool) (string, []string, int) {
	out, codes, count, _ := v.MaskTextWithSessionChecked(sessionID, input, cfg, redactOnly)
	return out, codes, count
}

// MaskTextWithSessionChecked replaces configured PII and secret entities with 128-bit session-bound tokens,
// returning a non-nil error if mandatory L2 external state persistence fails (fail_open_to_local_memory=false).
func (v *PIIVault) MaskTextWithSessionChecked(sessionID, input string, cfg config.PIIVaultConfig, redactOnly bool) (string, []string, int, error) {
	if !cfg.Enabled || input == "" {
		return input, nil, 0, nil
	}
	if sessionID == "" {
		sessionID = "default_session"
	}

	ttl := time.Duration(cfg.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = defaultVaultTTL
	}

	out := input
	maskedCount := 0
	hasPII := false
	hasSecret := false
	var extraCodes []string
	var persistErr error
	localIssued := make(map[string]struct{})
	isIssued := func(tok string) bool {
		if _, ok := localIssued[tok]; ok {
			return true
		}
		return v.HasIssuedToken(sessionID, tok)
	}

	replaceEntity := func(re *regexp.Regexp, label string, isSecret bool, validator func(string) bool) {
		out = replaceOutsideVaultTokens(out, re, isIssued, func(match string) string {
			if validator != nil && !validator(match) {
				return match
			}
			maskedCount++
			if isSecret {
				hasSecret = true
			} else {
				hasPII = true
			}
			if redactOnly {
				return match
			}
			token, warnCode, err := v.storeValue(sessionID, label, match, isSecret, ttl)
			extraCodes = config.AppendUniqueCode(extraCodes, warnCode)
			if err != nil {
				if persistErr == nil {
					persistErr = err
				}
				extraCodes = config.AppendUniqueCode(extraCodes, config.CodeEXTStateDegraded)
				return config.PlaceholderVaultUnavailable
			}
			if token != "" {
				localIssued[token] = struct{}{}
			}
			return token
		})
	}

	// Evaluate declarative built-in detector catalog in priority order (Secrets -> Numeric/Text PII)
	for _, spec := range builtinEntityDetectors {
		if !spec.Enabled(cfg.Entities) {
			continue
		}
		overrideStr := strings.TrimSpace(spec.Override(cfg.PatternOverrides))
		if spec.SkipOnOverride && overrideStr != "" {
			continue
		}
		re := resolvePattern(overrideStr, spec.DefaultRegex)
		var validator func(string) bool
		if overrideStr == "" {
			validator = spec.Validator
		}
		replaceEntity(re, spec.Label, spec.IsSecret, validator)
	}

	for _, cp := range cfg.CustomPatterns {
		if !cp.IsEnabled() || strings.TrimSpace(cp.Regex) == "" {
			continue
		}
		re, err := getOrCompileRegex(cp.Regex)
		if err != nil {
			continue
		}
		label := sanitizeLabel(cp.Name)
		replaceEntity(re, label, cp.IsSecret, nil)
	}

	var codes []string
	if hasPII {
		codes = append(codes, config.CodePIIMasked)
	}
	if hasSecret {
		codes = append(codes, config.CodePIISensitiveWithheld)
	}
	codes = append(codes, extraCodes...)

	return out, codes, maskedCount, persistErr
}

// RestoreText replaces any active non-secret PII tokens in the model output belonging to the default session.
// Secrets (isSecret=true) are NOT restored by default.
func (v *PIIVault) RestoreText(output string) string {
	return v.RestoreTextWithOptions("default_session", output, false)
}

// RestoreTextWithSession replaces active non-secret PII tokens in the model output ONLY if they belong to the given sessionID.
// Secrets (isSecret=true) are NOT restored by default.
func (v *PIIVault) RestoreTextWithSession(sessionID, output string) string {
	return v.RestoreTextWithOptions(sessionID, output, false)
}

// RestoreTextWithOptions replaces active tokens belonging to sessionID, respecting the restoreSecrets policy.
// When restoreSecrets is false (the secure default), entries marked isSecret=true remain masked even if echoed by the LLM.
func (v *PIIVault) RestoreTextWithOptions(sessionID, output string, restoreSecrets bool) string {
	return v.restoreInternal(sessionID, output, restoreSecrets, false)
}

// RestoreTextJSONSafeWithOptions restores active tokens inside a raw JSON string stream (e.g. SSE tool arguments),
// JSON-escaping only the substituted PII value so surrounding JSON structure remains valid.
func (v *PIIVault) RestoreTextJSONSafeWithOptions(sessionID, output string, restoreSecrets bool) string {
	return v.restoreInternal(sessionID, output, restoreSecrets, true)
}

func (v *PIIVault) restoreInternal(sessionID, output string, restoreSecrets, jsonEscapeVal bool) string {
	if output == "" {
		return ""
	}
	if sessionID == "" {
		sessionID = "default_session"
	}
	formatVal := func(val string) string {
		if !jsonEscapeVal {
			return val
		}
		if b, err := json.Marshal(val); err == nil && len(b) >= 2 {
			return string(b[1 : len(b)-1])
		}
		return val
	}
	now := v.now()
	return reVaultToken.ReplaceAllStringFunc(output, func(token string) string {
		v.mu.RLock()
		entry, exists := v.entries[token]
		ext := v.extStore
		v.mu.RUnlock()

		if exists {
			if !now.Before(entry.expiresAt) {
				return token
			}
			if entry.sessionID != sessionID {
				return token
			}
			if entry.isSecret && !restoreSecrets {
				return token
			}
			return formatVal(entry.originalValue)
		}

		if ext != nil {
			if val, _, err := ext.Get(token); err == nil && val != "" {
				if env, ok := decodeVaultEnvelope(token, val); ok {
					if env.ExpiresAtUnixNano > 0 && !now.Before(time.Unix(0, env.ExpiresAtUnixNano)) {
						return token
					}
					if env.SessionID != sessionID {
						return token
					}
					if env.IsSecret && !restoreSecrets {
						return token
					}
					return formatVal(env.OriginalValue)
				}
			}
		}
		return token
	})
}

// HasIssuedToken reports whether token is an unexpired placeholder genuinely issued by this vault
// for sessionID (checking L1 memory and, when configured, L2 external state).
func (v *PIIVault) HasIssuedToken(sessionID, token string) bool {
	if v == nil || token == "" {
		return false
	}
	if sessionID == "" {
		sessionID = "default_session"
	}
	now := v.now()
	v.mu.RLock()
	entry, exists := v.entries[token]
	ext := v.extStore
	v.mu.RUnlock()

	if exists {
		return now.Before(entry.expiresAt) && entry.sessionID == sessionID
	}
	if ext != nil {
		if val, _, err := ext.Get(token); err == nil && val != "" {
			if env, ok := decodeVaultEnvelope(token, val); ok {
				if env.ExpiresAtUnixNano > 0 && !now.Before(time.Unix(0, env.ExpiresAtUnixNano)) {
					return false
				}
				return env.SessionID == sessionID
			}
		}
	}
	return false
}

func (v *PIIVault) storeValue(sessionID, label, rawValue string, isSecret bool, ttl time.Duration) (string, string, error) {
	now := v.now()
	expiresAt := now.Add(ttl)

	v.mu.RLock()
	ext := v.extStore
	var token string
	for range 8 {
		var randBytes [16]byte
		_, _ = rand.Read(randBytes[:])
		candidate := fmt.Sprintf("\x3cJG_PII_%s_%s\x3e", label, hex.EncodeToString(randBytes[:]))
		if _, collision := v.entries[candidate]; !collision {
			token = candidate
			break
		}
	}
	v.mu.RUnlock()

	warnCode := ""
	if ext != nil {
		env := vaultEnvelope{
			SessionID:         sessionID,
			OriginalValue:     rawValue,
			IsSecret:          isSecret,
			EntityType:        label,
			ExpiresAtUnixNano: expiresAt.UnixNano(),
		}
		envBytes, err := json.Marshal(env)
		if err != nil {
			return "", config.CodeEXTStateDegraded, err
		}
		var storeErr error
		warnCode, storeErr = ext.Set(token, string(envBytes), ttl)
		if storeErr != nil {
			// Mandatory L2 persistence failed (fail_open_to_local_memory=false):
			// do NOT retain local-only vault state; propagate failure to caller.
			return "", warnCode, storeErr
		}
	}

	v.mu.Lock()
	if len(v.entries) >= 4096 {
		for k, e := range v.entries {
			if !now.Before(e.expiresAt) {
				delete(v.entries, k)
			}
		}
		if len(v.entries) >= maxVaultEntries {
			var oldestKey string
			var oldestTime time.Time
			for k, e := range v.entries {
				if oldestKey == "" || e.expiresAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.expiresAt
				}
			}
			if oldestKey != "" {
				delete(v.entries, oldestKey)
			}
		}
	}

	v.entries[token] = vaultEntry{
		sessionID:     sessionID,
		originalValue: rawValue,
		entityType:    label,
		isSecret:      isSecret,
		expiresAt:     expiresAt,
	}
	v.mu.Unlock()

	return token, warnCode, nil
}

func decodeVaultEnvelope(token, stored string) (vaultEnvelope, bool) {
	if strings.HasPrefix(stored, "{") {
		var env vaultEnvelope
		if err := json.Unmarshal([]byte(stored), &env); err == nil && env.SessionID != "" {
			return env, true
		}
	}
	// Legacy fallback ("sessionID\x00rawValue") lacks reliable IsSecret metadata:
	// fail-closed (IsSecret=true) for ALL legacy records so unclassified or custom secret
	// tokens persisted before upgrade are never restored by default.
	ownerSess, rawVal, ok := splitSessionBoundValue(stored)
	if !ok {
		return vaultEnvelope{}, false
	}
	_ = token
	return vaultEnvelope{
		SessionID:     ownerSess,
		OriginalValue: rawVal,
		IsSecret:      true,
	}, true
}

func splitSessionBoundValue(stored string) (string, string, bool) {
	for i := 0; i < len(stored); i++ {
		if stored[i] == 0 {
			return stored[:i], stored[i+1:], true
		}
	}
	return "default_session", stored, true
}

// isValidCPFMod11 validates an 11-digit Brazilian CPF using the official Modulo 11 checksum algorithm.
func isValidCPFMod11(raw string) bool {
	if len(raw) != 11 {
		return false
	}
	allEqual := true
	for i := 0; i < 11; i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
		if raw[i] != raw[0] {
			allEqual = false
		}
	}
	if allEqual {
		return false
	}

	sum1 := 0
	for i := 0; i < 9; i++ {
		sum1 += int(raw[i]-'0') * (10 - i)
	}
	d1 := (sum1 * 10) % 11
	if d1 == 10 {
		d1 = 0
	}
	if d1 != int(raw[9]-'0') {
		return false
	}

	sum2 := 0
	for i := 0; i < 10; i++ {
		sum2 += int(raw[i]-'0') * (11 - i)
	}
	d2 := (sum2 * 10) % 11
	if d2 == 10 {
		d2 = 0
	}
	return d2 == int(raw[10]-'0')
}

// isValidLuhn validates a 13-to-19 digit payment card number using the Luhn checksum algorithm.
func isValidLuhn(raw string) bool {
	var digits [19]int
	n := 0
	allZero := true
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == ' ' || ch == '-' {
			continue
		}
		if ch < '0' || ch > '9' {
			return false
		}
		if n >= 19 {
			return false
		}
		d := int(ch - '0')
		if d != 0 {
			allZero = false
		}
		digits[n] = d
		n++
	}
	if n < 13 || n > 19 || allZero {
		return false
	}

	sum := 0
	double := false
	for i := n - 1; i >= 0; i-- {
		d := digits[i]
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// RedactSecretsInText performs active output DLP scanning for spontaneous/unmapped secrets
// emitted by the LLM (AWS keys, API secrets, JWTs, private key headers, and custom is_secret patterns).
func RedactSecretsInText(text string, cfg config.PIIVaultConfig, replacement string) (string, bool) {
	return RedactSecretsInTextWithVault("", text, cfg, replacement, nil)
}

// RedactSecretsInTextWithVault performs active output DLP scanning while preserving only genuine
// unexpired tokens issued by vault for sessionID; forged placeholder-like strings are scanned normally.
func RedactSecretsInTextWithVault(sessionID, text string, cfg config.PIIVaultConfig, replacement string, vault *PIIVault) (string, bool) {
	if !cfg.Enabled || text == "" {
		return text, false
	}

	out := text
	found := false
	var isIssued func(string) bool
	if vault != nil {
		isIssued = func(tok string) bool {
			return vault.HasIssuedToken(sessionID, tok)
		}
	}

	apply := func(re *regexp.Regexp) {
		if re == nil {
			return
		}
		out = replaceOutsideVaultTokens(out, re, isIssued, func(match string) string {
			found = true
			if replacement != "" {
				return replacement
			}
			return match
		})
	}

	// Apply all active secret detectors from the unified declarative catalog
	for _, spec := range builtinEntityDetectors {
		if !spec.IsSecret || !spec.Enabled(cfg.Entities) {
			continue
		}
		apply(resolvePattern(spec.Override(cfg.PatternOverrides), spec.DefaultRegex))
	}

	for _, cp := range cfg.CustomPatterns {
		if !cp.IsEnabled() || !cp.IsSecret || strings.TrimSpace(cp.Regex) == "" {
			continue
		}
		if re, err := getOrCompileRegex(cp.Regex); err == nil {
			apply(re)
		}
	}

	return out, found
}

// replaceOutsideVaultTokens executes re.ReplaceAllStringFunc on s while preserving only
// substrings matching <JG_PII_...> that are verified by isIssuedToken as genuinely issued
// by the vault. Unverified/forged placeholder-like substrings are inspected normally.
func replaceOutsideVaultTokens(s string, re *regexp.Regexp, isIssuedToken func(string) bool, fn func(string) string) string {
	if re == nil || s == "" || isIssuedToken == nil {
		if re == nil || s == "" {
			return s
		}
		return re.ReplaceAllStringFunc(s, fn)
	}
	if !strings.Contains(s, "\x3cJG_PII_") {
		return re.ReplaceAllStringFunc(s, fn)
	}
	rawSpans := reVaultToken.FindAllStringIndex(s, -1)
	if len(rawSpans) == 0 {
		return re.ReplaceAllStringFunc(s, fn)
	}
	tokSpans := make([][]int, 0, len(rawSpans))
	for _, sp := range rawSpans {
		if isIssuedToken(s[sp[0]:sp[1]]) {
			tokSpans = append(tokSpans, sp)
		}
	}
	if len(tokSpans) == 0 {
		return re.ReplaceAllStringFunc(s, fn)
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, sp := range tokSpans {
		if sp[0] > last {
			b.WriteString(re.ReplaceAllStringFunc(s[last:sp[0]], fn))
		}
		b.WriteString(s[sp[0]:sp[1]])
		last = sp[1]
	}
	if last < len(s) {
		b.WriteString(re.ReplaceAllStringFunc(s[last:], fn))
	}
	return b.String()
}

// PEMStreamState maintains stateful PEM block suppression across arbitrarily many SSE/NDJSON chunks,
// including split "-----END ... PRIVATE KEY-----" footers and unclosed EOF streams.
type PEMStreamState struct {
	Active bool
	Tail   string
}

// StripStreamingPEM enforces stateful PEM private-key suppression across arbitrarily many
// streaming SSE/NDJSON chunks (independent of sliding window size, including unclosed EOF keys).
// When inJSONString is true, an unescaped '"' closes the JSON string field without swallowing
// the surrounding JSON delimiter structure.
func StripStreamingPEM(text string, state *PEMStreamState, replacement string, inJSONString bool) (string, bool) {
	if state == nil || (text == "" && state.Tail == "") {
		return text, false
	}

	var b strings.Builder
	rem := state.Tail + text
	state.Tail = ""
	triggered := false

	for len(rem) > 0 {
		if state.Active {
			triggered = true
			endLoc := reVaultPrivateKeyEnd.FindStringIndex(rem)
			if inJSONString {
				quoteIdx := findUnescapedJSONQuote(rem)
				if quoteIdx != -1 && (endLoc == nil || quoteIdx < endLoc[1]) {
					state.Active = false
					rem = rem[quoteIdx:]
					continue
				}
			}
			if endLoc == nil {
				if replacement == "" {
					b.WriteString(rem)
				} else {
					state.Tail = extractPotentialPEMFooterSuffix(rem)
				}
				rem = ""
				break
			}
			if replacement == "" {
				b.WriteString(rem[:endLoc[1]])
			}
			state.Active = false
			rem = rem[endLoc[1]:]
			continue
		}

		beginLoc := reVaultPrivateKeyBegin.FindStringIndex(rem)
		if beginLoc == nil {
			b.WriteString(rem)
			break
		}

		triggered = true
		b.WriteString(rem[:beginLoc[0]])
		if replacement == "" {
			b.WriteString(rem[beginLoc[0]:beginLoc[1]])
		} else {
			b.WriteString(replacement)
		}
		state.Active = true
		rem = rem[beginLoc[1]:]
	}

	return b.String(), triggered
}

func extractPotentialPEMFooterSuffix(s string) string {
	// Keep at most the last 48 bytes after any line break if they begin a partial "-" / "-----END..." footer
	start := 0
	if len(s) > 48 {
		start = len(s) - 48
	}
	tail := s[start:]
	if lastNL := strings.LastIndexAny(tail, "\r\n\""); lastNL != -1 {
		tail = tail[lastNL+1:]
	}
	if idx := strings.IndexByte(tail, '-'); idx != -1 {
		return tail[idx:]
	}
	return ""
}

func findUnescapedJSONQuote(s string) int {
	escaped := false
	for i := 0; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}
