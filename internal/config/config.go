package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Config represents the complete JaguarGate v1.0 contract.
type Config struct {
	Core       CoreConfig       `yaml:"core" json:"core"`
	Network    NetworkConfig    `yaml:"network" json:"network"`
	Whitelist  WhitelistConfig  `yaml:"whitelist" json:"whitelist"`
	Guards     GuardsConfig     `yaml:"guards" json:"guards"`
	Extensions ExtensionsConfig `yaml:"extensions" json:"extensions"`
	Telemetry  TelemetryConfig  `yaml:"telemetry" json:"telemetry"`
}

type CoreConfig struct {
	Version  string `yaml:"version" json:"version"`
	Mode     string `yaml:"mode" json:"mode"`
	Preset   string `yaml:"preset" json:"preset"`
	Language string `yaml:"language" json:"language"`
}

type NetworkConfig struct {
	Ingress IngressConfig `yaml:"ingress" json:"ingress"`
	Egress  EgressConfig  `yaml:"egress" json:"egress"`
	MCP     MCPConfig     `yaml:"mcp" json:"mcp"`
}

type IngressConfig struct {
	HTTP       HTTPIngressConfig `yaml:"http" json:"http"`
	UnixSocket UnixSocketConfig  `yaml:"unix_socket" json:"unix_socket"`
	GRPC       GRPCIngressConfig `yaml:"grpc" json:"grpc"`
}

type HTTPIngressConfig struct {
	Enabled        bool   `yaml:"enabled" json:"enabled"`
	ListenAddr     string `yaml:"listen_addr" json:"listen_addr"`
	ReadTimeoutMs  int    `yaml:"read_timeout_ms" json:"read_timeout_ms"`
	WriteTimeoutMs int    `yaml:"write_timeout_ms" json:"write_timeout_ms"`
	MaxPayloadMB   int64  `yaml:"max_payload_mb" json:"max_payload_mb"`
}

type UnixSocketConfig struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	SocketPath string `yaml:"socket_path" json:"socket_path"`
	SocketMode string `yaml:"socket_mode" json:"socket_mode"`
}

type GRPCIngressConfig struct {
	Enabled      bool     `yaml:"enabled" json:"enabled"`
	ListenAddr   string   `yaml:"listen_addr" json:"listen_addr"`
	AuthToken    string   `yaml:"auth_token" json:"auth_token"`
	RequireAuth  bool     `yaml:"require_auth" json:"require_auth"`
	AllowedRoles []string `yaml:"allowed_roles" json:"allowed_roles"`
}

type EgressConfig struct {
	UpstreamURL        string `yaml:"upstream_url" json:"upstream_url"`
	UpstreamUnixSocket string `yaml:"upstream_unix_socket" json:"upstream_unix_socket"`
	KeepAlivePoolSize  int    `yaml:"keep_alive_pool_size" json:"keep_alive_pool_size"`
	IdleConnTimeoutSec int    `yaml:"idle_conn_timeout_sec" json:"idle_conn_timeout_sec"`
	TLSVerify          bool   `yaml:"tls_verify" json:"tls_verify"`
}

type MCPConfig struct {
	Enabled                   bool              `yaml:"enabled" json:"enabled"`
	Transport                 string            `yaml:"transport" json:"transport"`
	ServerID                  string            `yaml:"server_id,omitempty" json:"server_id,omitempty"`
	TrustClientServerHeader   bool              `yaml:"trust_client_server_header,omitempty" json:"trust_client_server_header,omitempty"`
	Routes                    map[string]string `yaml:"routes,omitempty" json:"routes,omitempty"`
	MaxRPCBatchSize           int               `yaml:"max_rpc_batch_size" json:"max_rpc_batch_size"`
	SanitizeExternalResources bool              `yaml:"sanitize_external_resources" json:"sanitize_external_resources"`
}

type WhitelistConfig struct {
	EnforceToolWhitelist bool                 `yaml:"enforce_tool_whitelist" json:"enforce_tool_whitelist"`
	AllowedTools         []string             `yaml:"allowed_tools" json:"allowed_tools"`
	AllowedMCPServers    []string             `yaml:"allowed_mcp_servers" json:"allowed_mcp_servers"`
	AllowedDomains       []string             `yaml:"allowed_domains" json:"allowed_domains"`
	CircuitBreaker       CircuitBreakerConfig `yaml:"circuit_breaker" json:"circuit_breaker"`
}

type CircuitBreakerConfig struct {
	MaxIdenticalToolCalls int `yaml:"max_identical_tool_calls" json:"max_identical_tool_calls"`
	WindowSeconds         int `yaml:"window_seconds" json:"window_seconds"`
	MaxTokensPerSession   int `yaml:"max_tokens_per_session" json:"max_tokens_per_session"`
}

type GuardsConfig struct {
	PromptInjection PromptInjectionConfig `yaml:"prompt_injection" json:"prompt_injection"`
	Spotlighting    SpotlightingConfig    `yaml:"spotlighting" json:"spotlighting"`
	CanaryTokens    CanaryTokensConfig    `yaml:"canary_tokens" json:"canary_tokens"`
	Deobfuscation   DeobfuscationConfig   `yaml:"deobfuscation" json:"deobfuscation"`
	Multimodal      MultimodalConfig      `yaml:"multimodal" json:"multimodal"`
	PIIVault        PIIVaultConfig        `yaml:"pii_vault" json:"pii_vault"`
	OutputSanitizer OutputSanitizerConfig `yaml:"output_sanitizer" json:"output_sanitizer"`
}

type PromptInjectionConfig struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	CustomPatterns []string `yaml:"custom_patterns" json:"custom_patterns"`
}

type SpotlightingConfig struct {
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	DynamicTagPrefix string   `yaml:"dynamic_tag_prefix" json:"dynamic_tag_prefix"`
	MarkRoles        []string `yaml:"mark_roles" json:"mark_roles"`
}

type CanaryTokensConfig struct {
	Enabled                bool `yaml:"enabled" json:"enabled"`
	AutoInjectSystemPrompt bool `yaml:"auto_inject_system_prompt" json:"auto_inject_system_prompt"`
	TruncateStreamOnLeak   bool `yaml:"truncate_stream_on_leak" json:"truncate_stream_on_leak"`
}

type DeobfuscationConfig struct {
	Enabled               bool `yaml:"enabled" json:"enabled"`
	MaxDecodeDepth        int  `yaml:"max_decode_depth" json:"max_decode_depth"`
	DecodeBase64          bool `yaml:"decode_base64" json:"decode_base64"`
	DecodeHex             bool `yaml:"decode_hex" json:"decode_hex"`
	StripInvisibleUnicode bool `yaml:"strip_invisible_unicode" json:"strip_invisible_unicode"`
}

type MultimodalConfig struct {
	BypassRegexOnMedia   bool     `yaml:"bypass_regex_on_media" json:"bypass_regex_on_media"`
	StripEXIFXMPMetadata bool     `yaml:"strip_exif_xmp_metadata" json:"strip_exif_xmp_metadata"`
	VerifyMagicBytes     bool     `yaml:"verify_magic_bytes" json:"verify_magic_bytes"`
	AllowedMimeTypes     []string `yaml:"allowed_mime_types" json:"allowed_mime_types"`
}

type PIIVaultConfig struct {
	Enabled          bool                  `yaml:"enabled" json:"enabled"`
	RestoreOnOutput  bool                  `yaml:"restore_on_output" json:"restore_on_output"`
	RestoreSecrets   bool                  `yaml:"restore_secrets" json:"restore_secrets"`
	TTLSeconds       int                   `yaml:"ttl_seconds" json:"ttl_seconds"`
	Entities         PIIEntitiesConfig     `yaml:"entities" json:"entities"`
	CustomPatterns   []CustomPatternConfig `yaml:"custom_patterns" json:"custom_patterns"`
	PatternOverrides PIIPatternOverrides   `yaml:"pattern_overrides,omitempty" json:"pattern_overrides,omitempty"`
}

type CustomPatternConfig struct {
	Name     string `yaml:"name" json:"name"`
	Regex    string `yaml:"regex" json:"regex"`
	IsSecret bool   `yaml:"is_secret" json:"is_secret"`
	Enabled  *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

func (c CustomPatternConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

type PIIPatternOverrides struct {
	CPF         string `yaml:"cpf,omitempty" json:"cpf,omitempty"`
	CNPJ        string `yaml:"cnpj,omitempty" json:"cnpj,omitempty"`
	CreditCard  string `yaml:"credit_card,omitempty" json:"credit_card,omitempty"`
	Phone       string `yaml:"phone,omitempty" json:"phone,omitempty"`
	Email       string `yaml:"email,omitempty" json:"email,omitempty"`
	AWSKeys     string `yaml:"aws_keys,omitempty" json:"aws_keys,omitempty"`
	APISecrets  string `yaml:"api_secrets,omitempty" json:"api_secrets,omitempty"`
	JWTTokens   string `yaml:"jwt_tokens,omitempty" json:"jwt_tokens,omitempty"`
	PrivateKeys string `yaml:"private_keys,omitempty" json:"private_keys,omitempty"`
}

type PIIEntitiesConfig struct {
	CPF        bool `yaml:"cpf" json:"cpf"`
	CNPJ       bool `yaml:"cnpj" json:"cnpj"`
	CreditCard bool `yaml:"credit_card" json:"credit_card"`
	Phone      bool `yaml:"phone" json:"phone"`
	Email      bool `yaml:"email" json:"email"`
	AWSKeys    bool `yaml:"aws_keys" json:"aws_keys"`
	APISecrets bool `yaml:"api_secrets" json:"api_secrets"`
	JWTTokens  bool `yaml:"jwt_tokens" json:"jwt_tokens"`
}

type OutputSanitizerConfig struct {
	SlidingWindowRunes           int  `yaml:"sliding_window_runes" json:"sliding_window_runes"`
	BlockUntrustedMarkdownImages bool `yaml:"block_untrusted_markdown_images" json:"block_untrusted_markdown_images"`
	StripExecutableScripts       bool `yaml:"strip_executable_scripts" json:"strip_executable_scripts"`
}

type ExtensionsConfig struct {
	StateStore  StateStoreConfig  `yaml:"state_store" json:"state_store"`
	WasmPlugins WasmPluginsConfig `yaml:"wasm_plugins" json:"wasm_plugins"`
}

type StateStoreConfig struct {
	Driver                string `yaml:"driver" json:"driver"`
	RedisURL              string `yaml:"redis_url" json:"redis_url"`
	AESGCMKeyEnv          string `yaml:"aes_gcm_key_env" json:"aes_gcm_key_env"`
	FailOpenToLocalMemory bool   `yaml:"fail_open_to_local_memory" json:"fail_open_to_local_memory"`
}

type WasmPluginsConfig struct {
	Enabled            bool              `yaml:"enabled" json:"enabled"`
	MaxExecutionTimeMs int               `yaml:"max_execution_time_ms" json:"max_execution_time_ms"`
	Modules            []WasmModuleEntry `yaml:"modules" json:"modules"`
}

type WasmModuleEntry struct {
	Name      string `yaml:"name" json:"name"`
	Path      string `yaml:"path" json:"path"`
	OnTimeout string `yaml:"on_timeout" json:"on_timeout"`
}

type TelemetryConfig struct {
	Logging       LoggingConfig       `yaml:"logging" json:"logging"`
	WarningFlags  WarningFlagsConfig  `yaml:"warning_flags" json:"warning_flags"`
	OpenTelemetry OpenTelemetryConfig `yaml:"opentelemetry" json:"opentelemetry"`
	Webhooks      WebhooksConfig      `yaml:"webhooks" json:"webhooks"`
}

type LoggingConfig struct {
	Format               string   `yaml:"format" json:"format"`
	Level                string   `yaml:"level" json:"level"`
	ZeroTrustPrompts     bool     `yaml:"zero_trust_prompts" json:"zero_trust_prompts"`
	ZeroTrustRedaction   bool     `yaml:"zero_trust_redaction" json:"zero_trust_redaction"`
	RedactionPlaceholder string   `yaml:"redaction_placeholder" json:"redaction_placeholder"`
	CustomPatterns       []string `yaml:"custom_patterns" json:"custom_patterns"`
	SensitiveFields      []string `yaml:"sensitive_fields" json:"sensitive_fields"`
}

type WarningFlagsConfig struct {
	EmitHTTPHeaders          bool `yaml:"emit_http_headers" json:"emit_http_headers"`
	EmitSSEWarningEvent      bool `yaml:"emit_sse_warning_event" json:"emit_sse_warning_event"`
	EmitHTTPTrailersOnStream bool `yaml:"emit_http_trailers_on_stream" json:"emit_http_trailers_on_stream"`
	IncludeBodyTelemetry     bool `yaml:"include_body_telemetry" json:"include_body_telemetry"`
}

type OpenTelemetryConfig struct {
	Enabled          bool   `yaml:"enabled" json:"enabled"`
	PrometheusListen string `yaml:"prometheus_listen" json:"prometheus_listen"`
	OTLPEndpoint     string `yaml:"otlp_endpoint" json:"otlp_endpoint"`
}

type WebhooksConfig struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	URL        string   `yaml:"url" json:"url"`
	SecretHmac string   `yaml:"secret_hmac" json:"secret_hmac"`
	Events     []string `yaml:"events" json:"events"`
	Endpoints  []string `yaml:"endpoints" json:"endpoints"`
	TriggerOn  []string `yaml:"trigger_on" json:"trigger_on"`
}

// DefaultConfig returns the resilient Enterprise defaults with English ("en") as the default language.
func DefaultConfig() Config {
	return Config{
		Core: CoreConfig{
			Version:  "1.0",
			Mode:     "sanitize_and_warn",
			Preset:   "balanced",
			Language: "en",
		},
		Network: NetworkConfig{
			Ingress: IngressConfig{
				HTTP: HTTPIngressConfig{
					Enabled:        true,
					ListenAddr:     "127.0.0.1:4010",
					ReadTimeoutMs:  30000,
					WriteTimeoutMs: 120000,
					MaxPayloadMB:   10,
				},
				UnixSocket: UnixSocketConfig{
					Enabled:    false,
					SocketPath: "/tmp/jaguargate.sock",
					SocketMode: "0600",
				},
				GRPC: GRPCIngressConfig{
					Enabled:    false,
					ListenAddr: "127.0.0.1:4011",
				},
			},
			Egress: EgressConfig{
				UpstreamURL:        "http://127.0.0.1:11434",
				KeepAlivePoolSize:  128,
				IdleConnTimeoutSec: 90,
				TLSVerify:          true,
			},
			MCP: MCPConfig{
				Enabled:                   true,
				Transport:                 "http_sse",
				MaxRPCBatchSize:           20,
				SanitizeExternalResources: true,
			},
		},
		Whitelist: WhitelistConfig{
			EnforceToolWhitelist: false,
			AllowedTools:         []string{"*"},
			AllowedMCPServers:    []string{"*"},
			AllowedDomains:       []string{"*"},
			CircuitBreaker: CircuitBreakerConfig{
				MaxIdenticalToolCalls: 3,
				WindowSeconds:         120,
				MaxTokensPerSession:   32000,
			},
		},
		Guards: GuardsConfig{
			PromptInjection: PromptInjectionConfig{
				Enabled:        true,
				CustomPatterns: nil,
			},
			Spotlighting: SpotlightingConfig{
				Enabled:          true,
				DynamicTagPrefix: "jg_untrusted",
				MarkRoles:        []string{"tool", "function"},
			},
			CanaryTokens: CanaryTokensConfig{
				Enabled:                true,
				AutoInjectSystemPrompt: true,
				TruncateStreamOnLeak:   true,
			},
			Deobfuscation: DeobfuscationConfig{
				Enabled:               true,
				MaxDecodeDepth:        2,
				DecodeBase64:          true,
				DecodeHex:             true,
				StripInvisibleUnicode: true,
			},
			Multimodal: MultimodalConfig{
				BypassRegexOnMedia:   true,
				StripEXIFXMPMetadata: true,
				VerifyMagicBytes:     true,
				AllowedMimeTypes:     []string{"image/jpeg", "image/png", "image/webp", "application/pdf"},
			},
			PIIVault: PIIVaultConfig{
				Enabled:         true,
				RestoreOnOutput: true,
				RestoreSecrets:  false,
				TTLSeconds:      300,
				Entities: PIIEntitiesConfig{
					CPF:        true,
					CNPJ:       true,
					CreditCard: true,
					Phone:      true,
					Email:      false,
					AWSKeys:    true,
					APISecrets: true,
					JWTTokens:  true,
				},
				CustomPatterns: nil,
			},
			OutputSanitizer: OutputSanitizerConfig{
				SlidingWindowRunes:           64,
				BlockUntrustedMarkdownImages: true,
				StripExecutableScripts:       true,
			},
		},
		Extensions: ExtensionsConfig{
			StateStore: StateStoreConfig{
				Driver:                "memory",
				AESGCMKeyEnv:          "JAGUARGATE_AES_KEY",
				FailOpenToLocalMemory: true,
			},
			WasmPlugins: WasmPluginsConfig{
				Enabled:            false,
				MaxExecutionTimeMs: 2,
			},
		},
		Telemetry: TelemetryConfig{
			Logging: LoggingConfig{
				Format:               "json",
				Level:                "info",
				ZeroTrustPrompts:     true,
				ZeroTrustRedaction:   true,
				RedactionPlaceholder: "***[JG-REDACTED]***",
			},
			WarningFlags: WarningFlagsConfig{
				EmitHTTPHeaders:          true,
				EmitSSEWarningEvent:      true,
				EmitHTTPTrailersOnStream: true,
				IncludeBodyTelemetry:     false,
			},
			OpenTelemetry: OpenTelemetryConfig{
				Enabled:          false,
				PrometheusListen: "127.0.0.1:9091",
			},
			Webhooks: WebhooksConfig{
				Enabled:   false,
				TriggerOn: []string{"INTRUSION_ALERT"},
			},
		},
	}
}

// IsMCPServerRestricted reports whether MCP server destination authorization is active.
// Wildcard "*" permits any configured destination; any non-wildcard list (including an empty
// list produced by strict preset or explicit []) enforces fail-closed authorization.
func (c *Config) IsMCPServerRestricted() bool {
	if c == nil {
		return true
	}
	return !slices.Contains(c.Whitelist.AllowedMCPServers, "*")
}

// ApplyPreset adjusts operational mode and strictness based on core.preset.
func (c *Config) ApplyPreset() {
	validModes := []string{"shadow", "sanitize_and_warn", "hard_block"}
	hasValidOrEmptyMode := c.Core.Mode == "" || slices.Contains(validModes, c.Core.Mode)

	switch strings.ToLower(strings.TrimSpace(c.Core.Preset)) {
	case "permissive":
		if hasValidOrEmptyMode {
			c.Core.Mode = "shadow"
		}
	case "strict":
		if hasValidOrEmptyMode {
			c.Core.Mode = "hard_block"
		}
		c.Whitelist.EnforceToolWhitelist = true
		// In strict mode ("maximum armor"), wildcard "*" is removed so only explicitly declared tools/servers are permitted
		if slices.Contains(c.Whitelist.AllowedTools, "*") {
			var filtered []string
			for _, t := range c.Whitelist.AllowedTools {
				if t != "*" {
					filtered = append(filtered, t)
				}
			}
			c.Whitelist.AllowedTools = filtered
		}
		if slices.Contains(c.Whitelist.AllowedMCPServers, "*") {
			var filtered []string
			for _, s := range c.Whitelist.AllowedMCPServers {
				if s != "*" {
					filtered = append(filtered, s)
				}
			}
			c.Whitelist.AllowedMCPServers = filtered
		}
	case "balanced", "":
		if strings.TrimSpace(c.Core.Preset) == "" {
			c.Core.Preset = "balanced"
		}
		if c.Core.Mode == "" {
			c.Core.Mode = "sanitize_and_warn"
		}
	default:
		// Preserve unknown preset string so Validate() fails closed with a clear diagnostic
	}
	if strings.TrimSpace(c.Core.Language) == "" {
		c.Core.Language = "en"
	}
	if c.Telemetry.Logging.ZeroTrustRedaction && !c.Telemetry.Logging.ZeroTrustPrompts {
		c.Telemetry.Logging.ZeroTrustPrompts = true
	} else if c.Telemetry.Logging.ZeroTrustPrompts && !c.Telemetry.Logging.ZeroTrustRedaction {
		c.Telemetry.Logging.ZeroTrustRedaction = true
	}
	if c.Telemetry.Logging.RedactionPlaceholder == "" {
		c.Telemetry.Logging.RedactionPlaceholder = "***[JG-REDACTED]***"
	}
}

// Warnings returns non-fatal configuration advisories (e.g. policies that will deny all traffic of a class).
func (c *Config) Warnings() []string {
	var w []string
	if c.Network.MCP.Enabled && c.IsMCPServerRestricted() && len(c.Whitelist.AllowedMCPServers) == 0 {
		w = append(w, "whitelist.allowed_mcp_servers is empty while MCP inspection is enabled: every MCP JSON-RPC request will be denied (JG-CFG-102). "+
			"List the allowed servers, bind routes via network.mcp.routes/server_id, or set [\"*\"] to allow any configured destination.")
	}
	if c.Network.MCP.TrustClientServerHeader {
		w = append(w, "network.mcp.trust_client_server_header=true: X-MCP-Server is client-controlled; enable only behind a trusted edge that sets it.")
	}
	return w
}

// Validate verifies structural, enum, boundary, and regular-expression invariants of the configuration contract.
func (c *Config) Validate() error {
	if c.Core.Version == "" {
		c.Core.Version = "1.0"
	}

	validPresets := []string{"permissive", "balanced", "strict"}
	if !slices.Contains(validPresets, strings.ToLower(strings.TrimSpace(c.Core.Preset))) {
		return fmt.Errorf("invalid core.preset %q (must be permissive, balanced, or strict)", c.Core.Preset)
	}

	validModes := []string{"shadow", "sanitize_and_warn", "hard_block"}
	if !slices.Contains(validModes, c.Core.Mode) {
		return fmt.Errorf("invalid core.mode %q (must be shadow, sanitize_and_warn, or hard_block)", c.Core.Mode)
	}

	langLower := strings.ToLower(strings.TrimSpace(c.Core.Language))
	if !slices.Contains([]string{"en", "pt-br", "pt"}, langLower) {
		return fmt.Errorf("invalid core.language %q (must be en or pt-BR)", c.Core.Language)
	}

	if c.Network.Ingress.HTTP.ReadTimeoutMs < 0 || c.Network.Ingress.HTTP.WriteTimeoutMs < 0 {
		return errors.New("network.ingress.http timeouts must be non-negative")
	}
	if c.Network.Ingress.HTTP.MaxPayloadMB < 0 || c.Network.Ingress.HTTP.MaxPayloadMB > 1024 {
		return fmt.Errorf("invalid network.ingress.http.max_payload_mb %d (must be between 0 and 1024)", c.Network.Ingress.HTTP.MaxPayloadMB)
	}

	if c.Network.Egress.UpstreamURL == "" && c.Network.Egress.UpstreamUnixSocket == "" {
		return errors.New("network.egress.upstream_url or upstream_unix_socket is required")
	}
	if c.Network.Egress.UpstreamURL != "" {
		u, err := url.ParseRequestURI(c.Network.Egress.UpstreamURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("invalid network.egress.upstream_url %q (must be a valid http:// or https:// URL)", c.Network.Egress.UpstreamURL)
		}
	}
	if c.Network.Egress.KeepAlivePoolSize < 0 || c.Network.Egress.IdleConnTimeoutSec < 0 {
		return errors.New("network.egress pool size and idle timeout must be non-negative")
	}

	mcpTransport := strings.ToLower(strings.TrimSpace(c.Network.MCP.Transport))
	if !slices.Contains([]string{"", "http_sse", "http", "stdio"}, mcpTransport) {
		return fmt.Errorf("invalid network.mcp.transport %q (must be http_sse, http, or stdio)", c.Network.MCP.Transport)
	}
	if c.Network.MCP.MaxRPCBatchSize < 0 {
		return errors.New("network.mcp.max_rpc_batch_size must be non-negative")
	}
	for prefix, target := range c.Network.MCP.Routes {
		if !strings.HasPrefix(strings.TrimSpace(prefix), "/") || strings.TrimSpace(target) == "" {
			return fmt.Errorf("invalid network.mcp.routes entry %q -> %q (route prefix must start with '/' and target must be non-empty)", prefix, target)
		}
	}

	if c.Whitelist.CircuitBreaker.MaxIdenticalToolCalls < 0 ||
		c.Whitelist.CircuitBreaker.WindowSeconds < 0 ||
		c.Whitelist.CircuitBreaker.MaxTokensPerSession < 0 {
		return errors.New("whitelist.circuit_breaker limits must be non-negative")
	}

	if c.Guards.Deobfuscation.MaxDecodeDepth < 0 || c.Guards.Deobfuscation.MaxDecodeDepth > 16 {
		return fmt.Errorf("invalid guards.deobfuscation.max_decode_depth %d (must be between 0 and 16)", c.Guards.Deobfuscation.MaxDecodeDepth)
	}
	if c.Guards.PIIVault.TTLSeconds < 0 {
		return errors.New("guards.pii_vault.ttl_seconds must be non-negative")
	}
	if c.Guards.OutputSanitizer.SlidingWindowRunes < 0 {
		return errors.New("guards.output_sanitizer.sliding_window_runes must be non-negative")
	}

	// Compile-check all user-provided RE2 patterns upfront so invalid patterns fail check/startup/hot-reload
	for i, pat := range c.Guards.PromptInjection.CustomPatterns {
		if trimmed := strings.TrimSpace(pat); trimmed != "" {
			if _, err := regexp.Compile(trimmed); err != nil {
				return fmt.Errorf("invalid guards.prompt_injection.custom_patterns[%d]: %w", i, err)
			}
		}
	}
	for i, cp := range c.Guards.PIIVault.CustomPatterns {
		if !cp.IsEnabled() && strings.TrimSpace(cp.Regex) == "" {
			continue
		}
		if strings.TrimSpace(cp.Name) == "" {
			return fmt.Errorf("guards.pii_vault.custom_patterns[%d].name is required", i)
		}
		if strings.TrimSpace(cp.Regex) == "" {
			return fmt.Errorf("guards.pii_vault.custom_patterns[%d].regex is required", i)
		}
		if _, err := regexp.Compile(cp.Regex); err != nil {
			return fmt.Errorf("invalid guards.pii_vault.custom_patterns[%d].regex (%s): %w", i, cp.Name, err)
		}
	}
	overrideChecks := []struct {
		field string
		expr  string
	}{
		{"cpf", c.Guards.PIIVault.PatternOverrides.CPF},
		{"cnpj", c.Guards.PIIVault.PatternOverrides.CNPJ},
		{"credit_card", c.Guards.PIIVault.PatternOverrides.CreditCard},
		{"phone", c.Guards.PIIVault.PatternOverrides.Phone},
		{"email", c.Guards.PIIVault.PatternOverrides.Email},
		{"aws_keys", c.Guards.PIIVault.PatternOverrides.AWSKeys},
		{"api_secrets", c.Guards.PIIVault.PatternOverrides.APISecrets},
		{"jwt_tokens", c.Guards.PIIVault.PatternOverrides.JWTTokens},
		{"private_keys", c.Guards.PIIVault.PatternOverrides.PrivateKeys},
	}
	for _, oc := range overrideChecks {
		if trimmed := strings.TrimSpace(oc.expr); trimmed != "" {
			if _, err := regexp.Compile(trimmed); err != nil {
				return fmt.Errorf("invalid guards.pii_vault.pattern_overrides.%s: %w", oc.field, err)
			}
		}
	}

	driver := strings.ToLower(strings.TrimSpace(c.Extensions.StateStore.Driver))
	if !slices.Contains([]string{"", "memory", "redis", "valkey"}, driver) {
		return fmt.Errorf("invalid extensions.state_store.driver %q (must be memory, redis, or valkey)", c.Extensions.StateStore.Driver)
	}
	if driver == "redis" || driver == "valkey" {
		if strings.TrimSpace(c.Extensions.StateStore.AESGCMKeyEnv) == "" {
			return errors.New("extensions.state_store: driver 'redis' requires aes_gcm_key_env pointing to an environment variable with a shared encryption key")
		}
		if strings.TrimSpace(c.Extensions.StateStore.RedisURL) == "" {
			return errors.New("extensions.state_store: driver 'redis' requires redis_url")
		}
	}

	if c.Extensions.WasmPlugins.MaxExecutionTimeMs < 0 {
		return errors.New("extensions.wasm_plugins.max_execution_time_ms must be non-negative")
	}
	for i, mod := range c.Extensions.WasmPlugins.Modules {
		onTimeout := strings.ToLower(strings.TrimSpace(mod.OnTimeout))
		if !slices.Contains([]string{"", "fail_open"}, onTimeout) {
			return fmt.Errorf("invalid extensions.wasm_plugins.modules[%d].on_timeout %q (supported policy: fail_open)", i, mod.OnTimeout)
		}
	}

	logFmt := strings.ToLower(strings.TrimSpace(c.Telemetry.Logging.Format))
	if !slices.Contains([]string{"", "json", "text"}, logFmt) {
		return fmt.Errorf("invalid telemetry.logging.format %q (must be json or text)", c.Telemetry.Logging.Format)
	}
	logLvl := strings.ToLower(strings.TrimSpace(c.Telemetry.Logging.Level))
	if !slices.Contains([]string{"", "debug", "info", "warn", "error"}, logLvl) {
		return fmt.Errorf("invalid telemetry.logging.level %q (must be debug, info, warn, or error)", c.Telemetry.Logging.Level)
	}
	for i, pat := range c.Telemetry.Logging.CustomPatterns {
		if trimmed := strings.TrimSpace(pat); trimmed != "" {
			if _, err := regexp.Compile(trimmed); err != nil {
				return fmt.Errorf("invalid telemetry.logging.custom_patterns[%d]: %w", i, err)
			}
		}
	}

	return nil
}
