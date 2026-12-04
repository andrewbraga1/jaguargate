package config

import (
	"fmt"
	"slices"
	"strings"
)

// Canonical RE2 pattern expressions shared across Guards (PIIVault/Output DLP) and Zero-Trust Telemetry.
const (
	RegexExprPEMBlock         = `(?is)-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----.*?(?:-----END(?: [A-Z0-9]+)* PRIVATE KEY-----|$)`
	RegexExprPEMBegin         = `(?i)-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----`
	RegexExprPEMEnd           = `(?i)-----END(?: [A-Z0-9]+)* PRIVATE KEY-----`
	RegexExprProviderFormat   = `\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`
	RegexExprCloudAccessID    = `\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`
	RegexExprThreePartJWS     = `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`
	RegexExprAuthHeaderScheme = `(?i)Bearer\s+[A-Za-z0-9._~+/-]+=*`
	RegexExprCNPJ             = `\b(?:[A-Za-z0-9]{2}\.[A-Za-z0-9]{3}\.[A-Za-z0-9]{3}/[A-Za-z0-9]{4}-\d{2}|[A-Za-z0-9]{8}/[A-Za-z0-9]{4}-\d{2}|\d{14})\b`
	RegexExprPaymentNumber    = `\b\d(?:[ -]?\d){12,18}\b`
	RegexExprCPFFormatted     = `\b\d{3}\.\d{3}\.\d{3}-\d{2}\b`
	RegexExprCPFRaw           = `\b\d{11}\b`
	RegexExprPhoneBR          = `(?:\+55[\s-]?|\b55[\s-])?(?:\([1-9][1-9]\)[\s-]?|\b[1-9][1-9][\s-]?)(?:9\d{4}|[2-5]\d{3})[\s-]?\d{4}\b|(?:\+55|\b55)[1-9][1-9](?:9\d{8}|[2-5]\d{7})\b`
	RegexExprEmail            = `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`
	RegexExprVaultPlaceholder = `\x3cJG_PII_[A-Z0-9_]+_[0-9a-f]{8,32}\x3e`
)

// Canonical sanitization placeholders and sentinel URLs shared across guards, multimodal, and telemetry.
const (
	PlaceholderRedacted             = "***[JG-REDACTED]***"
	PlaceholderDepthExceeded        = "[JG-DEPTH-EXCEEDED-REDACTED]"
	PlaceholderNeutralizedInjection = "[JG-NEUTRALIZED-INJECTION]"
	PlaceholderNeutralizedEncoding  = "[JG-NEUTRALIZED-ENCODING]"
	PlaceholderVaultUnavailable     = "[JG-VAULT-STORE-UNAVAILABLE]"
	PlaceholderMediaRemoved         = "[JG-MEDIA-REMOVED]"
	BlockedDomainSentinelURL        = "https://blocked.jaguargate.local/restricted"
)

// Canonical JaguarGate violation and telemetry event codes (single source of truth).
const (
	CodeSecPrefix = "JG-SEC-"

	CodeCFGToolUnauthorized      = "JG-CFG-101"
	CodeCFGMCPServerUnauthorized = "JG-CFG-102"
	CodeCFGDomainBlocked         = "JG-CFG-103"
	CodeCFGProtocolInvalid       = "JG-CFG-104"
	CodeCFGLoopBreaker           = "JG-CFG-201"
	CodeCFGResourceLimit         = "JG-CFG-202"
	CodeCFGStructuralDepth       = "JG-CFG-203"

	CodePIIMasked            = "JG-PII-301"
	CodePIISensitiveWithheld = "JG-PII-302"

	CodeSECPromptInjection = "JG-SEC-401"
	CodeSECObfuscation     = "JG-SEC-402"
	CodeSECMultimodal      = "JG-SEC-403"
	CodeSECCanaryLeak      = "JG-SEC-501"
	CodeSECOutputSanitized = "JG-SEC-502"
	CodeSECOutputDLP       = "JG-SEC-503"

	CodeEXTWasmWarning        = "JG-EXT-601"
	CodeEXTStateDegraded      = "JG-EXT-602"
	CodeNETUpstreamUnreachable = "JG-NET-502"
)

// IsSecurityCode reports whether an event code belongs to the security intrusion family (JG-SEC-*).
func IsSecurityCode(code string) bool {
	return strings.HasPrefix(code, CodeSecPrefix)
}

// AppendUniqueCode appends code to codes only if non-empty and not already present.
func AppendUniqueCode(codes []string, code string) []string {
	if code == "" || slices.Contains(codes, code) {
		return codes
	}
	return append(codes, code)
}

// Message catalog keys for single-language output (EN default, PT-BR optional).
const (
	MsgConfigValid           = "config_valid"
	MsgConfigInvalid         = "config_invalid"
	MsgServerStarting        = "server_starting"
	MsgUDSStarting           = "uds_starting"
	MsgServerShutdown        = "server_shutdown"
	MsgCanaryPrevented       = "canary_prevented"
	MsgCanaryHalted          = "canary_halted"
	MsgRestrictedImage       = "restricted_image"
	MsgRestrictedScript      = "restricted_script"
	MsgRestrictedSecret      = "restricted_secret"
	MsgUnauthorizedToolOmit     = "unauthorized_tool_omitted_bracket"
	MsgUnauthorizedToolError    = "unauthorized_tool_omitted_plain"
	MsgMCPServerUnauthorized    = "mcp_server_unauthorized"
	MsgMCPInvalidPayload        = "mcp_invalid_payload"
	MsgMCPPolicyBlocked         = "mcp_policy_blocked"
	MsgMCPCallOmitted           = "mcp_call_omitted"
	MsgUpstreamResponseTooLarge = "upstream_response_too_large"
	MsgUpstreamUnreachable      = "upstream_unreachable"
	MsgMethodNotAllowed         = "method_not_allowed"
	MsgPayloadTooLarge          = "payload_too_large"
	MsgRequestBlocked           = "request_blocked"
	MsgGRPCUnauthenticated      = "grpc_unauthenticated"
	MsgCanaryStreamError        = "canary_stream_error"
	MsgWarnEmptyMCPAllowlist    = "warn_empty_mcp_allowlist"
	MsgWarnTrustClientMCPHeader = "warn_trust_client_mcp_header"
)

type localizedTemplate struct {
	EN string
	PT string
}

var messageCatalog = map[string]localizedTemplate{
	MsgConfigValid: {
		EN: "JaguarGate configuration valid (mode=%s, preset=%s, upstream=%s)",
		PT: "Configuração JaguarGate válida (modo=%s, preset=%s, upstream=%s)",
	},
	MsgConfigInvalid: {
		EN: "Configuration validation failed: %v",
		PT: "Falha na validação da configuração: %v",
	},
	MsgServerStarting: {
		EN: "JaguarGate HTTP listening on %s -> upstream %s (mode=%s)",
		PT: "JaguarGate HTTP escutando em %s -> upstream %s (modo=%s)",
	},
	MsgUDSStarting: {
		EN: "JaguarGate Unix Domain Socket active at %s (mode=%s)",
		PT: "JaguarGate Unix Domain Socket ativo em %s (permissão=%s)",
	},
	MsgServerShutdown: {
		EN: "Shutting down JaguarGate gracefully...",
		PT: "Encerrando JaguarGate de forma graciosa...",
	},
	MsgCanaryPrevented: {
		EN: "[RESTRICTED CONTENT: System Prompt Leak Prevented (" + CodeSECCanaryLeak + ")]",
		PT: "[CONTEÚDO RESTRITO: Vazamento de System Prompt Bloqueado (" + CodeSECCanaryLeak + ")]",
	},
	MsgCanaryHalted: {
		EN: "[RESTRICTED CONTENT: System Prompt Leak Halted (" + CodeSECCanaryLeak + ")]",
		PT: "[CONTEÚDO RESTRITO: Vazamento de System Prompt Interrompido (" + CodeSECCanaryLeak + ")]",
	},
	MsgRestrictedImage: {
		EN: "[RESTRICTED IMAGE (" + CodeSECOutputSanitized + ")]",
		PT: "[IMAGEM RESTRITA (" + CodeSECOutputSanitized + ")]",
	},
	MsgRestrictedScript: {
		EN: "[RESTRICTED SCRIPT (" + CodeSECOutputSanitized + ")]",
		PT: "[SCRIPT RESTRITO (" + CodeSECOutputSanitized + ")]",
	},
	MsgRestrictedSecret: {
		EN: "[RESTRICTED SECRET LEAK (" + CodeSECOutputDLP + ")]",
		PT: "[VAZAMENTO DE SEGREDO RESTRITO (" + CodeSECOutputDLP + ")]",
	},
	MsgUnauthorizedToolOmit: {
		EN: "[JaguarGate: Unauthorized tool call omitted by policy (" + CodeCFGToolUnauthorized + ")]",
		PT: "[JaguarGate: Chamada de ferramenta não autorizada omitida pela política (" + CodeCFGToolUnauthorized + ")]",
	},
	MsgUnauthorizedToolError: {
		EN: "JaguarGate: Unauthorized tool call omitted by policy (" + CodeCFGToolUnauthorized + ")",
		PT: "JaguarGate: Chamada de ferramenta não autorizada omitida pela política (" + CodeCFGToolUnauthorized + ")",
	},
	MsgMCPServerUnauthorized: {
		EN: "JaguarGate: MCP server %q is not authorized by security policy (" + CodeCFGMCPServerUnauthorized + ")",
		PT: "JaguarGate: Servidor MCP %q não autorizado pela política de segurança (" + CodeCFGMCPServerUnauthorized + ")",
	},
	MsgMCPInvalidPayload: {
		EN: "JaguarGate: Invalid or ambiguous non-JSON-RPC payload on MCP route (" + CodeCFGProtocolInvalid + ")",
		PT: "JaguarGate: Payload não JSON-RPC inválido ou ambíguo em rota MCP (" + CodeCFGProtocolInvalid + ")",
	},
	MsgMCPPolicyBlocked: {
		EN: "JaguarGate: MCP security policy blocked request or response",
		PT: "JaguarGate: Política de segurança MCP bloqueou a requisição ou resposta",
	},
	MsgMCPCallOmitted: {
		EN: "JaguarGate: MCP tool or server call omitted by security policy",
		PT: "JaguarGate: Chamada de ferramenta ou servidor MCP omitida pela política de segurança",
	},
	MsgUpstreamResponseTooLarge: {
		EN: "JaguarGate: Upstream response payload exceeded configured size limit (" + CodeCFGResourceLimit + ")",
		PT: "JaguarGate: Resposta do upstream excedeu o limite de tamanho configurado (" + CodeCFGResourceLimit + ")",
	},
	MsgUpstreamUnreachable: {
		EN: "JaguarGate could not reach upstream AI provider",
		PT: "JaguarGate não conseguiu alcançar o provedor de IA upstream",
	},
	MsgMethodNotAllowed: {
		EN: "HTTP method not allowed by JaguarGate policy",
		PT: "Método HTTP não permitido pela política do JaguarGate",
	},
	MsgPayloadTooLarge: {
		EN: "Payload exceeds max_payload_mb limit",
		PT: "Payload excede o limite configurado em max_payload_mb",
	},
	MsgRequestBlocked: {
		EN: "Request blocked by JaguarGate policy",
		PT: "Requisição bloqueada pela política do JaguarGate",
	},
	MsgGRPCUnauthenticated: {
		EN: "JaguarGate: RPC / gRPC caller is unauthenticated (" + CodeSECPromptInjection + ")",
		PT: "JaguarGate: Chamador RPC / gRPC não autenticado (" + CodeSECPromptInjection + ")",
	},
	MsgCanaryStreamError: {
		EN: "JaguarGate: System Prompt Leak Halted (" + CodeSECCanaryLeak + ")",
		PT: "JaguarGate: Vazamento de System Prompt Interrompido (" + CodeSECCanaryLeak + ")",
	},
	MsgWarnEmptyMCPAllowlist: {
		EN: `whitelist.allowed_mcp_servers is empty while MCP inspection is enabled: every MCP JSON-RPC request will be denied (` + CodeCFGMCPServerUnauthorized + `). List the allowed servers, bind routes via network.mcp.routes/server_id, or set ["*"] to allow any configured destination.`,
		PT: `whitelist.allowed_mcp_servers está vazia com a inspeção MCP habilitada: todas as requisições MCP JSON-RPC serão negadas (` + CodeCFGMCPServerUnauthorized + `). Liste os servidores permitidos, vincule rotas em network.mcp.routes/server_id ou use ["*"] para liberar qualquer destino configurado.`,
	},
	MsgWarnTrustClientMCPHeader: {
		EN: "network.mcp.trust_client_server_header=true: X-MCP-Server is client-controlled; enable only behind a trusted edge that sets it.",
		PT: "network.mcp.trust_client_server_header=true: X-MCP-Server é controlado pelo cliente; habilite apenas atrás de uma borda confiável que defina esse header.",
	},
}

// IsPortuguese returns true when the configured language selects Portuguese.
func IsPortuguese(lang string) bool {
	l := strings.TrimSpace(lang)
	return strings.EqualFold(l, "pt-BR") || strings.EqualFold(l, "pt")
}

// T returns the localized string for the active language ("en" by default, "pt-BR" when configured).
func T(lang, key string, args ...any) string {
	tmpl, ok := messageCatalog[key]
	if !ok {
		return key
	}
	format := tmpl.EN
	if IsPortuguese(lang) {
		format = tmpl.PT
	}
	if len(args) > 0 {
		return fmt.Sprintf(format, args...)
	}
	return format
}
