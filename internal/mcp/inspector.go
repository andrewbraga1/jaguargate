package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andrewbraga1/jaguargate/internal/config"
	"github.com/andrewbraga1/jaguargate/internal/guards"
	"github.com/andrewbraga1/jaguargate/internal/state"
	"github.com/andrewbraga1/jaguargate/internal/telemetry"
)

// MCPInspectionResult summarizes all actions taken on a JSON-RPC 2.0 MCP payload.
type MCPInspectionResult struct {
	ModifiedBody []byte
	Status       string
	Severity     string
	Codes        []string
	PrunedCount  int
	ServerDenied bool
	StateFailure bool
	Blocked      bool
}

// MCPRequestContext carries verified route and transport metadata for MCP server authorization.
type MCPRequestContext struct {
	SessionID            string
	RoutePath            string
	ClientHeaderServer   string
	DirectServerOverride string
	FromHTTPGateway      bool
	ForceMCPRoute        bool
	IsResponse           bool
}

const (
	JSONRPCVersion            = "2.0"
	JSONRPCInvalidRequestCode = -32600

	rpcKeyVersion    = "jsonrpc"
	rpcKeyID         = "id"
	rpcKeyMethod     = "method"
	rpcKeyParams     = "params"
	rpcKeyResult     = "result"
	rpcKeyError      = "error"
	rpcKeyName       = "name"
	rpcKeyArguments  = "arguments"
	rpcKeyServer     = "server"
	rpcKeyURI        = "uri"
	rpcKeyMeta       = "_meta"
	rpcKeyContent    = "content"
	rpcKeyContents   = "contents"
	rpcKeyIsError    = "isError"
	rpcKeyNextCursor = "nextCursor"
	rpcKeyCode       = "code"
	rpcKeyMessage    = "message"
	rpcKeyData       = "data"
	rpcKeyType       = "type"
	rpcKeyMimeType   = "mimeType"
	rpcKeyText       = "text"
	rpcKeyResource   = "resource"

	mcpMethodToolsCall = "tools/call"
)

// BuildJSONRPCErrorObject constructs a structured JSON-RPC 2.0 error envelope map.
func BuildJSONRPCErrorObject(id any, code int, message string, data []string) map[string]any {
	errObj := map[string]any{
		rpcKeyCode:    code,
		rpcKeyMessage: message,
	}
	if len(data) > 0 {
		errObj[rpcKeyData] = data
	}
	env := map[string]any{
		rpcKeyVersion: JSONRPCVersion,
		rpcKeyError:   errObj,
	}
	if id != nil {
		env[rpcKeyID] = id
	}
	return env
}

// BuildJSONRPCErrorPayload serializes a structured JSON-RPC 2.0 error response without raw string templates.
func BuildJSONRPCErrorPayload(id any, code int, message string, data []string) []byte {
	b, err := marshalUnescaped(BuildJSONRPCErrorObject(id, code, message, data))
	if err != nil {
		return nil
	}
	return b
}

// Inspector enforces JaguarGate guardrails over Model Context Protocol (MCP) JSON-RPC 2.0 traffic.
type Inspector struct {
	engine  *guards.Engine
	breaker *state.CircuitBreaker
}

var standardMCPMethods = []string{
	"initialize",
	"ping",
	"notifications/initialized",
	"notifications/cancelled",
	"notifications/progress",
	"notifications/message",
	"notifications/resources/list_changed",
	"notifications/resources/updated",
	"notifications/tools/list_changed",
	"notifications/prompts/list_changed",
	"notifications/roots/list_changed",
	"tools/list",
	"tools/call",
	"resources/list",
	"resources/read",
	"resources/templates/list",
	"resources/subscribe",
	"resources/unsubscribe",
	"prompts/list",
	"prompts/get",
	"logging/setLevel",
	"completion/complete",
	"sampling/createMessage",
	"roots/list",
}

// NewInspector creates an MCP protocol inspector connected to the OWASP Engine and CircuitBreaker.
func NewInspector(engine *guards.Engine, breaker *state.CircuitBreaker) *Inspector {
	return &Inspector{
		engine:  engine,
		breaker: breaker,
	}
}

// IsJSONRPCPayload structurally validates whether a JSON body is a JSON-RPC 2.0 single envelope
// or a batch array containing at least one JSON-RPC 2.0 object. Nested "jsonrpc" fields inside
// LLM metadata/messages do NOT satisfy top-level JSON-RPC 2.0 structure and return false.
// Polyglot objects carrying both top-level JSON-RPC 2.0 fields and extra LLM keys (e.g. "messages": [])
// still return true so MCP server/tool authorization cannot be bypassed by appending LLM fields.
func IsJSONRPCPayload(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 10 {
		return false
	}
	if trimmed[0] != '{' && trimmed[0] != '[' {
		return false
	}

	if trimmed[0] == '{' {
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return false
		}
		return isValidJSONRPCEnvelopeObject(obj)
	}

	var batch []any
	if err := json.Unmarshal(trimmed, &batch); err != nil || len(batch) == 0 {
		return false
	}
	for _, elem := range batch {
		if elemMap, ok := elem.(map[string]any); ok && isValidJSONRPCEnvelopeObject(elemMap) {
			return true
		}
	}
	return false
}

// IsMCPRoutePath reports whether the HTTP path belongs to an operator-configured MCP route
// (network.mcp.routes) or the standard /mcp prefix.
func IsMCPRoutePath(routePath string, cfg *config.Config) bool {
	p := strings.TrimSpace(routePath)
	if p == "" {
		return false
	}
	if cfg != nil {
		for prefix := range cfg.Network.MCP.Routes {
			cleanPrefix := strings.TrimSpace(prefix)
			if cleanPrefix != "" && routeMatchesPrefix(p, cleanPrefix) {
				return true
			}
		}
	}
	return routeMatchesPrefix(strings.ToLower(p), "/mcp")
}

var (
	rpcEnvelopeKeys        = []string{rpcKeyVersion, rpcKeyID, rpcKeyMethod, rpcKeyParams, rpcKeyResult, rpcKeyError}
	rpcParamsKeys          = []string{rpcKeyName, rpcKeyArguments, rpcKeyServer, rpcKeyURI, rpcKeyMeta}
	rpcResultKeys          = []string{rpcKeyContent, rpcKeyContents, rpcKeyIsError, rpcKeyNextCursor}
	rpcErrorKeys           = []string{rpcKeyCode, rpcKeyMessage, rpcKeyData}
	rpcErrorSkipKeys       = []string{rpcKeyCode}
	rpcResourceSkipKeys    = []string{rpcKeyText, rpcKeyMimeType}
	rpcContentItemSkipKeys = []string{rpcKeyType, rpcKeyMimeType, rpcKeyText, rpcKeyResource}
)

func getFoldKey(obj map[string]any, target string) (any, bool, bool) {
	var val any
	found := false
	duplicate := false
	for k, v := range obj {
		if strings.EqualFold(k, target) {
			if found {
				duplicate = true
			}
			if !found || k == target {
				val = v
			}
			found = true
		}
	}
	return val, found, duplicate
}

func hasAnyFoldStringValue(obj map[string]any, target, expected string) bool {
	for k, v := range obj {
		if strings.EqualFold(k, target) {
			if s, ok := v.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

func canonicalizeFoldKeys(obj map[string]any, canonicalKeys []string) (mutated bool, duplicate bool) {
	if len(obj) == 0 {
		return false, false
	}
	for _, target := range canonicalKeys {
		var matchedKey string
		count := 0
		for k := range obj {
			if strings.EqualFold(k, target) {
				matchedKey = k
				count++
			}
		}
		if count > 1 {
			duplicate = true
			continue
		}
		if count == 1 && matchedKey != target {
			obj[target] = obj[matchedKey]
			delete(obj, matchedKey)
			mutated = true
		}
	}
	return mutated, duplicate
}

func isValidJSONRPCEnvelopeObject(obj map[string]any) bool {
	if len(obj) == 0 {
		return false
	}
	if !hasAnyFoldStringValue(obj, rpcKeyVersion, JSONRPCVersion) {
		return false
	}

	_, _, dupVer := getFoldKey(obj, rpcKeyVersion)
	idVal, hasID, dupID := getFoldKey(obj, rpcKeyID)
	methodVal, hasMethod, dupMethod := getFoldKey(obj, rpcKeyMethod)
	paramsVal, hasParams, dupParams := getFoldKey(obj, rpcKeyParams)
	_, hasResult, dupResult := getFoldKey(obj, rpcKeyResult)
	errVal, hasError, dupError := getFoldKey(obj, rpcKeyError)

	if dupVer || dupID || dupMethod || dupParams || dupResult || dupError {
		// Ambiguous duplicate case-variant JSON-RPC keys must stay on the MCP path so they are rejected/sanitized.
		return hasMethod || hasResult || hasError
	}

	if hasID && idVal != nil {
		switch idVal.(type) {
		case string, float64:
		default:
			return false
		}
	}

	if hasMethod {
		if hasResult || hasError {
			return false
		}
		methodStr, ok := methodVal.(string)
		if !ok || strings.TrimSpace(methodStr) == "" {
			return false
		}
		if hasParams && paramsVal != nil {
			switch paramsVal.(type) {
			case map[string]any, []any:
			default:
				return false
			}
		}
		return true
	}

	// Response object: must have either result or error (not both)
	if hasResult == hasError {
		return false
	}
	if hasError {
		errMap, ok := errVal.(map[string]any)
		if !ok {
			return false
		}
		codeVal, hasCode, dupCode := getFoldKey(errMap, rpcKeyCode)
		if dupCode {
			return true
		}
		if !hasCode {
			return false
		}
		if _, ok := codeVal.(float64); !ok {
			return false
		}
	}
	return true
}

// ResolveMCPTargetIdentities derives the operator-configured MCP destination identities
// for a request path (matched route target -> configured mcp.server_id -> egress upstream host/URL).
func ResolveMCPTargetIdentities(routePath string, cfg *config.Config) ([]string, string) {
	if cfg == nil {
		return nil, ""
	}

	// 1. Longest-prefix match against operator-defined network.mcp.routes
	if len(cfg.Network.MCP.Routes) > 0 && routePath != "" {
		bestPrefix := ""
		bestTarget := ""
		for prefix, target := range cfg.Network.MCP.Routes {
			cleanPrefix := strings.TrimSpace(prefix)
			if cleanPrefix == "" {
				continue
			}
			if routeMatchesPrefix(routePath, cleanPrefix) && len(cleanPrefix) > len(bestPrefix) {
				bestPrefix = cleanPrefix
				bestTarget = strings.TrimSpace(target)
			}
		}
		if bestTarget != "" {
			return expandEndpointIdentities(bestTarget), bestTarget
		}
	}

	// 2. Explicit operator-bound network.mcp.server_id
	if srvID := strings.TrimSpace(cfg.Network.MCP.ServerID); srvID != "" {
		return []string{srvID}, srvID
	}

	// 3. Authoritative egress destination (Unix socket or UpstreamURL)
	var ids []string
	if sock := strings.TrimSpace(cfg.Network.Egress.UpstreamUnixSocket); sock != "" {
		ids = append(ids, sock, filepath.Base(sock))
	}
	if up := strings.TrimSpace(cfg.Network.Egress.UpstreamURL); up != "" {
		ids = append(ids, expandEndpointIdentities(up)...)
	}
	return ids, ""
}

func routeMatchesPrefix(path, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	trimmedPrefix := strings.TrimSuffix(prefix, "/")
	if path == trimmedPrefix {
		return true
	}
	return strings.HasPrefix(path, trimmedPrefix+"/")
}

func expandEndpointIdentities(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := []string{raw}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			if u.Host != "" && !slices.Contains(out, u.Host) {
				out = append(out, u.Host)
			}
			if hn := u.Hostname(); hn != "" && !slices.Contains(out, hn) {
				out = append(out, hn)
			}
		}
	}
	return out
}

// InspectPayload processes an incoming or outgoing MCP JSON-RPC 2.0 message (single object or batch array).
func (ins *Inspector) InspectPayload(body []byte, sessionID, mcpServerHeader string, cfg *config.Config) MCPInspectionResult {
	return ins.InspectPayloadWithContext(body, MCPRequestContext{
		SessionID:            sessionID,
		DirectServerOverride: strings.TrimSpace(mcpServerHeader),
	}, cfg)
}

// InspectPayloadWithContext processes an MCP JSON-RPC 2.0 message with full route and header context.
func (ins *Inspector) InspectPayloadWithContext(body []byte, reqCtx MCPRequestContext, cfg *config.Config) MCPInspectionResult {
	res := MCPInspectionResult{
		ModifiedBody: body,
		Status:       "CLEAN",
		Severity:     "NONE",
	}

	if cfg == nil || !cfg.Network.MCP.Enabled || (len(body) == 0 && !reqCtx.ForceMCPRoute) {
		return res
	}

	sessionID := reqCtx.SessionID
	if sessionID == "" {
		sessionID = "default_session"
	}
	isShadow := cfg.Core.Mode == "shadow"

	trustedIDs, boundTarget := ResolveMCPTargetIdentities(reqCtx.RoutePath, cfg)

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 && !reqCtx.ForceMCPRoute {
		return res
	}

	// 1. Validate MCP Target Server Whitelist (JG-CFG-102) fail-closed whenever "*" is absent
	// Bound to route regardless of body classification when ForceMCPRoute is true.
	if !reqCtx.IsResponse && cfg.IsMCPServerRestricted() && (reqCtx.ForceMCPRoute || payloadContainsRPCRequest(trimmed)) {
		serverAllowed, deniedLabel := evaluateServerAuthorization(reqCtx, trustedIDs, boundTarget, cfg)
		if !serverAllowed {
			res.ServerDenied = true
			res.addCode(config.CodeCFGMCPServerUnauthorized, cfg.Core.Mode == "hard_block")
			if !isShadow && cfg.Core.Mode == "hard_block" {
				res.Status = "BLOCKED"
				res.Blocked = true
				res.Severity = "INTRUSION_ALERT"
				res.ModifiedBody = BuildJSONRPCErrorPayload(
					nil,
					JSONRPCInvalidRequestCode,
					config.T(cfg.Core.Language, config.MsgMCPServerUnauthorized, deniedLabel),
					res.Codes,
				)
				return res
			}
		}
	}

	// 1b. On an explicit MCP route, non-JSON-RPC / invalid bodies must NOT degrade to LLM parser
	if !reqCtx.IsResponse && reqCtx.ForceMCPRoute && !IsJSONRPCPayload(trimmed) {
		res.addCode(config.CodeCFGProtocolInvalid, true)
		subRes := ins.engine.InspectJSONPayloadWithSession(trimmed, sessionID, cfg)
		ins.mergeEngineResult(&res, subRes)
		if !isShadow {
			res.Status = "BLOCKED"
			res.Blocked = true
			res.Severity = "INTRUSION_ALERT"
			res.ModifiedBody = BuildJSONRPCErrorPayload(
				nil,
				JSONRPCInvalidRequestCode,
				config.T(cfg.Core.Language, config.MsgMCPInvalidPayload),
				res.Codes,
			)
			return res
		}
		res.finalize(cfg.Core.Mode)
		return res
	}

	// 2. JSON-RPC Batch Array ([{...}, {...}]) — supports heterogeneous mixed batches without bypass
	if trimmed[0] == '[' {
		var batch []any
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return res
		}

		maxBatch := cfg.Network.MCP.MaxRPCBatchSize
		if maxBatch <= 0 {
			maxBatch = 20
		}

		modified := false
		if len(batch) > maxBatch {
			res.addCode(config.CodeCFGResourceLimit, false)
			if !isShadow {
				batch = batch[:maxBatch]
				modified = true
			}
		}

		keptBatch := make([]any, 0, len(batch))
		for _, rawElem := range batch {
			item, isObj := rawElem.(map[string]any)
			if isObj && isValidJSONRPCEnvelopeObject(item) {
				mutated, dropItem := ins.inspectSingleRPCObject(item, reqCtx, trustedIDs, boundTarget, sessionID, cfg, &res)
				if mutated {
					modified = true
				}
				if dropItem && !isShadow {
					modified = true
					continue
				}
				keptBatch = append(keptBatch, item)
				continue
			}

			// Mixed/non-JSON-RPC element inside a batch: inspect data and flag/omit in active modes
			res.addCode(config.CodeCFGProtocolInvalid, reqCtx.ForceMCPRoute || cfg.Core.Mode == "hard_block")
			cleanedElem, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(rawElem, nil, sessionID, cfg)
			ins.mergeEngineResult(&res, subRes)
			if !isShadow {
				if reqCtx.ForceMCPRoute || cfg.Core.Mode == "hard_block" {
					modified = true
					continue
				}
				if subMod {
					rawElem = cleanedElem
					modified = true
				}
			}
			keptBatch = append(keptBatch, rawElem)
		}

		res.finalize(cfg.Core.Mode)
		if res.Blocked && !isShadow {
			res.ModifiedBody = BuildJSONRPCErrorPayload(
				nil,
				JSONRPCInvalidRequestCode,
				config.T(cfg.Core.Language, config.MsgMCPPolicyBlocked),
				res.Codes,
			)
			return res
		}
		if modified && !isShadow {
			if b, err := marshalUnescaped(keptBatch); err == nil {
				res.ModifiedBody = b
			}
		}
		return res
	}

	// 3. Single JSON-RPC Object ({...})
	var rpcObj map[string]any
	if err := json.Unmarshal(trimmed, &rpcObj); err != nil {
		return res
	}

	modified, dropItem := ins.inspectSingleRPCObject(rpcObj, reqCtx, trustedIDs, boundTarget, sessionID, cfg, &res)
	if dropItem && !isShadow {
		rpcObj = BuildJSONRPCErrorObject(
			rpcObj[rpcKeyID],
			JSONRPCInvalidRequestCode,
			config.T(cfg.Core.Language, config.MsgMCPCallOmitted),
			res.Codes,
		)
		modified = true
	}

	res.finalize(cfg.Core.Mode)
	if dropItem && !isShadow && cfg.Core.Mode == "hard_block" {
		res.Status = "BLOCKED"
		res.Blocked = true
	}
	if res.Blocked && !isShadow {
		res.ModifiedBody = BuildJSONRPCErrorPayload(
			rpcObj[rpcKeyID],
			JSONRPCInvalidRequestCode,
			config.T(cfg.Core.Language, config.MsgMCPPolicyBlocked),
			res.Codes,
		)
	} else if modified && !isShadow {
		if b, err := marshalUnescaped(rpcObj); err == nil {
			res.ModifiedBody = b
		}
	}

	return res
}

func payloadContainsRPCRequest(trimmed []byte) bool {
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '{' {
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return false
		}
		_, hasMethod, _ := getFoldKey(obj, rpcKeyMethod)
		return hasMethod
	}
	if trimmed[0] == '[' {
		var arr []any
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return false
		}
		for _, elem := range arr {
			if item, ok := elem.(map[string]any); ok {
				if _, hasMethod, _ := getFoldKey(item, rpcKeyMethod); hasMethod {
					return true
				}
			}
		}
	}
	return false
}

func evaluateServerAuthorization(reqCtx MCPRequestContext, trustedIDs []string, boundTarget string, cfg *config.Config) (bool, string) {
	allowed := cfg.Whitelist.AllowedMCPServers
	if len(allowed) == 0 {
		return false, "unconfigured_empty_allowlist"
	}

	// Direct programmatic/unit-test call with explicit server argument
	if !reqCtx.FromHTTPGateway && reqCtx.DirectServerOverride != "" {
		if !isMCPServerAllowed(reqCtx.DirectServerOverride, allowed) {
			return false, reqCtx.DirectServerOverride
		}
		return true, ""
	}

	clientHdr := strings.TrimSpace(reqCtx.ClientHeaderServer)

	// Check if operator-configured route / server_id / upstream matches AllowedMCPServers
	routeAllowed := false
	for _, id := range trustedIDs {
		if isMCPServerAllowed(id, allowed) {
			routeAllowed = true
			break
		}
	}

	if routeAllowed {
		// Even on an allowed route, reject conflicting or unauthorized client X-MCP-Server headers
		if clientHdr != "" {
			if !isMCPServerAllowed(clientHdr, allowed) {
				return false, clientHdr
			}
			if boundTarget != "" && !matchesAnyIdentity(clientHdr, expandEndpointIdentities(boundTarget)) {
				return false, clientHdr
			}
		}
		return true, ""
	}

	// Effective route/upstream is NOT in AllowedMCPServers.
	// Only trust X-MCP-Server when explicitly behind a trusted edge (trust_client_server_header: true)
	// AND no conflicting static ServerID/route was bound.
	if cfg.Network.MCP.TrustClientServerHeader && boundTarget == "" {
		if clientHdr != "" && isMCPServerAllowed(clientHdr, allowed) {
			return true, ""
		}
		if clientHdr == "" {
			return false, "missing_x_mcp_server"
		}
		return false, clientHdr
	}

	if boundTarget != "" {
		return false, boundTarget
	}
	if len(trustedIDs) > 0 {
		return false, trustedIDs[0]
	}
	return false, "unverified_mcp_destination"
}

func matchesAnyIdentity(candidate string, ids []string) bool {
	c := strings.TrimSpace(candidate)
	for _, id := range ids {
		if strings.EqualFold(c, strings.TrimSpace(id)) {
			return true
		}
	}
	return false
}

func (ins *Inspector) inspectSingleRPCObject(
	rpcObj map[string]any,
	reqCtx MCPRequestContext,
	trustedIDs []string,
	boundTarget string,
	sessionID string,
	cfg *config.Config,
	res *MCPInspectionResult,
) (bool, bool) {
	isShadow := cfg.Core.Mode == "shadow"
	modified := false

	envMut, envDup := canonicalizeFoldKeys(rpcObj, rpcEnvelopeKeys)
	var pMut, pDup, rMut, rDup, eMut, eDup bool
	if paramsMap, ok := rpcObj[rpcKeyParams].(map[string]any); ok {
		pMut, pDup = canonicalizeFoldKeys(paramsMap, rpcParamsKeys)
	}
	if resMap, ok := rpcObj[rpcKeyResult].(map[string]any); ok {
		rMut, rDup = canonicalizeFoldKeys(resMap, rpcResultKeys)
	}
	if errMap, ok := rpcObj[rpcKeyError].(map[string]any); ok {
		eMut, eDup = canonicalizeFoldKeys(errMap, rpcErrorKeys)
	}
	if envDup || pDup || rDup || eDup {
		res.addCode(config.CodeCFGProtocolInvalid, true)
		res.PrunedCount++
		_, subRes, _ := ins.engine.InspectArbitraryDataWithSession(rpcObj, nil, sessionID, cfg)
		ins.mergeEngineResult(res, subRes)
		return true, true
	}
	if (envMut || pMut || rMut || eMut) && !isShadow {
		modified = true
	}

	method, hasMethod := rpcObj[rpcKeyMethod].(string)
	if hasMethod && !isStandardMCPMethod(method) {
		cleanedMethod, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(method, nil, sessionID, cfg)
		ins.mergeEngineResult(res, subRes)
		if !isShadow && subMod {
			rpcObj[rpcKeyMethod] = cleanedMethod
			modified = true
		}
	}

	// A. Inspect MCP Request/Notification "params" across ALL methods (map or positional array)
	if rawParams, hasParams := rpcObj[rpcKeyParams]; hasParams && rawParams != nil {
		switch params := rawParams.(type) {
		case map[string]any:
			if !reqCtx.IsResponse && cfg.IsMCPServerRestricted() {
				if srvRaw, hasSrv := params[rpcKeyServer]; hasSrv {
					srvName, ok := srvRaw.(string)
					srvName = strings.TrimSpace(srvName)
					if !ok || srvName == "" || !isMCPServerAllowed(srvName, cfg.Whitelist.AllowedMCPServers) ||
						(boundTarget != "" && !matchesAnyIdentity(srvName, expandEndpointIdentities(boundTarget))) {
						res.addCode(config.CodeCFGMCPServerUnauthorized, false)
						res.PrunedCount++
						return true, true
					}
				}
			}

			var skipParamKeys []string
			if method == mcpMethodToolsCall {
				toolName, _ := params[rpcKeyName].(string)
				trimmedTool := strings.TrimSpace(toolName)
				if cfg.Whitelist.EnforceToolWhitelist {
					if trimmedTool == "" || !isMCPToolAllowed(trimmedTool, cfg.Whitelist.AllowedTools) {
						res.addCode(config.CodeCFGToolUnauthorized, false)
						res.PrunedCount++
						return true, true
					}
				}
				if trimmedTool != "" && isExplicitlyListedIdentifier(trimmedTool, cfg.Whitelist.AllowedTools) {
					skipParamKeys = append(skipParamKeys, rpcKeyName)
				}

				if rawArgs, ok := params[rpcKeyArguments]; ok {
					argsBytes, _ := marshalUnescaped(rawArgs)
					if ins.breaker != nil && ins.breaker.CheckToolCallLoop(sessionID, trimmedTool, string(argsBytes), cfg.Whitelist.CircuitBreaker) {
						res.addCode(config.CodeCFGLoopBreaker, false)
						res.PrunedCount++
						return true, true
					}
				}
			}

			if srvStr, ok := params[rpcKeyServer].(string); ok && isExplicitlyListedIdentifier(srvStr, cfg.Whitelist.AllowedMCPServers) {
				skipParamKeys = append(skipParamKeys, rpcKeyServer)
			}

			// Inspect ALL applicable fields inside params (arguments, uri, _meta, messages, ref, etc.)
			_, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(params, skipParamKeys, sessionID, cfg)
			ins.mergeEngineResult(res, subRes)
			if !isShadow && subMod {
				rpcObj[rpcKeyParams] = params
				modified = true
			}

		case []any:
			cleanedSlice, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(params, nil, sessionID, cfg)
			ins.mergeEngineResult(res, subRes)
			if !isShadow && subMod {
				rpcObj[rpcKeyParams] = cleanedSlice
				modified = true
			}
		}
	}

	// B. Inspect MCP Response / External Resource Content ("result")
	if rawResult, hasResult := rpcObj[rpcKeyResult]; hasResult && rawResult != nil && cfg.Network.MCP.SanitizeExternalResources {
		switch resultVal := rawResult.(type) {
		case map[string]any:
			if contents, ok := resultVal[rpcKeyContents].([]any); ok {
				if ins.sanitizeMCPContentArray(contents, sessionID, cfg, res) {
					resultVal[rpcKeyContents] = contents
					rpcObj[rpcKeyResult] = resultVal
					modified = true
				}
			}
			if content, ok := resultVal[rpcKeyContent].([]any); ok {
				if ins.sanitizeMCPContentArray(content, sessionID, cfg, res) {
					resultVal[rpcKeyContent] = content
					rpcObj[rpcKeyResult] = resultVal
					modified = true
				}
			}
			// Inspect structuredContent, messages, resources, _meta, and any additional result fields
			_, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(
				resultVal,
				rpcResultKeys,
				sessionID,
				cfg,
			)
			ins.mergeEngineResult(res, subRes)
			if !isShadow && subMod {
				rpcObj[rpcKeyResult] = resultVal
				modified = true
			}
		default:
			cleanedRes, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(resultVal, nil, sessionID, cfg)
			ins.mergeEngineResult(res, subRes)
			if !isShadow && subMod {
				rpcObj[rpcKeyResult] = cleanedRes
				modified = true
			}
		}
	}

	// C. Inspect JSON-RPC error object fields (excluding numeric "code")
	if errMap, ok := rpcObj[rpcKeyError].(map[string]any); ok {
		_, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(errMap, rpcErrorSkipKeys, sessionID, cfg)
		ins.mergeEngineResult(res, subRes)
		if !isShadow && subMod {
			rpcObj[rpcKeyError] = errMap
			modified = true
		}
	}

	// D. Inspect any non-standard top-level extension fields on the JSON-RPC envelope
	_, extRes, extMod := ins.engine.InspectArbitraryDataWithSession(
		rpcObj,
		rpcEnvelopeKeys,
		sessionID,
		cfg,
	)
	ins.mergeEngineResult(res, extRes)
	if !isShadow && extMod {
		modified = true
	}

	return modified, false
}

func (ins *Inspector) sanitizeMCPContentArray(items []any, sessionID string, cfg *config.Config, res *MCPInspectionResult) bool {
	isShadow := cfg.Core.Mode == "shadow"
	modified := false

	for i, item := range items {
		switch typedItem := item.(type) {
		case map[string]any:
			itemMod := false

			// 1. Direct text item ({"type":"text","text":"..."})
			if txt, ok := typedItem[rpcKeyText].(string); ok && txt != "" {
				cleanedTxt, subRes, subMod := ins.engine.InspectExternalResourceText(txt, sessionID, cfg)
				ins.mergeEngineResult(res, subRes)
				if !isShadow && subMod {
					typedItem[rpcKeyText] = cleanedTxt
					itemMod = true
				}
			}

			// 2. Embedded MCP resource item ({"type":"resource","resource":{"uri":"...","text":"...","blob":"..."}})
			if resMap, ok := typedItem[rpcKeyResource].(map[string]any); ok {
				resMod := false
				if rTxt, ok := resMap[rpcKeyText].(string); ok && rTxt != "" {
					cleanedRTxt, subRes, subMod := ins.engine.InspectExternalResourceText(rTxt, sessionID, cfg)
					ins.mergeEngineResult(res, subRes)
					if !isShadow && subMod {
						resMap[rpcKeyText] = cleanedRTxt
						resMod = true
					}
				}
				_, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(
					resMap,
					rpcResourceSkipKeys,
					sessionID,
					cfg,
				)
				ins.mergeEngineResult(res, subRes)
				if !isShadow && (resMod || subMod) {
					typedItem[rpcKeyResource] = resMap
					itemMod = true
				}
			}

			// 3. Additional content item fields (_meta, annotations, uri, data, description, etc.)
			_, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(
				typedItem,
				rpcContentItemSkipKeys,
				sessionID,
				cfg,
			)
			ins.mergeEngineResult(res, subRes)
			if !isShadow && (itemMod || subMod) {
				items[i] = typedItem
				modified = true
			}

		case string:
			cleanedStr, subRes, subMod := ins.engine.InspectExternalResourceText(typedItem, sessionID, cfg)
			ins.mergeEngineResult(res, subRes)
			if !isShadow && subMod {
				items[i] = cleanedStr
				modified = true
			}

		default:
			cleanedVal, subRes, subMod := ins.engine.InspectArbitraryDataWithSession(typedItem, nil, sessionID, cfg)
			ins.mergeEngineResult(res, subRes)
			if !isShadow && subMod {
				items[i] = cleanedVal
				modified = true
			}
		}
	}
	return modified
}

func (ins *Inspector) mergeEngineResult(dst *MCPInspectionResult, src guards.InspectionResult) {
	if src.StateFailure {
		dst.StateFailure = true
	}
	for _, c := range src.Codes {
		dst.addCode(c, src.Severity == "INTRUSION_ALERT")
	}
}

func isStandardMCPMethod(m string) bool {
	return slices.Contains(standardMCPMethods, strings.TrimSpace(m))
}

func isExplicitlyListedIdentifier(name string, list []string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	for _, item := range list {
		cand := strings.TrimSpace(item)
		if cand != "*" && strings.EqualFold(cand, trimmed) {
			return true
		}
	}
	return false
}

func (r *MCPInspectionResult) addCode(code string, isIntrusion bool) {
	if code == "" {
		return
	}
	r.Codes = config.AppendUniqueCode(r.Codes, code)
	if isIntrusion || config.IsSecurityCode(code) {
		r.Severity = "INTRUSION_ALERT"
	} else if r.Severity == "" || r.Severity == "NONE" {
		r.Severity = "CONFIG_WARNING"
	}
}

func (r *MCPInspectionResult) finalize(mode string) {
	if r.StateFailure && mode != "shadow" {
		r.Status = "BLOCKED"
		r.Blocked = true
		if r.Severity == "" || r.Severity == "NONE" {
			r.Severity = "CONFIG_WARNING"
		}
		return
	}
	if len(r.Codes) == 0 {
		r.Status = "CLEAN"
		r.Severity = "NONE"
		return
	}
	switch mode {
	case "shadow":
		r.Status = "SHADOW_FLAGGED"
		r.Blocked = false
	case "hard_block":
		if r.Severity == "INTRUSION_ALERT" {
			r.Status = "BLOCKED"
			r.Blocked = true
		} else {
			r.Status = "SANITIZED"
			r.Blocked = false
		}
	default:
		r.Status = "SANITIZED"
		r.Blocked = false
	}
}

func isMCPServerAllowed(server string, allowed []string) bool {
	srv := strings.TrimSpace(server)
	if srv == "" {
		return false
	}
	for _, a := range allowed {
		cand := strings.TrimSpace(a)
		if cand == "*" || strings.EqualFold(cand, srv) {
			return true
		}
	}
	return false
}

func isMCPToolAllowed(tool string, allowed []string) bool {
	t := strings.TrimSpace(tool)
	if t == "" {
		return false
	}
	for _, a := range allowed {
		cand := strings.TrimSpace(a)
		if cand == "*" || strings.EqualFold(cand, t) {
			return true
		}
	}
	return false
}

func marshalUnescaped(v any) ([]byte, error) {
	buf := telemetry.AcquireBuffer()
	defer telemetry.ReleaseBuffer(buf)

	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("encode json: %w", err)
	}
	raw := buf.Bytes()
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	return bytes.Clone(raw), nil
}
