package transport

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andrewbraga1/jaguargate/internal/config"
	"github.com/andrewbraga1/jaguargate/internal/extensions"
	"github.com/andrewbraga1/jaguargate/internal/guards"
	"github.com/andrewbraga1/jaguargate/internal/mcp"
	"github.com/andrewbraga1/jaguargate/internal/state"
	"github.com/andrewbraga1/jaguargate/internal/stream"
	"github.com/andrewbraga1/jaguargate/internal/telemetry"
)

const (
	defaultReadHeaderTimeout    = 5 * time.Second
	defaultIdleTimeout          = 60 * time.Second
	defaultShutdownTimeout      = 10 * time.Second
	defaultUpstreamProbeTimeout = 300 * time.Millisecond
)

type ctxInspectionKey struct{}
type ctxInboundLatencyUsKey struct{}
type ctxUpstreamStartTimeKey struct{}
type ctxConfigSnapKey struct{}

// GatewayServer manages the multi-transport listeners, telemetry, and the low-latency reverse proxy.
type GatewayServer struct {
	cfgMgr         *config.Manager
	logger         *slog.Logger
	bufferPool     *telemetry.ByteSlicePool
	metrics        *telemetry.MetricsCollector
	webhooks       *telemetry.WebhookDispatcher
	sandbox        *extensions.Sandbox
	stateStore     *state.HybridStore
	circuitBreaker *state.CircuitBreaker
	guardEngine    *guards.Engine
	mcpInspector   *mcp.Inspector
	dynTransport   *dynamicTransport
	proxy          *httputil.ReverseProxy
	httpServer     *http.Server
	udsServer      *http.Server
	rpcServer      *http.Server
	metricsServer  *http.Server
	udsPath        string
}

// NewGatewayServer initializes the reverse proxy with pre-warmed keep-alive pools, L1/L2 state, Wasm sandbox, MCP, OWASP & Telemetry.
func NewGatewayServer(cfgMgr *config.Manager, logger *slog.Logger) (*GatewayServer, error) {
	snap := cfgMgr.Get()
	targetURL, err := url.Parse(snap.Network.Egress.UpstreamURL)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL: %w", err)
	}

	bufPool := telemetry.NewByteSlicePool()
	metrics := telemetry.NewMetricsCollector()
	webhooks := telemetry.NewWebhookDispatcher()
	sandbox := extensions.NewSandbox()

	stateStore, err := state.NewHybridStore(snap.Extensions.StateStore)
	if err != nil {
		return nil, fmt.Errorf("initialize state store: %w", err)
	}

	vault := guards.NewPIIVault()
	vault.SetExternalStore(stateStore)

	circuitBreaker := state.NewCircuitBreaker()
	guardEngine := guards.NewEngine(vault)
	mcpInspector := mcp.NewInspector(guardEngine, circuitBreaker)

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	dynTransport := newDynamicTransport(cfgMgr, dialer)

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			activeTarget := targetURL
			var activeCfg *config.Config
			if reqCfg, ok := pr.In.Context().Value(ctxConfigSnapKey{}).(*config.Config); ok && reqCfg != nil {
				activeCfg = reqCfg
			} else {
				activeCfg = cfgMgr.Get()
			}
			if activeCfg != nil {
				if parsed, uErr := url.Parse(activeCfg.Network.Egress.UpstreamURL); uErr == nil && parsed.Host != "" {
					activeTarget = parsed
				}
				// If an MCP route maps this path directly to an http(s) upstream URL, bind destination to it
				if _, boundTarget := mcp.ResolveMCPTargetIdentities(pr.In.URL.Path, activeCfg); strings.HasPrefix(boundTarget, "http://") || strings.HasPrefix(boundTarget, "https://") {
					if routeURL, rErr := url.Parse(boundTarget); rErr == nil && routeURL.Host != "" {
						activeTarget = routeURL
					}
				}
			}
			pr.SetURL(activeTarget)
			pr.Out.Host = activeTarget.Host
		},
		Transport:     dynTransport,
		FlushInterval: -1, // Immediate token-by-token flush for SSE streaming
		BufferPool:    bufPool,
		ModifyResponse: func(resp *http.Response) error {
			outboundStart := time.Now()
			activeCfg, ok := resp.Request.Context().Value(ctxConfigSnapKey{}).(*config.Config)
			if !ok || activeCfg == nil {
				activeCfg = cfgMgr.Get()
			}
			inboundRes, _ := resp.Request.Context().Value(ctxInspectionKey{}).(guards.InspectionResult)
			if inboundRes.SessionID == "" {
				inboundRes.SessionID = extractSessionID(resp.Request)
			}
			inboundUs, _ := resp.Request.Context().Value(ctxInboundLatencyUsKey{}).(int64)

			if upstreamStart, ok := resp.Request.Context().Value(ctxUpstreamStartTimeKey{}).(time.Time); ok {
				upstreamMs := time.Since(upstreamStart).Milliseconds()
				resp.Header.Set("X-JaguarGate-Upstream-Ms", strconv.FormatInt(upstreamMs, 10))
			}

			contentType := resp.Header.Get("Content-Type")
			lowerCT := strings.ToLower(contentType)
			isStreaming := strings.Contains(lowerCT, "text/event-stream") || strings.Contains(lowerCT, "application/x-ndjson")

			if isStreaming && resp.Body != nil {
				resp.Header.Set("X-Accel-Buffering", "no")
				resp.Header.Set("Cache-Control", "no-cache, no-transform")
				resp.Header.Del("Content-Length")

				status := inboundRes.Status
				severity := inboundRes.Severity
				if status == "" {
					status = "CLEAN"
					severity = "NONE"
				}

				gatewayUs := max(1, inboundUs+time.Since(outboundStart).Microseconds())
				resp.Header.Set("X-JaguarGate-Latency-Us", strconv.FormatInt(gatewayUs, 10))

				if activeCfg.Telemetry.WarningFlags.EmitHTTPHeaders {
					resp.Header.Set("X-JaguarGate-Status", status)
					resp.Header.Set("X-JaguarGate-Severity", severity)
					if len(inboundRes.Codes) > 0 {
						resp.Header.Set("X-JaguarGate-Codes", strings.Join(inboundRes.Codes, ","))
					}
					if inboundRes.PrunedTools > 0 {
						resp.Header.Set("X-JaguarGate-Veto", "tool_unauthorized")
						resp.Header.Set("X-JaguarGate-Pruned-Count", strconv.Itoa(inboundRes.PrunedTools))
						if len(inboundRes.PrunedToolNames) > 0 {
							resp.Header.Set("X-JaguarGate-Pruned-Tools", strings.Join(inboundRes.PrunedToolNames, ","))
						}
					}
				}

				if activeCfg.Telemetry.WarningFlags.EmitHTTPTrailersOnStream {
					resp.Header.Set("Trailer", "X-JaguarGate-Status, X-JaguarGate-Severity, X-JaguarGate-Codes, X-JaguarGate-Pruned-Count, X-JaguarGate-Veto, X-JaguarGate-Pruned-Tools")
					if resp.Trailer == nil {
						resp.Trailer = make(http.Header)
					}
				}

				sseInsp := stream.NewSSEInspector(resp.Body, activeCfg, guardEngine.Vault(), inboundRes, resp.Trailer)
				reqPath := resp.Request.URL.Path
				sseInsp.SetOnComplete(func(finalStatus, finalSeverity string, finalCodes []string, finalPruned int) {
					metrics.RecordRequest(finalStatus, finalCodes, finalPruned, gatewayUs)
					if len(finalCodes) > 0 {
						webhooks.Enqueue(telemetry.WebhookEvent{
							Status:      finalStatus,
							Severity:    finalSeverity,
							Codes:       finalCodes,
							Path:        reqPath,
							PrunedTools: finalPruned,
						}, activeCfg.Telemetry.Webhooks)
					}
				})
				resp.Body = sseInsp
				return nil
			}

			if resp.Body != nil {
				maxRespBytes := max(int64(10), activeCfg.Network.Ingress.HTTP.MaxPayloadMB) * 1024 * 1024
				rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
				_ = resp.Body.Close()
				if err == nil {
					if int64(len(rawResp)) > maxRespBytes {
						resp.StatusCode = http.StatusBadGateway
						resp.Header.Set("X-JaguarGate-Status", "BLOCKED")
						resp.Header.Set("X-JaguarGate-Severity", "INTRUSION_ALERT")
						resp.Header.Set("X-JaguarGate-Codes", config.CodeCFGResourceLimit)
						errMsg := marshalAPIError("upstream_response_too_large", config.T(activeCfg.Core.Language, config.MsgUpstreamResponseTooLarge), "")
						resp.Body = io.NopCloser(bytes.NewReader(errMsg))
						resp.ContentLength = int64(len(errMsg))
						resp.Header.Set("Content-Type", "application/json")
						resp.Header.Set("Content-Length", strconv.Itoa(len(errMsg)))
						return nil
					}
					sessionID := inboundRes.SessionID
					reqPath := ""
					if resp.Request != nil && resp.Request.URL != nil {
						reqPath = resp.Request.URL.Path
					}
					if !isExplicitLLMEndpoint(reqPath) && activeCfg.Network.MCP.Enabled && mcp.IsJSONRPCPayload(rawResp) {
						mcpRes := mcpInspector.InspectPayloadWithContext(rawResp, mcp.MCPRequestContext{
							SessionID:       sessionID,
							RoutePath:       reqPath,
							FromHTTPGateway: true,
							IsResponse:      true,
						}, activeCfg)
						for _, c := range mcpRes.Codes {
							inboundRes.Codes = config.AppendUniqueCode(inboundRes.Codes, c)
						}
						if mcpRes.Blocked {
							resp.StatusCode = http.StatusForbidden
							resp.Header.Set("X-JaguarGate-Status", "BLOCKED")
							resp.Header.Set("X-JaguarGate-Severity", "INTRUSION_ALERT")
							if len(inboundRes.Codes) > 0 {
								resp.Header.Set("X-JaguarGate-Codes", strings.Join(inboundRes.Codes, ","))
							}
							blockedBody := mcp.BuildJSONRPCErrorPayload(nil, mcp.JSONRPCInvalidRequestCode, config.T(activeCfg.Core.Language, config.MsgMCPPolicyBlocked), inboundRes.Codes)
							if len(mcpRes.ModifiedBody) > 0 && !bytes.Equal(mcpRes.ModifiedBody, rawResp) {
								blockedBody = mcpRes.ModifiedBody
							}
							resp.Body = io.NopCloser(bytes.NewReader(blockedBody))
							resp.ContentLength = int64(len(blockedBody))
							resp.Header.Set("Content-Type", "application/json")
							resp.Header.Set("Content-Length", strconv.Itoa(len(blockedBody)))
							return nil
						}
						if len(mcpRes.ModifiedBody) > 0 {
							rawResp = mcpRes.ModifiedBody
						}
					} else if activeCfg.Whitelist.CircuitBreaker.MaxIdenticalToolCalls > 0 {
						rawResp = filterLLMResponseToolLoops(rawResp, sessionID, circuitBreaker, activeCfg, &inboundRes)
					}

					outRes := guardEngine.SanitizeOutputJSON(rawResp, inboundRes, activeCfg)
					if outRes.Status == "BLOCKED" {
						resp.StatusCode = http.StatusForbidden
					}
					gatewayUs := max(1, inboundUs+time.Since(outboundStart).Microseconds())
					resp.Header.Set("X-JaguarGate-Latency-Us", strconv.FormatInt(gatewayUs, 10))

					if activeCfg.Telemetry.WarningFlags.EmitHTTPHeaders {
						resp.Header.Set("X-JaguarGate-Status", outRes.Status)
						resp.Header.Set("X-JaguarGate-Severity", outRes.Severity)
						if len(outRes.Codes) > 0 {
							resp.Header.Set("X-JaguarGate-Codes", strings.Join(outRes.Codes, ","))
						}
						if outRes.PrunedTools > 0 {
							resp.Header.Set("X-JaguarGate-Veto", "tool_unauthorized")
							resp.Header.Set("X-JaguarGate-Pruned-Count", strconv.Itoa(outRes.PrunedTools))
							if len(outRes.PrunedToolNames) > 0 {
								resp.Header.Set("X-JaguarGate-Pruned-Tools", strings.Join(outRes.PrunedToolNames, ","))
							}
						}
					}

					metrics.RecordRequest(outRes.Status, outRes.Codes, outRes.PrunedTools, gatewayUs)
					if len(outRes.Codes) > 0 {
						webhooks.Enqueue(telemetry.WebhookEvent{
							Status:      outRes.Status,
							Severity:    outRes.Severity,
							Codes:       outRes.Codes,
							Path:        resp.Request.URL.Path,
							PrunedTools: outRes.PrunedTools,
						}, activeCfg.Telemetry.Webhooks)
					}

					resp.Body = io.NopCloser(bytes.NewReader(outRes.ModifiedBody))
					resp.ContentLength = int64(len(outRes.ModifiedBody))
					resp.Header.Set("Content-Length", strconv.Itoa(len(outRes.ModifiedBody)))
					return nil
				}
			}

			gatewayUs := max(1, inboundUs+time.Since(outboundStart).Microseconds())
			resp.Header.Set("X-JaguarGate-Latency-Us", strconv.FormatInt(gatewayUs, 10))
			if activeCfg.Telemetry.WarningFlags.EmitHTTPHeaders && resp.Header.Get("X-JaguarGate-Status") == "" {
				resp.Header.Set("X-JaguarGate-Status", "CLEAN")
				resp.Header.Set("X-JaguarGate-Severity", "NONE")
			}
			metrics.RecordRequest("CLEAN", nil, 0, gatewayUs)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("upstream proxy communication error",
				slog.String("path", r.URL.Path),
				slog.String("error", err.Error()),
			)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-JaguarGate-Status", "UPSTREAM_UNAVAILABLE")
			w.WriteHeader(http.StatusBadGateway)
			lang := ""
			if snap := cfgMgr.Get(); snap != nil {
				lang = snap.Core.Language
			}
			_, _ = w.Write(marshalAPIError(config.CodeNETUpstreamUnreachable, config.T(lang, config.MsgUpstreamUnreachable), ""))
		},
	}

	return &GatewayServer{
		cfgMgr:         cfgMgr,
		logger:         logger,
		bufferPool:     bufPool,
		metrics:        metrics,
		webhooks:       webhooks,
		sandbox:        sandbox,
		stateStore:     stateStore,
		circuitBreaker: circuitBreaker,
		guardEngine:    guardEngine,
		mcpInspector:   mcpInspector,
		dynTransport:   dynTransport,
		proxy:          rp,
	}, nil
}

// Handler wraps the reverse proxy with Stage 2-5 Guards, Sandbox, Liveness/Readiness Probes, and Prometheus Metrics.
func (s *GatewayServer) Handler() http.Handler {
	mux := http.NewServeMux()

	// Modern Go (1.22+): explicit method routing in ServeMux ("GET /healthz", "GET /readyz", "GET /metrics")
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		cfg := s.cfgMgr.Get()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-JaguarGate-Status", "CLEAN")

		if r.URL.Query().Get("check") == "upstream" {
			reachable := probeUpstream(cfg.Network.Egress)
			statusStr := "ok"
			if !reachable {
				statusStr = "degraded"
			}
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"status":             statusStr,
				"version":            cfg.Core.Version,
				"mode":               cfg.Core.Mode,
				"preset":             cfg.Core.Preset,
				"upstream_reachable": reachable,
			})
			return
		}

		writeJSONResponse(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"version": cfg.Core.Version,
			"mode":    cfg.Core.Mode,
			"preset":  cfg.Core.Preset,
		})
	})

	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		cfg := s.cfgMgr.Get()
		reachable := probeUpstream(cfg.Network.Egress)
		w.Header().Set("Content-Type", "application/json")
		if !reachable {
			w.Header().Set("X-JaguarGate-Status", "UPSTREAM_UNAVAILABLE")
			writeJSONResponse(w, http.StatusServiceUnavailable, map[string]any{
				"status":             "not_ready",
				"upstream_reachable": false,
				"upstream":           cfg.Network.Egress.UpstreamURL,
			})
			return
		}
		w.Header().Set("X-JaguarGate-Status", "CLEAN")
		writeJSONResponse(w, http.StatusOK, map[string]any{
			"status":             "ready",
			"upstream_reachable": true,
			"upstream":           cfg.Network.Egress.UpstreamURL,
		})
	})

	mux.Handle("GET /metrics", s.metrics.Handler())

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		inboundStart := time.Now()

		cfg := s.cfgMgr.Get()
		if !isAllowedHTTPMethod(r.Method) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-JaguarGate-Status", "BLOCKED")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write(marshalAPIError(config.CodeCFGProtocolInvalid, config.T(cfg.Core.Language, config.MsgMethodNotAllowed), ""))
			return
		}
		maxBytes := cfg.Network.Ingress.HTTP.MaxPayloadMB * 1024 * 1024
		if maxBytes > 0 && r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}

		var inboundLatencyUs int64

		var rawBody []byte
		hasBody := false
		if r.Body != nil && r.Body != http.NoBody {
			buf := telemetry.AcquireBuffer()
			_, readErr := buf.ReadFrom(r.Body)
			_ = r.Body.Close()

			if readErr != nil {
				telemetry.ReleaseBuffer(buf)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-JaguarGate-Status", "BLOCKED")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write(marshalAPIError(config.CodeCFGResourceLimit, config.T(cfg.Core.Language, config.MsgPayloadTooLarge), ""))
				return
			}

			if buf.Len() > 0 {
				rawBody = bytes.Clone(buf.Bytes())
				hasBody = true
			}
			telemetry.ReleaseBuffer(buf)
		}

		if hasBody || r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
			// Optional Stage 5 Wasm / Custom Policy Sandbox Execution (with Fail-Open JG-EXT-601)
			sbRes := s.sandbox.Execute(r.Context(), rawBody, cfg.Extensions.WasmPlugins)
			rawBody = sbRes.ModifiedPayload

			sessionID := extractSessionID(r)
			var res guards.InspectionResult

			// Route 1: Model Context Protocol (MCP JSON-RPC 2.0) Traffic
			// Bound to MCP routes regardless of body shape (prevents MCP->LLM fallback bypass),
			// or triggered on non-LLM routes when the payload is a JSON-RPC 2.0 envelope/batch.
			isMCPRoute := cfg.Network.MCP.Enabled && mcp.IsMCPRoutePath(r.URL.Path, cfg)
			if !isExplicitLLMEndpoint(r.URL.Path) && cfg.Network.MCP.Enabled && (isMCPRoute || mcp.IsJSONRPCPayload(rawBody)) {
				mcpRes := s.mcpInspector.InspectPayloadWithContext(rawBody, mcp.MCPRequestContext{
					SessionID:          sessionID,
					RoutePath:          r.URL.Path,
					ClientHeaderServer: r.Header.Get("X-MCP-Server"),
					FromHTTPGateway:    true,
					ForceMCPRoute:      isMCPRoute,
				}, cfg)
				blocked := mcpRes.Blocked || ((mcpRes.ServerDenied || mcpRes.StateFailure) && cfg.Core.Mode != "shadow")
				status := mcpRes.Status
				if blocked {
					status = "BLOCKED"
				}
				res = guards.InspectionResult{
					ModifiedBody: mcpRes.ModifiedBody,
					SessionID:    sessionID,
					Status:       status,
					Severity:     mcpRes.Severity,
					Codes:        mcpRes.Codes,
					PrunedTools:  mcpRes.PrunedCount,
					StateFailure: mcpRes.StateFailure,
					Blocked:      blocked,
				}
			} else {
				// Route 2: Standard LLM Chat / Agent Completions Traffic
				res = s.guardEngine.InspectJSONPayloadWithSession(rawBody, sessionID, cfg)
			}

			// Merge any sandbox Fail-Open warning codes (JG-EXT-601)
			for _, sc := range sbRes.WarningCodes {
				res.Codes = config.AppendUniqueCode(res.Codes, sc)
				if res.Status == "CLEAN" {
					if cfg.Core.Mode == "shadow" {
						res.Status = "SHADOW_FLAGGED"
					} else {
						res.Status = "SANITIZED"
					}
					res.Severity = "CONFIG_WARNING"
				}
			}

			// Enforce Session Token Budget Circuit Breaker (JG-CFG-202)
			if s.circuitBreaker.CheckAndTrackTokens(sessionID, len(rawBody), cfg.Whitelist.CircuitBreaker) {
				res.Codes = config.AppendUniqueCode(res.Codes, config.CodeCFGResourceLimit)
				if res.Severity == "" || res.Severity == "NONE" {
					res.Severity = "CONFIG_WARNING"
				}
				if cfg.Core.Mode == "shadow" {
					if res.Status == "CLEAN" {
						res.Status = "SHADOW_FLAGGED"
					}
				} else {
					// Active enforcement: halt upstream consumption when session token budget is exceeded
					res.Status = "BLOCKED"
					res.Blocked = true
				}
			}

			inboundLatencyUs = max(1, time.Since(inboundStart).Microseconds())

			if len(res.Codes) > 0 {
				s.logger.Warn("JaguarGate guard triggered",
					slog.String("status", res.Status),
					slog.String("severity", res.Severity),
					slog.String("codes", strings.Join(res.Codes, ",")),
					slog.String("path", r.URL.Path),
				)
			}

			if res.Blocked {
				s.metrics.RecordRequest(res.Status, res.Codes, res.PrunedTools, inboundLatencyUs)
				s.webhooks.Enqueue(telemetry.WebhookEvent{
					Status:      res.Status,
					Severity:    res.Severity,
					Codes:       res.Codes,
					Path:        r.URL.Path,
					PrunedTools: res.PrunedTools,
				}, cfg.Telemetry.Webhooks)

				if cfg.Telemetry.WarningFlags.EmitHTTPHeaders {
					w.Header().Set("X-JaguarGate-Status", res.Status)
					w.Header().Set("X-JaguarGate-Severity", res.Severity)
					w.Header().Set("X-JaguarGate-Codes", strings.Join(res.Codes, ","))
					w.Header().Set("X-JaguarGate-Latency-Us", strconv.FormatInt(inboundLatencyUs, 10))
				}
				w.Header().Set("Content-Type", "application/json")
				statusCode := http.StatusForbidden
				if res.StateFailure {
					statusCode = http.StatusServiceUnavailable
				} else if slices.Contains(res.Codes, config.CodeCFGResourceLimit) && res.Severity == "CONFIG_WARNING" {
					statusCode = http.StatusTooManyRequests
				}
				w.WriteHeader(statusCode)
				_, _ = w.Write(marshalAPIError("", config.T(cfg.Core.Language, config.MsgRequestBlocked), strings.Join(res.Codes, ",")))
				return
			}

			r.Body = io.NopCloser(bytes.NewReader(res.ModifiedBody))
			r.ContentLength = int64(len(res.ModifiedBody))
			r.Header.Set("Content-Length", strconv.Itoa(len(res.ModifiedBody)))
			r = r.WithContext(context.WithValue(r.Context(), ctxInspectionKey{}, res))
		} else {
			r.Body = http.NoBody
			inboundLatencyUs = max(1, time.Since(inboundStart).Microseconds())
		}

		ctx := context.WithValue(r.Context(), ctxConfigSnapKey{}, cfg)
		ctx = context.WithValue(ctx, ctxInboundLatencyUsKey{}, inboundLatencyUs)
		ctx = context.WithValue(ctx, ctxUpstreamStartTimeKey{}, time.Now())
		r = r.WithContext(ctx)

		s.proxy.ServeHTTP(w, r)
	})

	return mux
}

func filterLLMResponseToolLoops(rawResp []byte, sessionID string, cb *state.CircuitBreaker, cfg *config.Config, inboundRes *guards.InspectionResult) []byte {
	if len(rawResp) == 0 || cb == nil {
		return rawResp
	}
	var payload map[string]any
	if err := json.Unmarshal(rawResp, &payload); err != nil {
		return rawResp
	}
	isShadow := cfg.Core.Mode == "shadow"
	modified := false

	if choices, ok := payload["choices"].([]any); ok {
		for i, chItem := range choices {
			chMap, ok := chItem.(map[string]any)
			if !ok {
				continue
			}
			if msgMap, ok := chMap["message"].(map[string]any); ok {
				if rawTools, ok := msgMap["tool_calls"].([]any); ok && len(rawTools) > 0 {
					kept, codes, pruned := cb.FilterLoopingToolCalls(sessionID, rawTools, cfg.Whitelist.CircuitBreaker, isShadow)
					inboundRes.PrunedTools += pruned
					for _, c := range codes {
						if !slices.Contains(inboundRes.Codes, c) {
							inboundRes.Codes = append(inboundRes.Codes, c)
						}
					}
					if !isShadow && pruned > 0 {
						modified = true
						if len(kept) > 0 {
							msgMap["tool_calls"] = kept
						} else {
							delete(msgMap, "tool_calls")
							if chMap["finish_reason"] == "tool_calls" {
								chMap["finish_reason"] = "stop"
							}
						}
						chMap["message"] = msgMap
						choices[i] = chMap
					}
				}
			}
		}
	}

	if modified {
		if updated, err := json.Marshal(payload); err == nil {
			return updated
		}
	}
	return rawResp
}

// Start launches the configured HTTP, Unix Domain Socket, RPC, and Prometheus Metrics listeners concurrently.
func (s *GatewayServer) Start(ctx context.Context) error {
	cfg := s.cfgMgr.Get()
	handler := s.Handler()

	readTimeout := time.Duration(cfg.Network.Ingress.HTTP.ReadTimeoutMs) * time.Millisecond
	writeTimeout := time.Duration(cfg.Network.Ingress.HTTP.WriteTimeoutMs) * time.Millisecond

	errCh := make(chan error, 4)
	var wg sync.WaitGroup

	if cfg.Network.Ingress.HTTP.Enabled {
		s.httpServer = &http.Server{
			Addr:              cfg.Network.Ingress.HTTP.ListenAddr,
			Handler:           handler,
			ReadHeaderTimeout: defaultReadHeaderTimeout,
			ReadTimeout:       readTimeout,
			WriteTimeout:      writeTimeout,
			IdleTimeout:       defaultIdleTimeout,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.logger.Info(config.T(cfg.Core.Language, config.MsgServerStarting,
				cfg.Network.Ingress.HTTP.ListenAddr, cfg.Network.Egress.UpstreamURL, cfg.Core.Mode))
			if err := s.httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("HTTP listener error: %w", err)
			}
		}()
	}

	if cfg.Network.Ingress.UnixSocket.Enabled {
		sockPath := cfg.Network.Ingress.UnixSocket.SocketPath
		s.udsPath = sockPath
		_ = os.Remove(sockPath)

		listener, err := net.Listen("unix", sockPath)
		if err != nil {
			return fmt.Errorf("unix socket listen (%s): %w", sockPath, err)
		}

		modeVal, err := strconv.ParseUint(cfg.Network.Ingress.UnixSocket.SocketMode, 8, 32)
		if err != nil || modeVal == 0 {
			modeVal = 0600
		}
		if err := os.Chmod(sockPath, os.FileMode(modeVal)); err != nil {
			_ = listener.Close()
			return fmt.Errorf("chmod unix socket: %w", err)
		}

		s.udsServer = &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: defaultReadHeaderTimeout,
			ReadTimeout:       readTimeout,
			WriteTimeout:      writeTimeout,
			IdleTimeout:       defaultIdleTimeout,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.logger.Info(config.T(cfg.Core.Language, config.MsgUDSStarting,
				sockPath, cfg.Network.Ingress.UnixSocket.SocketMode))
			if err := s.udsServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("UDS listener error: %w", err)
			}
		}()
	}

	if cfg.Network.Ingress.GRPC.Enabled && cfg.Network.Ingress.GRPC.ListenAddr != "" {
		s.rpcServer = &http.Server{
			Addr:              cfg.Network.Ingress.GRPC.ListenAddr,
			Handler:           s.buildRPCHandler(handler, cfg.Network.Ingress.GRPC),
			ReadHeaderTimeout: defaultReadHeaderTimeout,
			ReadTimeout:       readTimeout,
			WriteTimeout:      writeTimeout,
			IdleTimeout:       defaultIdleTimeout,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.rpcServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("RPC listener error: %w", err)
			}
		}()
	}

	if cfg.Telemetry.OpenTelemetry.Enabled && cfg.Telemetry.OpenTelemetry.PrometheusListen != "" {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("GET /metrics", s.metrics.Handler())
		s.metricsServer = &http.Server{
			Addr:              cfg.Telemetry.OpenTelemetry.PrometheusListen,
			Handler:           metricsMux,
			ReadHeaderTimeout: defaultReadHeaderTimeout,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       defaultIdleTimeout,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("Prometheus metrics listener error: %w", err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		s.logger.Info(config.T(cfg.Core.Language, config.MsgServerShutdown))
		shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		defer cancel()
		if s.httpServer != nil {
			_ = s.httpServer.Shutdown(shutdownCtx)
		}
		if s.udsServer != nil {
			_ = s.udsServer.Shutdown(shutdownCtx)
		}
		if s.rpcServer != nil {
			_ = s.rpcServer.Shutdown(shutdownCtx)
		}
		if s.metricsServer != nil {
			_ = s.metricsServer.Shutdown(shutdownCtx)
		}
		if s.sandbox != nil {
			_ = s.sandbox.Close(shutdownCtx)
		}
		if s.dynTransport != nil {
			s.dynTransport.CloseIdleConnections()
		}
		if s.udsPath != "" {
			_ = os.Remove(s.udsPath)
		}
		wg.Wait()
		return nil
	case err := <-errCh:
		return err
	}
}

func probeUpstream(egress config.EgressConfig) bool {
	if egress.UpstreamUnixSocket != "" {
		conn, err := net.DialTimeout("unix", egress.UpstreamUnixSocket, defaultUpstreamProbeTimeout)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}
	u, err := url.Parse(egress.UpstreamURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	conn, err := net.DialTimeout("tcp", host, defaultUpstreamProbeTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func writeJSONResponse(w http.ResponseWriter, statusCode int, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(statusCode)
	_, _ = w.Write(b)
}

func marshalAPIError(code, message, codesStr string) []byte {
	errObj := map[string]any{
		"message": message,
	}
	if code != "" {
		errObj["code"] = code
	}
	if codesStr != "" {
		errObj["codes"] = codesStr
	}
	b, err := json.Marshal(map[string]any{"error": errObj})
	if err != nil {
		return nil
	}
	return b
}

func isAllowedHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions,
		http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isExplicitLLMEndpoint(path string) bool {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(path), "/"))
	switch clean {
	case "/v1/chat/completions",
		"/chat/completions",
		"/v1/completions",
		"/completions",
		"/v1/messages",
		"/messages",
		"/api/chat",
		"/api/generate",
		"/v1/embeddings",
		"/embeddings",
		"/v1/responses",
		"/responses":
		return true
	default:
		return false
	}
}

func extractSessionID(r *http.Request) string {
	if r == nil {
		return "default_session"
	}
	if sid := strings.TrimSpace(r.Header.Get("X-JaguarGate-Session-ID")); sid != "" {
		return sid
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return "default_session"
}

func (s *GatewayServer) buildRPCHandler(baseHandler http.Handler, grpcCfg config.GRPCIngressConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isGRPC := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/grpc")

		if grpcCfg.RequireAuth {
			// Extract token from metadata or HTTP headers
			token := ""
			authHeader := r.Header.Get("Authorization")
			if authHeader != "" {
				if after, ok := strings.CutPrefix(authHeader, "Bearer "); ok {
					token = strings.TrimSpace(after)
				} else {
					token = strings.TrimSpace(authHeader)
				}
			}
			if token == "" {
				token = strings.TrimSpace(r.Header.Get("grpc-metadata-authorization"))
			}
			if token == "" {
				token = strings.TrimSpace(r.Header.Get("X-API-Key"))
			}

			expectedToken := strings.TrimSpace(grpcCfg.AuthToken)
			if expectedToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(expectedToken)) != 1 {
				lang := ""
				if s.cfgMgr != nil {
					if snap := s.cfgMgr.Get(); snap != nil {
						lang = snap.Core.Language
					}
				}
				unauthMsg := config.T(lang, config.MsgGRPCUnauthenticated)
				if isGRPC {
					// Comply with standard gRPC over HTTP/2 status framing
					w.Header().Set("Content-Type", "application/grpc")
					w.Header().Set("Trailer", "Grpc-Status, Grpc-Message, X-JaguarGate-Codes")
					w.Header().Set("X-JaguarGate-Status", "BLOCKED")
					w.Header().Set("X-JaguarGate-Severity", "INTRUSION_ALERT")
					w.Header().Set("X-JaguarGate-Codes", config.CodeSECPromptInjection)
					w.WriteHeader(http.StatusOK)
					w.Header().Set("Grpc-Status", "16") // 16 = UNAUTHENTICATED
					w.Header().Set("Grpc-Message", unauthMsg)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-JaguarGate-Status", "BLOCKED")
				w.Header().Set("X-JaguarGate-Severity", "INTRUSION_ALERT")
				w.Header().Set("X-JaguarGate-Codes", config.CodeSECPromptInjection)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write(marshalAPIError("unauthenticated", unauthMsg, ""))
				return
			}
		}

		if isGRPC {
			w.Header().Set("Trailer", "Grpc-Status, Grpc-Message, X-JaguarGate-Status, X-JaguarGate-Codes")
		}

		baseHandler.ServeHTTP(w, r)
	})
}

// dynamicTransport wraps http.Transport, dynamically reloading TLS, Unix socket, and connection pool
// configurations atomically per request snapshot without requiring a server restart (JG-HOT-RELOAD).
type dynamicTransport struct {
	mu        sync.RWMutex
	cfgMgr    *config.Manager
	dialer    *net.Dialer
	cacheKey  string
	transport *http.Transport
}

func newDynamicTransport(cfgMgr *config.Manager, dialer *net.Dialer) *dynamicTransport {
	dt := &dynamicTransport{
		cfgMgr: cfgMgr,
		dialer: dialer,
	}
	snap := cfgMgr.Get()
	dt.updateTransportLocked(snap)
	return dt
}

func (dt *dynamicTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	reqCfg, ok := req.Context().Value(ctxConfigSnapKey{}).(*config.Config)
	if !ok || reqCfg == nil {
		reqCfg = dt.cfgMgr.Get()
	}

	key := fmt.Sprintf("%v:%s:%d:%d",
		reqCfg.Network.Egress.TLSVerify,
		reqCfg.Network.Egress.UpstreamUnixSocket,
		reqCfg.Network.Egress.KeepAlivePoolSize,
		reqCfg.Network.Egress.IdleConnTimeoutSec,
	)

	dt.mu.RLock()
	currentKey := dt.cacheKey
	t := dt.transport
	dt.mu.RUnlock()

	if currentKey != key {
		dt.mu.Lock()
		if dt.cacheKey != key {
			if dt.transport != nil {
				dt.transport.CloseIdleConnections()
			}
			dt.updateTransportLocked(reqCfg)
		}
		t = dt.transport
		dt.mu.Unlock()
	}

	return t.RoundTrip(req)
}

func (dt *dynamicTransport) updateTransportLocked(cfg *config.Config) {
	poolSize := cfg.Network.Egress.KeepAlivePoolSize
	if poolSize <= 0 {
		poolSize = 100
	}
	idleTimeout := cfg.Network.Egress.IdleConnTimeoutSec
	if idleTimeout <= 0 {
		idleTimeout = 90
	}

	t := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dt.dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          poolSize,
		MaxIdleConnsPerHost:   poolSize,
		IdleConnTimeout:       time.Duration(idleTimeout) * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	if cfg.Network.Egress.UpstreamUnixSocket != "" {
		sockPath := cfg.Network.Egress.UpstreamUnixSocket
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dt.dialer.DialContext(ctx, "unix", sockPath)
		}
	}
	dt.transport = t
	dt.cacheKey = fmt.Sprintf("%v:%s:%d:%d",
		cfg.Network.Egress.TLSVerify,
		cfg.Network.Egress.UpstreamUnixSocket,
		cfg.Network.Egress.KeepAlivePoolSize,
		cfg.Network.Egress.IdleConnTimeoutSec,
	)
}

func (dt *dynamicTransport) CloseIdleConnections() {
	dt.mu.Lock()
	defer dt.mu.Unlock()
	if dt.transport != nil {
		dt.transport.CloseIdleConnections()
	}
}

func (dt *dynamicTransport) getCachedKey() string {
	dt.mu.RLock()
	defer dt.mu.RUnlock()
	return dt.cacheKey
}
