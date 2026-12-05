package stream

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/andrewbraga1/jaguargate/internal/config"
	"github.com/andrewbraga1/jaguargate/internal/guards"
)

const (
	piiOpenPrefix   = "\x3cJG_PII_"
	maxSSELineBytes = 1024 * 1024 // 1MB cap on un-newlined SSE buffer to prevent OOM DoS
)

// StreamCompleteFunc is invoked once when the SSE stream finishes or halts, reporting final telemetry.
type StreamCompleteFunc func(status, severity string, codes []string, prunedTools int)

const (
	maxTrackersPerStream = 32
	maxToolArgsBytes     = 256 * 1024 // 256 KB per tool call to prevent unbounded memory exhaustion
)

type streamToolCallTracker struct {
	toolName    string
	isPruned    bool
	rawArgs     strings.Builder
	argHoldback string
	argUTF8Rem  []byte
	pemState    guards.PEMStreamState
	domainFail  bool
}

// SSEInspector wraps an upstream HTTP response body (io.ReadCloser) to inspect Server-Sent Events
// in real time using a Rune-Aware UTF-8 Sliding Holdback Window.
type SSEInspector struct {
	upstream    io.ReadCloser
	cfg         *config.Config
	vault       *guards.PIIVault
	sessionID   string
	canaryToken string
	trailers    http.Header
	onComplete  StreamCompleteFunc

	rawBuf          bytes.Buffer
	outBuf          bytes.Buffer
	holdback        string // Rune-safe holdback buffer for cross-chunk tokens
	utf8Rem         []byte // Holds incomplete multi-byte UTF-8 sequences split across TCP reads
	pemState        guards.PEMStreamState
	codes           []string
	status          string
	severity        string
	prunedTools     int
	prunedToolNames []string
	halted          bool
	eofReached   bool
	reported         bool
	isAnthropic      bool
	isNDJSON         bool
	ollamaFormat     string // "chat" (/api/chat) or "generate" (/api/generate)
	pendingEventLine string // Buffers "event: ..." line until corresponding data: is validated
	toolTrackers     map[int]*streamToolCallTracker
}

// NewSSEInspector creates a streaming SSE inspector wrapping the upstream response body.
func NewSSEInspector(
	upstream io.ReadCloser,
	cfg *config.Config,
	vault *guards.PIIVault,
	inbound guards.InspectionResult,
	trailers http.Header,
) *SSEInspector {
	status := inbound.Status
	severity := inbound.Severity
	if status == "" {
		status = "CLEAN"
		severity = "NONE"
	}
	sessID := inbound.SessionID
	if sessID == "" {
		sessID = "default_session"
	}
	return &SSEInspector{
		upstream:    upstream,
		cfg:         cfg,
		vault:       vault,
		sessionID:   sessID,
		canaryToken: inbound.CanaryToken,
		trailers:    trailers,
		codes:           slices.Clone(inbound.Codes),
		status:          status,
		severity:        severity,
		prunedTools:     inbound.PrunedTools,
		prunedToolNames: slices.Clone(inbound.PrunedToolNames),
		toolTrackers:    make(map[int]*streamToolCallTracker),
	}
}

// SetOnComplete registers a callback executed once when the SSE stream terminates or is halted.
func (s *SSEInspector) SetOnComplete(fn StreamCompleteFunc) {
	s.onComplete = fn
}

// TrackerCount returns the active number of per-stream tool-call trackers (bounded by maxTrackersPerStream).
func (s *SSEInspector) TrackerCount() int {
	return len(s.toolTrackers)
}

// Read implements io.Reader, processing complete SSE lines and flushing sanitized tokens immediately.
func (s *SSEInspector) Read(p []byte) (int, error) {
	for s.outBuf.Len() == 0 {
		if s.halted || s.eofReached {
			return 0, io.EOF
		}

		var chunk [4096]byte
		n, err := s.upstream.Read(chunk[:])
		if n > 0 {
			s.rawBuf.Write(chunk[:n])
			s.processAvailableLines(false)
		}

		if err != nil {
			if err == io.EOF {
				s.eofReached = true
				s.processAvailableLines(true)
				s.finalizeStream()
				if s.outBuf.Len() > 0 {
					break
				}
				return 0, io.EOF
			}
			return 0, err
		}
	}

	return s.outBuf.Read(p)
}

// Close closes the underlying upstream body and ensures final telemetry is reported.
func (s *SSEInspector) Close() error {
	s.reportCompletion()
	return s.upstream.Close()
}

func (s *SSEInspector) processAvailableLines(flushAll bool) {
	for !s.halted {
		data := s.rawBuf.Bytes()
		nlIdx := bytes.IndexByte(data, '\n')
		if nlIdx == -1 {
			if (flushAll && len(data) > 0) || len(data) >= maxSSELineBytes {
				line := string(data)
				s.rawBuf.Reset()
				s.handleSSELine(line)
			}
			return
		}

		line := string(data[:nlIdx+1])
		s.rawBuf.Next(nlIdx + 1)
		s.handleSSELine(line)
	}
}

func (s *SSEInspector) handleSSELine(line string) {
	trimmed := strings.TrimSpace(line)

	// Single-pass prefix check: support standard SSE ("data: ...") and Ollama NDJSON ("{...}")
	rawPayload, isDataLine := strings.CutPrefix(trimmed, "data:")
	isNDJSON := false
	if !isDataLine && strings.HasPrefix(trimmed, "{") {
		rawPayload = trimmed
		isNDJSON = true
		s.isNDJSON = true
	}
	// Buffer event: line to pair atomically with data: line (prevents orphan event headers on pruned tools)
	if strings.HasPrefix(trimmed, "event:") {
		s.pendingEventLine = line
		return
	}
	if trimmed == "" || (!isDataLine && !isNDJSON) {
		if s.pendingEventLine != "" {
			s.outBuf.WriteString(s.pendingEventLine)
			s.pendingEventLine = ""
		}
		s.outBuf.WriteString(line)
		return
	}

	payloadStr := strings.TrimSpace(rawPayload)
	isShadow := s.cfg != nil && s.cfg.Core.Mode == "shadow"

	// Check for stream completion marker: data: [DONE]
	if payloadStr == "[DONE]" {
		if !s.halted {
			s.flushPendingHoldbacks()
			if s.halted {
				return
			}
		}

		s.emitWarningEventIfNeeded()
		if s.pendingEventLine != "" {
			s.outBuf.WriteString(s.pendingEventLine)
			s.pendingEventLine = ""
		}
		s.outBuf.WriteString(line)
		s.populateTrailers()
		s.reportCompletion()
		return
	}

	// Parse JSON delta chunk (OpenAI / Anthropic / Ollama / LiteLLM SSE format)
	var eventObj map[string]any
	if err := json.Unmarshal([]byte(payloadStr), &eventObj); err != nil {
		outText, shouldEmit := s.inspectStreamFragment(payloadStr)
		if s.halted {
			return
		}
		if shouldEmit {
			if s.pendingEventLine != "" {
				s.outBuf.WriteString(s.pendingEventLine)
				s.pendingEventLine = ""
			}
			if isNDJSON {
				s.outBuf.WriteString(outText)
				s.outBuf.WriteByte('\n')
			} else {
				s.outBuf.WriteString("data: ")
				s.outBuf.WriteString(outText)
				s.outBuf.WriteByte('\n')
			}
		}
		return
	}

	if _, ok := eventObj["delta"].(map[string]any); ok && eventObj["choices"] == nil {
		s.isAnthropic = true
	}
	if typeStr, _ := eventObj["type"].(string); strings.HasPrefix(typeStr, "content_block_") || typeStr == "message_start" {
		s.isAnthropic = true
	}

	modified := false

	// 1. OpenAI / LiteLLM / vLLM format: choices[].delta.content & choices[].delta.tool_calls
	if choices, ok := eventObj["choices"].([]any); ok {
		for i, chItem := range choices {
			chMap, ok := chItem.(map[string]any)
			if !ok {
				continue
			}
			if deltaMap, ok := chMap["delta"].(map[string]any); ok {
				// 1a. Inspect streaming token text inside delta.content
				if tokenStr, ok := deltaMap["content"].(string); ok && tokenStr != "" {
					safeText, shouldEmit := s.inspectStreamFragment(tokenStr)
					if s.halted {
						return
					}
					if !isShadow && (!shouldEmit || safeText != tokenStr) {
						deltaMap["content"] = safeText
						modified = true
					}
				}

				// 1b. Inspect streaming delta.tool_calls across fragmented chunks
				if rawTools, ok := deltaMap["tool_calls"].([]any); ok && len(rawTools) > 0 {
					var keptTools []any
					toolsMutated := false
					for _, rawTool := range rawTools {
						toolMap, ok := rawTool.(map[string]any)
						if !ok {
							keptTools = append(keptTools, rawTool)
							continue
						}

						tcIdx := 0
						if idxVal, ok := toolMap["index"].(float64); ok {
							tcIdx = int(idxVal)
						}

						tracker, exists := s.toolTrackers[tcIdx]
						if !exists {
							if len(s.toolTrackers) >= maxTrackersPerStream {
								s.recordCode(config.CodeCFGResourceLimit)
								tracker = &streamToolCallTracker{isPruned: true}
							} else {
								tracker = &streamToolCallTracker{}
								s.toolTrackers[tcIdx] = tracker
							}
						}

						fnMap, _ := toolMap["function"].(map[string]any)
						if fnMap != nil {
							if nameStr, ok := fnMap["name"].(string); ok && nameStr != "" {
								tracker.toolName = nameStr
								if s.cfg.Whitelist.EnforceToolWhitelist && !guards.IsToolAllowed(nameStr, s.cfg.Whitelist.AllowedTools) {
									if !tracker.isPruned {
										tracker.isPruned = true
										s.prunedTools++
										s.recordPrunedToolName(nameStr)
										s.recordCode(config.CodeCFGToolUnauthorized)
									}
								}
							}

							if argsChunk, ok := fnMap["arguments"].(string); ok && argsChunk != "" {
								if tracker.rawArgs.Len()+len(argsChunk) > maxToolArgsBytes {
									s.recordCode(config.CodeCFGResourceLimit)
									tracker.isPruned = true
									toolsMutated = true
								} else {
									tracker.rawArgs.WriteString(argsChunk)
								}
							}
						}

						if tracker.isPruned {
							toolsMutated = true
							if isShadow {
								keptTools = append(keptTools, toolMap)
							}
							continue
						}

						// Check domain rules AND Active Secret DLP / PII restoration on tool arguments
						if fnMap != nil {
							if argsChunk, ok := fnMap["arguments"].(string); ok && argsChunk != "" {
								workingChunk := argsChunk
								if len(s.cfg.Whitelist.AllowedDomains) > 0 {
									accumulated := tracker.rawArgs.String()
									_, violated := guards.SanitizeDomainsInText(accumulated, s.cfg.Whitelist.AllowedDomains, isShadow)
									if violated || tracker.domainFail {
										if !tracker.domainFail {
											tracker.domainFail = true
											s.recordCode(config.CodeCFGDomainBlocked)
										}
										if !isShadow {
											cleanedChunk, vChunk := guards.SanitizeDomainsInText(workingChunk, s.cfg.Whitelist.AllowedDomains, isShadow)
											if vChunk {
												workingChunk = cleanedChunk
											} else if tracker.domainFail {
												workingChunk = stripDomainTail(workingChunk)
											}
										}
									}
								}

								safeArgs, _ := s.inspectToolArgStreamFragment(tracker, workingChunk)
								if s.halted {
									return
								}
								if !isShadow && safeArgs != argsChunk {
									fnMap["arguments"] = safeArgs
									toolMap["function"] = fnMap
									toolsMutated = true
								}
							}
						}

						keptTools = append(keptTools, toolMap)
					}

					if toolsMutated || len(keptTools) != len(rawTools) {
						modified = true
						if len(keptTools) > 0 {
							deltaMap["tool_calls"] = keptTools
						} else {
							delete(deltaMap, "tool_calls")
						}
					}
				}
				chMap["delta"] = deltaMap
			}
			// Flush any held-back tool argument tails before emitting finish_reason chunk
			if fr, hasFR := chMap["finish_reason"].(string); hasFR && fr != "" && !s.halted {
				s.flushOpenAIToolTrackers()
				if s.halted {
					return
				}
			}
			choices[i] = chMap
		}
		eventObj["choices"] = choices
	}

	// 2. Anthropic SSE format: delta.text
	if deltaMap, ok := eventObj["delta"].(map[string]any); ok {
		if tokenStr, ok := deltaMap["text"].(string); ok && tokenStr != "" {
			safeText, shouldEmit := s.inspectStreamFragment(tokenStr)
			if s.halted {
				return
			}
			if !isShadow && (!shouldEmit || safeText != tokenStr) {
				deltaMap["text"] = safeText
				eventObj["delta"] = deltaMap
				modified = true
			}
		}
	}

	// 2b. Anthropic SSE format: content_block_start (text & tool_use, JG-03)
	if typeStr, _ := eventObj["type"].(string); typeStr == "content_block_start" {
		idx := 0
		if fIdx, ok := eventObj["index"].(float64); ok {
			idx = int(fIdx)
		}
		if cbMap, ok := eventObj["content_block"].(map[string]any); ok {
			cbType, _ := cbMap["type"].(string)
			if cbTxt, ok := cbMap["text"].(string); ok && cbTxt != "" {
				safeText, shouldEmit := s.inspectStreamFragment(cbTxt)
				if s.halted {
					return
				}
				if !isShadow && (!shouldEmit || safeText != cbTxt) {
					cbMap["text"] = safeText
					eventObj["content_block"] = cbMap
					modified = true
				}
			}
			if cbType == "tool_use" {
				toolName, _ := cbMap["name"].(string)
				tracker := &streamToolCallTracker{toolName: toolName}
				if s.cfg.Whitelist.EnforceToolWhitelist && !guards.IsToolAllowed(toolName, s.cfg.Whitelist.AllowedTools) {
					tracker.isPruned = true
					s.prunedTools++
					s.recordPrunedToolName(toolName)
					s.recordCode(config.CodeCFGToolUnauthorized)
				}
				if _, exists := s.toolTrackers[idx]; !exists {
					if len(s.toolTrackers) >= maxTrackersPerStream {
						s.recordCode(config.CodeCFGResourceLimit)
						tracker.isPruned = true
					} else {
						s.toolTrackers[idx] = tracker
					}
				} else {
					s.toolTrackers[idx] = tracker
				}

				if tracker.isPruned && !isShadow {
					s.pendingEventLine = ""
					return
				}

				// Inspect pre-populated initial tool_use input if non-empty
				if rawInput, hasInput := cbMap["input"]; hasInput && rawInput != nil {
					wrapped := []any{map[string]any{"function": map[string]any{"arguments": rawInput}}}
					sanTools, dlpCodes, leaked, dlpMut := guards.SanitizeOutputToolCallsSlice(wrapped, s.sessionID, s.canaryToken, s.cfg, s.vault)
					for _, c := range dlpCodes {
						s.recordCode(c)
					}
					if leaked {
						s.haltOnCanaryLeak()
						return
					}
					if dlpMut && !isShadow && len(sanTools) == 1 {
						if tMap, ok := sanTools[0].(map[string]any); ok {
							if fnMap, ok := tMap["function"].(map[string]any); ok {
								cbMap["input"] = fnMap["arguments"]
								eventObj["content_block"] = cbMap
								modified = true
							}
						}
					}
				}
			}
		}
	}

	// 2c. Anthropic SSE format: content_block_delta with input_json_delta (JG-03 & GLOBAL-06)
	if typeStr, _ := eventObj["type"].(string); typeStr == "content_block_delta" {
		idx := 0
		if fIdx, ok := eventObj["index"].(float64); ok {
			idx = int(fIdx)
		}
		if deltaMap, ok := eventObj["delta"].(map[string]any); ok {
			if deltaType, _ := deltaMap["type"].(string); deltaType == "input_json_delta" {
				tracker, exists := s.toolTrackers[idx]
				if !exists && len(s.toolTrackers) >= maxTrackersPerStream {
					// Enforce per-stream tracker ceiling regardless of mode (including shadow)
					s.recordCode(config.CodeCFGResourceLimit)
					if !isShadow {
						s.pendingEventLine = ""
						return
					}
					if s.pendingEventLine != "" {
						s.outBuf.WriteString(s.pendingEventLine)
						s.pendingEventLine = ""
					}
					s.outBuf.WriteString(line)
					return
				}
				if exists && tracker.isPruned && !isShadow {
					s.pendingEventLine = ""
					return
				}
				if partialJSON, ok := deltaMap["partial_json"].(string); ok && partialJSON != "" {
					if !exists {
						tracker = &streamToolCallTracker{}
						s.toolTrackers[idx] = tracker
						exists = true
					}
					if exists {
						if tracker.rawArgs.Len()+len(partialJSON) > maxToolArgsBytes {
							s.recordCode(config.CodeCFGResourceLimit)
							tracker.isPruned = true
							if !isShadow {
								s.pendingEventLine = ""
								return
							}
						} else {
							tracker.rawArgs.WriteString(partialJSON)
						}

						workingJSON := partialJSON
						if len(s.cfg.Whitelist.AllowedDomains) > 0 {
							accumulated := tracker.rawArgs.String()
							_, violated := guards.SanitizeDomainsInText(accumulated, s.cfg.Whitelist.AllowedDomains, isShadow)
							if violated || tracker.domainFail {
								if !tracker.domainFail {
									tracker.domainFail = true
									s.recordCode(config.CodeCFGDomainBlocked)
								}
								if !isShadow {
									cleanedChunk, vChunk := guards.SanitizeDomainsInText(workingJSON, s.cfg.Whitelist.AllowedDomains, isShadow)
									if vChunk {
										workingJSON = cleanedChunk
									} else if tracker.domainFail {
										workingJSON = stripDomainTail(workingJSON)
									}
								}
							}
						}

						safeJSON, _ := s.inspectToolArgStreamFragment(tracker, workingJSON)
						if s.halted {
							return
						}
						if !isShadow && safeJSON != partialJSON {
							deltaMap["partial_json"] = safeJSON
							eventObj["delta"] = deltaMap
							modified = true
						}
					}
				}
			}
		}
	}

	// 2d. Anthropic SSE format: content_block_stop (R3)
	if typeStr, _ := eventObj["type"].(string); typeStr == "content_block_stop" {
		idx := 0
		if fIdx, ok := eventObj["index"].(float64); ok {
			idx = int(fIdx)
		}
		tracker, exists := s.toolTrackers[idx]
		if (exists && tracker.isPruned) || (!exists && len(s.toolTrackers) >= maxTrackersPerStream) {
			if !isShadow {
				s.pendingEventLine = ""
				return
			}
		}
		if exists && !tracker.isPruned && !s.halted {
			s.flushAnthropicToolTracker(idx, tracker)
			if s.halted {
				return
			}
		}
	}

	// Track Ollama NDJSON format (/api/chat vs /api/generate) (R4)
	if isNDJSON {
		if _, hasMsg := eventObj["message"]; hasMsg {
			s.ollamaFormat = "chat"
		}
		if _, hasResp := eventObj["response"]; hasResp {
			s.ollamaFormat = "generate"
		}
	}

	// 3. Ollama / Custom SSE formats: message.content, response, or token fields
	if msgMap, ok := eventObj["message"].(map[string]any); ok {
		if tokenStr, ok := msgMap["content"].(string); ok && tokenStr != "" {
			safeText, shouldEmit := s.inspectStreamFragment(tokenStr)
			if s.halted {
				return
			}
			if !isShadow && (!shouldEmit || safeText != tokenStr) {
				msgMap["content"] = safeText
				eventObj["message"] = msgMap
				modified = true
			}
		}
		if rawTools, ok := msgMap["tool_calls"].([]any); ok && len(rawTools) > 0 {
			activeTools := rawTools
			if s.cfg.Whitelist.EnforceToolWhitelist {
				keptTools, toolCodes, prunedNames := guards.SanitizeToolCallsSliceDetailed(rawTools, s.cfg.Whitelist, isShadow)
				pruned := len(prunedNames)
				s.prunedTools += pruned
				for _, name := range prunedNames {
					s.recordPrunedToolName(name)
				}
				for _, c := range toolCodes {
					s.recordCode(c)
				}
				if !isShadow && (pruned > 0 || len(toolCodes) > 0) {
					modified = true
					activeTools = keptTools
				}
			}
			if len(activeTools) > 0 {
				sanTools, dlpCodes, leaked, dlpMut := guards.SanitizeOutputToolCallsSlice(activeTools, s.sessionID, s.canaryToken, s.cfg, s.vault)
				for _, c := range dlpCodes {
					s.recordCode(c)
				}
				if leaked {
					s.haltOnCanaryLeak()
					return
				}
				if dlpMut && !isShadow {
					activeTools = sanTools
					modified = true
				}
			}
			if modified && !isShadow {
				if len(activeTools) > 0 {
					msgMap["tool_calls"] = activeTools
				} else {
					delete(msgMap, "tool_calls")
				}
				eventObj["message"] = msgMap
			}
		}
	}
	if rawTools, ok := eventObj["tool_calls"].([]any); ok && len(rawTools) > 0 {
		activeTools := rawTools
		if s.cfg.Whitelist.EnforceToolWhitelist {
			keptTools, toolCodes, prunedNames := guards.SanitizeToolCallsSliceDetailed(rawTools, s.cfg.Whitelist, isShadow)
			pruned := len(prunedNames)
			s.prunedTools += pruned
			for _, name := range prunedNames {
				s.recordPrunedToolName(name)
			}
			for _, c := range toolCodes {
				s.recordCode(c)
			}
			if !isShadow && (pruned > 0 || len(toolCodes) > 0) {
				modified = true
				activeTools = keptTools
			}
		}
		if len(activeTools) > 0 {
			sanTools, dlpCodes, leaked, dlpMut := guards.SanitizeOutputToolCallsSlice(activeTools, s.sessionID, s.canaryToken, s.cfg, s.vault)
			for _, c := range dlpCodes {
				s.recordCode(c)
			}
			if leaked {
				s.haltOnCanaryLeak()
				return
			}
			if dlpMut && !isShadow {
				activeTools = sanTools
				modified = true
			}
		}
		if modified && !isShadow {
			if len(activeTools) > 0 {
				eventObj["tool_calls"] = activeTools
			} else {
				delete(eventObj, "tool_calls")
			}
		}
	}
	for _, topField := range []string{"response", "token", "text"} {
		if tokenStr, ok := eventObj[topField].(string); ok && tokenStr != "" {
			safeText, shouldEmit := s.inspectStreamFragment(tokenStr)
			if s.halted {
				return
			}
			if !isShadow && (!shouldEmit || safeText != tokenStr) {
				eventObj[topField] = safeText
				modified = true
			}
		}
	}

	// In Ollama NDJSON, if this chunk marks done: true, flush any trailing holdback into this chunk directly (R4)
	if isNDJSON {
		if doneVal, ok := eventObj["done"].(bool); ok && doneVal {
			if s.holdback != "" && !s.halted {
				cleaned, codes, leaked := guards.SanitizeOutputTextWithSession(s.sessionID, s.holdback, s.canaryToken, s.cfg, s.vault)
				s.holdback = ""
				for _, c := range codes {
					s.recordCode(c)
				}
				if leaked {
					s.haltOnCanaryLeak()
					return
				}
				if cleaned != "" {
					if msgMap, ok := eventObj["message"].(map[string]any); ok {
						curContent, _ := msgMap["content"].(string)
						msgMap["content"] = curContent + cleaned
						eventObj["message"] = msgMap
						modified = true
					} else if curResp, ok := eventObj["response"].(string); ok {
						eventObj["response"] = curResp + cleaned
						modified = true
					}
				}
			}
		}
	}

	if modified {
		if encoded, err := json.Marshal(eventObj); err == nil {
			if s.pendingEventLine != "" {
				s.outBuf.WriteString(s.pendingEventLine)
				s.pendingEventLine = ""
			}
			if isNDJSON {
				s.outBuf.Write(encoded)
				s.outBuf.WriteByte('\n')
			} else {
				s.outBuf.WriteString("data: ")
				s.outBuf.Write(encoded)
				s.outBuf.WriteByte('\n')
			}
			return
		}
	}

	if s.pendingEventLine != "" {
		s.outBuf.WriteString(s.pendingEventLine)
		s.pendingEventLine = ""
	}
	s.outBuf.WriteString(line)
}

// inspectStreamFragment combines the incoming token with the Rune-Aware Holdback Window
// so split tokens (PII Vault tokens, Canary markers, Markdown image trackers, PEM blocks) across chunk boundaries are caught.
func (s *SSEInspector) inspectStreamFragment(fragment string) (string, bool) {
	rawBytes := append(s.utf8Rem, []byte(fragment)...)
	validBytes, remBytes := splitCompleteUTF8(rawBytes)
	s.utf8Rem = nil
	if len(remBytes) > 0 {
		s.utf8Rem = bytes.Clone(remBytes)
	}

	combined := s.holdback + string(validBytes)
	s.holdback = ""

	isShadow := s.cfg != nil && s.cfg.Core.Mode == "shadow"
	if s.cfg != nil && s.cfg.Guards.PIIVault.Enabled && !s.cfg.Guards.PIIVault.RestoreSecrets {
		pemRepl := config.T(s.cfg.Core.Language, config.MsgRestrictedSecret)
		if isShadow {
			pemRepl = ""
		}
		cleanedPEM, pemHit := guards.StripStreamingPEM(combined, &s.pemState, pemRepl, false)
		if pemHit {
			s.recordCode(config.CodeSECOutputDLP)
			if !isShadow {
				combined = cleanedPEM
			}
		}
		if s.pemState.Active && !isShadow {
			return combined, true
		}
	}

	maxWindowRunes := s.cfg.Guards.OutputSanitizer.SlidingWindowRunes
	if maxWindowRunes <= 0 {
		maxWindowRunes = 64
	}

	inspectPart, preHold := splitPreSanitizeHoldback(combined, s.canaryToken, s.cfg, maxWindowRunes)
	cleaned, codes, leaked := guards.SanitizeOutputTextWithSession(s.sessionID, inspectPart, s.canaryToken, s.cfg, s.vault)
	for _, c := range codes {
		s.recordCode(c)
	}
	if leaked {
		s.haltOnCanaryLeak()
		return "", false
	}

	safeEmit, postHold := splitHoldbackSuffix(cleaned, s.canaryToken, false, maxWindowRunes)
	s.holdback = postHold + preHold

	return safeEmit, true
}

func (s *SSEInspector) inspectToolArgStreamFragment(tracker *streamToolCallTracker, fragment string) (string, bool) {
	rawBytes := append(tracker.argUTF8Rem, []byte(fragment)...)
	validBytes, remBytes := splitCompleteUTF8(rawBytes)
	tracker.argUTF8Rem = nil
	if len(remBytes) > 0 {
		tracker.argUTF8Rem = bytes.Clone(remBytes)
	}

	combined := tracker.argHoldback + string(validBytes)
	tracker.argHoldback = ""

	maxWindowRunes := s.cfg.Guards.OutputSanitizer.SlidingWindowRunes
	if maxWindowRunes <= 0 {
		maxWindowRunes = 64
	}

	inspectPart, preHold := combined, ""
	if !tracker.pemState.Active {
		inspectPart, preHold = splitPreSanitizeHoldback(combined, s.canaryToken, s.cfg, maxWindowRunes)
	}
	cleaned, codes, leaked := guards.SanitizeOutputToolArgChunk(s.sessionID, inspectPart, s.canaryToken, s.cfg, s.vault, &tracker.pemState)
	for _, c := range codes {
		s.recordCode(c)
	}
	if leaked {
		s.haltOnCanaryLeak()
		return "", false
	}

	isShadow := s.cfg != nil && s.cfg.Core.Mode == "shadow"
	if tracker.pemState.Active && !isShadow {
		tracker.argHoldback = preHold
		return cleaned, true
	}

	safeEmit, postHold := splitHoldbackSuffix(cleaned, s.canaryToken, false, maxWindowRunes)
	tracker.argHoldback = postHold + preHold

	return safeEmit, true
}

func (s *SSEInspector) haltOnCanaryLeak() {
	s.halted = true
	s.status = "BLOCKED"
	s.severity = "INTRUSION_ALERT"

	lang := ""
	if s.cfg != nil {
		lang = s.cfg.Core.Language
	}
	s.emitSyntheticDeltaChunk(config.T(lang, config.MsgCanaryHalted))

	s.emitWarningEventIfNeeded()
	if s.isAnthropic {
		errEvent := map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "invalid_request_error",
				"message": config.T(lang, config.MsgCanaryStreamError),
			},
		}
		if b, err := json.Marshal(errEvent); err == nil {
			s.outBuf.WriteString("event: error\ndata: ")
			s.outBuf.Write(b)
			s.outBuf.WriteString("\n\n")
		}
	} else if !s.isNDJSON {
		s.outBuf.WriteString("data: [DONE]\n\n")
	}
	s.populateTrailers()
	s.reportCompletion()
}

func (s *SSEInspector) emitSyntheticDeltaChunk(text string) {
	if s.isNDJSON {
		s.emitSyntheticNDJSONChunk(text, s.halted)
		return
	}
	if s.isAnthropic {
		chunk := map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{
				"type": "text_delta",
				"text": text,
			},
		}
		if b, err := json.Marshal(chunk); err == nil {
			s.outBuf.WriteString("event: content_block_delta\ndata: ")
			s.outBuf.Write(b)
			s.outBuf.WriteString("\n\n")
		}
		return
	}
	chunk := map[string]any{
		"choices": []any{
			map[string]any{
				"index": 0,
				"delta": map[string]any{"content": text},
			},
		},
	}
	if b, err := json.Marshal(chunk); err == nil {
		s.outBuf.WriteString("data: ")
		s.outBuf.Write(b)
		s.outBuf.WriteString("\n\n")
	}
}

func (s *SSEInspector) emitSyntheticNDJSONChunk(text string, isDone bool) {
	var chunk map[string]any
	if s.ollamaFormat == "chat" {
		chunk = map[string]any{
			"model": "jaguargate",
			"message": map[string]any{
				"role":    "assistant",
				"content": text,
			},
			"done": isDone,
		}
	} else {
		chunk = map[string]any{
			"response": text,
			"done":     isDone,
		}
	}
	if b, err := json.Marshal(chunk); err == nil {
		s.outBuf.Write(b)
		s.outBuf.WriteByte('\n')
	}
}

func (s *SSEInspector) emitWarningEventIfNeeded() {
	if len(s.codes) == 0 || !s.cfg.Telemetry.WarningFlags.EmitSSEWarningEvent {
		return
	}
	if s.status == "CLEAN" {
		if s.cfg.Core.Mode == "shadow" {
			s.status = "SHADOW_FLAGGED"
		} else {
			s.status = "SANITIZED"
		}
	}
	warnPayload := map[string]any{
		"status":       s.status,
		"severity":     s.severity,
		"codes":        s.codes,
		"pruned_tools": s.prunedTools,
	}
	if s.isNDJSON {
		ndjsonWarn := map[string]any{"warning": warnPayload}
		if b, err := json.Marshal(ndjsonWarn); err == nil {
			s.outBuf.Write(b)
			s.outBuf.WriteByte('\n')
		}
		return
	}
	if b, err := json.Marshal(warnPayload); err == nil {
		s.outBuf.WriteString("event: jaguargate.warning\ndata: ")
		s.outBuf.Write(b)
		s.outBuf.WriteString("\n\n")
	}
}

func (s *SSEInspector) flushOpenAIToolTrackers() {
	isShadow := s.cfg != nil && s.cfg.Core.Mode == "shadow"
	var indices []int
	for idx := range s.toolTrackers {
		indices = append(indices, idx)
	}
	slices.Sort(indices)

	for _, idx := range indices {
		tracker := s.toolTrackers[idx]
		if tracker == nil || tracker.isPruned || (tracker.argHoldback == "" && !tracker.pemState.Active) {
			continue
		}
		if tracker.pemState.Active && !isShadow {
			tracker.argHoldback = ""
			tracker.pemState = guards.PEMStreamState{}
			continue
		}
		hold := tracker.argHoldback
		tracker.argHoldback = ""
		cleaned, codes, leaked := guards.SanitizeOutputToolArgChunk(s.sessionID, hold, s.canaryToken, s.cfg, s.vault, &tracker.pemState)
		for _, c := range codes {
			s.recordCode(c)
		}
		if leaked {
			s.haltOnCanaryLeak()
			return
		}
		if !isShadow && cleaned != "" {
			chunk := map[string]any{
				"choices": []any{
					map[string]any{
						"index": 0,
						"delta": map[string]any{
							"tool_calls": []any{
								map[string]any{
									"index":    idx,
									"function": map[string]any{"arguments": cleaned},
								},
							},
						},
					},
				},
			}
			if b, err := json.Marshal(chunk); err == nil {
				s.outBuf.WriteString("data: ")
				s.outBuf.Write(b)
				s.outBuf.WriteString("\n\n")
			}
		}
	}
}

func (s *SSEInspector) flushAnthropicToolTracker(idx int, tracker *streamToolCallTracker) {
	if tracker == nil || tracker.isPruned || (tracker.argHoldback == "" && !tracker.pemState.Active) {
		return
	}
	isShadow := s.cfg != nil && s.cfg.Core.Mode == "shadow"
	if tracker.pemState.Active && !isShadow {
		tracker.argHoldback = ""
		tracker.pemState = guards.PEMStreamState{}
		return
	}
	hold := tracker.argHoldback
	tracker.argHoldback = ""
	cleaned, codes, leaked := guards.SanitizeOutputToolArgChunk(s.sessionID, hold, s.canaryToken, s.cfg, s.vault, &tracker.pemState)
	for _, c := range codes {
		s.recordCode(c)
	}
	if leaked {
		s.haltOnCanaryLeak()
		return
	}
	if !isShadow && cleaned != "" {
		chunk := map[string]any{
			"type":  "content_block_delta",
			"index": idx,
			"delta": map[string]any{
				"type":         "input_json_delta",
				"partial_json": cleaned,
			},
		}
		if b, err := json.Marshal(chunk); err == nil {
			s.outBuf.WriteString("event: content_block_delta\ndata: ")
			s.outBuf.Write(b)
			s.outBuf.WriteString("\n\n")
		}
	}
}

func (s *SSEInspector) flushPendingHoldbacks() {
	isShadow := s.cfg != nil && s.cfg.Core.Mode == "shadow"
	if s.isAnthropic {
		var indices []int
		for idx := range s.toolTrackers {
			indices = append(indices, idx)
		}
		slices.Sort(indices)
		for _, idx := range indices {
			s.flushAnthropicToolTracker(idx, s.toolTrackers[idx])
			if s.halted {
				return
			}
		}
	} else if !s.isNDJSON {
		s.flushOpenAIToolTrackers()
		if s.halted {
			return
		}
	}

	if s.pemState.Active && !isShadow {
		// Truncated/unclosed PEM stream at EOF: drop trailing key body completely
		s.holdback = ""
		s.pemState = guards.PEMStreamState{}
		return
	}

	if s.holdback != "" && !s.halted {
		hold := s.holdback
		s.holdback = ""
		cleaned, codes, leaked := guards.SanitizeOutputTextWithSession(s.sessionID, hold, s.canaryToken, s.cfg, s.vault)
		for _, c := range codes {
			s.recordCode(c)
		}
		if leaked {
			s.haltOnCanaryLeak()
			return
		}
		if !isShadow && cleaned != "" {
			s.emitSyntheticDeltaChunk(cleaned)
		}
	}
}

func (s *SSEInspector) finalizeStream() {
	if !s.halted {
		s.flushPendingHoldbacks()
		if s.halted {
			return
		}
	}
	s.populateTrailers()
	s.reportCompletion()
}

func (s *SSEInspector) reportCompletion() {
	if s.reported {
		return
	}
	s.reported = true
	if len(s.codes) > 0 && s.status == "CLEAN" {
		if s.cfg != nil && s.cfg.Core.Mode == "shadow" {
			s.status = "SHADOW_FLAGGED"
		} else {
			s.status = "SANITIZED"
		}
	}
	if s.onComplete != nil {
		s.onComplete(s.status, s.severity, s.codes, s.prunedTools)
	}
}

func (s *SSEInspector) populateTrailers() {
	if s.trailers == nil || !s.cfg.Telemetry.WarningFlags.EmitHTTPTrailersOnStream {
		return
	}
	if len(s.codes) > 0 && s.status == "CLEAN" {
		if s.cfg.Core.Mode == "shadow" {
			s.status = "SHADOW_FLAGGED"
		} else {
			s.status = "SANITIZED"
		}
	}
	s.trailers.Set("X-JaguarGate-Status", s.status)
	s.trailers.Set("X-JaguarGate-Severity", s.severity)
	if len(s.codes) > 0 {
		s.trailers.Set("X-JaguarGate-Codes", strings.Join(s.codes, ","))
	}
	if s.prunedTools > 0 {
		s.trailers.Set("X-JaguarGate-Veto", "tool_unauthorized")
		s.trailers.Set("X-JaguarGate-Pruned-Count", strconv.Itoa(s.prunedTools))
		if len(s.prunedToolNames) > 0 {
			s.trailers.Set("X-JaguarGate-Pruned-Tools", strings.Join(s.prunedToolNames, ","))
		}
	}
}

func (s *SSEInspector) recordPrunedToolName(name string) {
	name = strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(name), "\r", ""), "\n", "")
	name = strings.ReplaceAll(name, ",", "_")
	if name != "" && !slices.Contains(s.prunedToolNames, name) {
		s.prunedToolNames = append(s.prunedToolNames, name)
	}
}

func (s *SSEInspector) recordCode(code string) {
	if code == "" {
		return
	}
	s.codes = config.AppendUniqueCode(s.codes, code)
	if config.IsSecurityCode(code) {
		s.severity = "INTRUSION_ALERT"
	} else if s.severity == "" || s.severity == "NONE" {
		s.severity = "CONFIG_WARNING"
	}
}

// splitCompleteUTF8 separates complete UTF-8 runes from any trailing incomplete multi-byte sequence.
func splitCompleteUTF8(b []byte) ([]byte, []byte) {
	if utf8.Valid(b) {
		return b, nil
	}
	for i := 1; i <= 3 && i <= len(b); i++ {
		idx := len(b) - i
		if utf8.Valid(b[:idx]) {
			return b[:idx], b[idx:]
		}
	}
	return b, nil
}

// splitHoldbackSuffix checks if the tail of a rune slice contains a partially opened pattern
// that hasn't closed yet, holding it back for the next SSE chunk.
const maxIncompleteVaultTokenBytes = 80

func splitIncompleteVaultTokenSuffix(s string) (string, string) {
	idx := strings.LastIndex(s, piiOpenPrefix)
	if idx == -1 {
		return s, ""
	}
	tail := s[idx:]
	if len(tail) > maxIncompleteVaultTokenBytes || strings.Contains(tail, "\x3e") {
		return s, ""
	}
	// Only hold back characters plausible for a <JG_PII_LABEL_hex> token so normal prose after "<JG_PII_" isn't delayed.
	for i := len(piiOpenPrefix); i < len(tail); i++ {
		c := tail[i]
		isValid := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'f') || (c >= '0' && c <= '9') || c == '_'
		if !isValid {
			return s, ""
		}
	}
	return s[:idx], tail
}

func splitPreSanitizeHoldback(s, canary string, cfg *config.Config, maxRunes int) (string, string) {
	if s == "" {
		return "", ""
	}
	if canary != "" && strings.Contains(s, canary) {
		return s, ""
	}
	part1, vaultHold := splitIncompleteVaultTokenSuffix(s)
	inspectPart, tailHold := splitHoldbackSuffix(part1, canary, hasDynamicSecretDetectors(cfg), maxRunes)
	return inspectPart, tailHold + vaultHold
}

func hasDynamicSecretDetectors(cfg *config.Config) bool {
	if cfg == nil || !cfg.Guards.PIIVault.Enabled || cfg.Guards.PIIVault.RestoreSecrets {
		return false
	}
	ov := cfg.Guards.PIIVault.PatternOverrides
	if strings.TrimSpace(ov.APISecrets) != "" || strings.TrimSpace(ov.AWSKeys) != "" ||
		strings.TrimSpace(ov.JWTTokens) != "" || strings.TrimSpace(ov.PrivateKeys) != "" {
		return true
	}
	for _, cp := range cfg.Guards.PIIVault.CustomPatterns {
		if cp.IsEnabled() && cp.IsSecret && strings.TrimSpace(cp.Regex) != "" {
			return true
		}
	}
	return false
}

func splitHoldbackSuffix(text, canary string, holdTrailingToken bool, maxRunes int) (string, string) {
	if text == "" {
		return "", ""
	}
	runes := []rune(text)
	windowStart := 0
	if len(runes) > maxRunes {
		windowStart = len(runes) - maxRunes
	}
	tail := string(runes[windowStart:])

	triggers := []struct {
		open  string
		close string
	}{
		{piiOpenPrefix, "\x3e"},
		{"\x3c", "\x3e"},
		{"[JG-CANARY:", "]"},
		{"![", ")"},
	}

	earliestHoldIdx := -1
	for _, tr := range triggers {
		lastOpen := strings.LastIndex(tail, tr.open)
		if lastOpen != -1 {
			afterOpen := tail[lastOpen+len(tr.open):]
			if !strings.Contains(afterOpen, tr.close) {
				if earliestHoldIdx == -1 || lastOpen < earliestHoldIdx {
					earliestHoldIdx = lastOpen
				}
			}
		}
	}

	// Hold back in-progress spontaneous secrets split across SSE chunks (derived from unified detector registry)
	secretOpens := guards.SecretStreamHoldbackPrefixes()
	for _, secOpen := range secretOpens {
		lastOpen := strings.LastIndex(tail, secOpen)
		if lastOpen != -1 {
			if lastOpen > 0 {
				prev := tail[lastOpen-1]
				if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') {
					continue
				}
			}
			afterOpen := tail[lastOpen+len(secOpen):]
			if secOpen == "-----BEGIN" {
				if !strings.Contains(afterOpen, "-----") {
					if earliestHoldIdx == -1 || lastOpen < earliestHoldIdx {
						earliestHoldIdx = lastOpen
					}
				}
			} else if !strings.ContainsAny(afterOpen, " \t\r\n\\\"',;)}]") {
				if earliestHoldIdx == -1 || lastOpen < earliestHoldIdx {
					earliestHoldIdx = lastOpen
				}
			}
		}
	}

	// Also hold back any partial prefix of open markers (even 1-2 chars like "!" of "![" or "[" of "[JG-CANARY:")
	partialPrefixes := append([]string{piiOpenPrefix, "[JG-CANARY:", "!["}, secretOpens...)
	for _, pref := range partialPrefixes {
		maxP := min(len(pref)-1, len(tail))
		for k := maxP; k >= 1; k-- {
			if strings.HasSuffix(tail, pref[:k]) {
				idx := len(tail) - k
				if earliestHoldIdx == -1 || idx < earliestHoldIdx {
					earliestHoldIdx = idx
				}
				break
			}
		}
	}

	if canary != "" {
		maxK := min(len(canary)-1, len(tail))
		for k := maxK; k >= 1; k-- {
			if strings.HasSuffix(tail, canary[:k]) {
				idx := len(tail) - k
				if earliestHoldIdx == -1 || idx < earliestHoldIdx {
					earliestHoldIdx = idx
				}
				break
			}
		}
	}

	// When custom secret patterns or pattern_overrides are configured, hold back any trailing
	// incomplete token fragment so split overridden/custom secrets reassemble across SSE chunks.
	if holdTrailingToken && len(tail) > 0 {
		lastDelim := strings.LastIndexAny(tail, " \t\r\n\"'(),;{}[]")
		tokStart := lastDelim + 1
		if tokStart < len(tail) {
			if earliestHoldIdx == -1 || tokStart < earliestHoldIdx {
				earliestHoldIdx = tokStart
			}
		}
	}

	if earliestHoldIdx == -1 {
		return text, ""
	}

	prefixHead := string(runes[:windowStart])
	safeTail := tail[:earliestHoldIdx]
	holdPart := tail[earliestHoldIdx:]

	return prefixHead + safeTail, holdPart
}

func stripDomainTail(fragment string) string {
	idx := strings.IndexAny(fragment, "\"' ,}]")
	if idx == -1 {
		return ""
	}
	return fragment[idx:]
}
