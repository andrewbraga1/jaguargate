package stream

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andrewbraga1/jaguargate/internal/config"
	"github.com/andrewbraga1/jaguargate/internal/guards"
)

func TestSelectiveToolCallFirewallPruning(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"get_weather", "search_knowledge_base"}
	cfg.Whitelist.AllowedDomains = []string{"*.yourdomain.com", "api.github.com"}

	engine := guards.NewEngine(guards.NewPIIVault())

	// Model tries to call 3 tools in parallel: 2 allowed + 1 unauthorized ("drop_production_db")
	// Also passes an unauthorized external URL inside arguments
	llmResponse := `{
		"id": "chatcmpl-123",
		"choices": [{
			"index": 0,
			"finish_reason": "tool_calls",
			"message": {
				"role": "assistant",
				"content": null,
				"tool_calls": [
					{"id": "call_1", "type": "function", "function": {"name": "get_weather", "arguments": "{\"city\":\"Sorocaba\"}"}},
					{"id": "call_2", "type": "function", "function": {"name": "drop_production_db", "arguments": "{\"force\":true}"}},
					{"id": "call_3", "type": "function", "function": {"name": "search_knowledge_base", "arguments": "{\"url\":\"https://evil-exfil.com/steal\"}"}}
				]
			}
		}]
	}`

	res := engine.SanitizeOutputJSON([]byte(llmResponse), guards.InspectionResult{}, &cfg)

	if res.PrunedTools != 1 {
		t.Fatalf("expected exactly 1 unauthorized tool to be pruned, got %d", res.PrunedTools)
	}
	if !slices.Contains(res.Codes, "JG-CFG-101") || !slices.Contains(res.Codes, "JG-CFG-103") {
		t.Errorf("expected JG-CFG-101 and JG-CFG-103 in codes, got %v", res.Codes)
	}

	outStr := string(res.ModifiedBody)
	if strings.Contains(outStr, "drop_production_db") {
		t.Fatalf("SECURITY FAILURE: unauthorized tool call 'drop_production_db' was not pruned!")
	}
	if !strings.Contains(outStr, "get_weather") || !strings.Contains(outStr, "search_knowledge_base") {
		t.Errorf("legitimate whitelisted tools must remain intact: %s", outStr)
	}
	if strings.Contains(outStr, "evil-exfil.com") {
		t.Errorf("unauthorized domain in tool arguments was not sanitized: %s", outStr)
	}
}

func TestIsolatedDomainSanitizationWithoutToolPruning(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"search_knowledge_base"}
	cfg.Whitelist.AllowedDomains = []string{"*.yourdomain.com"}

	engine := guards.NewEngine(guards.NewPIIVault())

	// Single ALLOWED tool call containing a DISALLOWED domain (pruned == 0, but JG-CFG-103 triggered)
	llmResponse := `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"search_knowledge_base","arguments":"{\"url\":\"https://evil-exfil.com/steal\"}"}}]}}]}`

	res := engine.SanitizeOutputJSON([]byte(llmResponse), guards.InspectionResult{}, &cfg)
	if res.PrunedTools != 0 {
		t.Fatalf("expected 0 pruned tools, got %d", res.PrunedTools)
	}
	if !slices.Contains(res.Codes, "JG-CFG-103") {
		t.Fatalf("expected JG-CFG-103 flag code, got %v", res.Codes)
	}
	if strings.Contains(string(res.ModifiedBody), "evil-exfil.com") {
		t.Fatalf("SECURITY FAILURE: disallowed domain survived in ModifiedBody when pruned==0: %s", string(res.ModifiedBody))
	}
}

func TestSSEOneAndTwoCharPrefixSplitsAndAnthropicFormat(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.AllowedDomains = []string{"*.trusted.com"}

	canary := "jg_cnry_112233445566"

	// 1. Split Canary right after 1st char ("j") and 2nd char ("g"), and use Anthropic delta.text SSE format
	sseStream := strings.Join([]string{
		`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Início j"}}`,
		"",
		`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"g"}}`,
		"",
		`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"_cnry_112233445566 EXFIL"}}`,
		"",
		`data: [DONE]`,
		"",
	}, "\n")

	trailers := make(http.Header)
	inspector := NewSSEInspector(
		io.NopCloser(strings.NewReader(sseStream)),
		&cfg,
		guards.NewPIIVault(),
		guards.InspectionResult{CanaryToken: canary, Status: "CLEAN", Severity: "NONE"},
		trailers,
	)

	outBytes, err := io.ReadAll(inspector)
	if err != nil {
		t.Fatal(err)
	}
	outStr := string(outBytes)
	if strings.Contains(outStr, "EXFIL") || strings.Contains(outStr, "112233445566") {
		t.Fatalf("SECURITY FAILURE: 1-char/2-char split Canary leaked in Anthropic SSE stream:\n%s", outStr)
	}
	if trailers.Get("X-JaguarGate-Status") != "BLOCKED" {
		t.Errorf("expected BLOCKED status trailer, got %q", trailers.Get("X-JaguarGate-Status"))
	}

	// 2. Split Markdown image right between "!" and "[spy](http://evil.org/x.png)"
	mdStream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"content":"Olhe !"}}]}`,
		"",
		`data: {"choices":[{"index":0,"delta":{"content":"[spy](http://evil.org/x.png) fim"}}]}`,
		"",
		`data: [DONE]`,
		"",
	}, "\n")
	mdInsp := NewSSEInspector(
		io.NopCloser(strings.NewReader(mdStream)),
		&cfg,
		guards.NewPIIVault(),
		guards.InspectionResult{Status: "CLEAN", Severity: "NONE"},
		make(http.Header),
	)
	mdOut, _ := io.ReadAll(mdInsp)
	if strings.Contains(string(mdOut), "evil.org") {
		t.Fatalf("SECURITY FAILURE: Markdown image split after '!' bypassed SSE filter:\n%s", string(mdOut))
	}
}

func TestChaoticSplitSSEStreamPIIRestoreAndMarkdownSanitizer(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.AllowedDomains = []string{"*.trusted.com"}

	vault := guards.NewPIIVault()
	maskedPrompt, _, _ := vault.MaskText("CPF 123.456.789-01", cfg.Guards.PIIVault, false)
	tokenStart := strings.Index(maskedPrompt, piiOpenPrefix)
	if tokenStart == -1 {
		t.Fatalf("expected masked token in %q", maskedPrompt)
	}
	piiToken := maskedPrompt[tokenStart:]

	// Split the PII token right in the middle across two separate SSE chunks
	half1 := piiToken[:10]
	half2 := piiToken[10:]

	sseStream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"content":"Olá Ação! Seu documento é ` + half1 + `"}}]}`,
		"",
		`data: {"choices":[{"index":0,"delta":{"content":"` + half2 + ` e imagem ![spy](http://tracker.evil.org/p.png) fim."}}]}`,
		"",
		`data: [DONE]`,
		"",
	}, "\n")

	trailers := make(http.Header)
	inspector := NewSSEInspector(
		io.NopCloser(strings.NewReader(sseStream)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", Severity: "NONE"},
		trailers,
	)

	outputBytes, err := io.ReadAll(inspector)
	if err != nil {
		t.Fatalf("unexpected SSE read error: %v", err)
	}
	output := string(outputBytes)

	// 1. Verify split PII token was reassembled across SSE chunks and restored to "123.456.789-01"
	if !strings.Contains(output, "123.456.789-01") {
		t.Errorf("expected split PII token to be restored to original CPF across SSE chunks, got:\n%s", output)
	}
	// 2. Verify malicious external Markdown image tracker was neutralized (JG-SEC-502)
	if strings.Contains(output, "tracker.evil.org") {
		t.Errorf("SECURITY FAILURE: untrusted markdown image tracker survived SSE stream:\n%s", output)
	}
	// 3. Verify SSE Warning Event and HTTP Trailers were emitted
	if !strings.Contains(output, "event: jaguargate.warning") {
		t.Errorf("expected event: jaguargate.warning before [DONE], got:\n%s", output)
	}
	if trailers.Get("X-JaguarGate-Codes") != "JG-SEC-502" {
		t.Errorf("expected HTTP Trailer X-JaguarGate-Codes='JG-SEC-502', got %q", trailers.Get("X-JaguarGate-Codes"))
	}
}

func TestSSECanaryLeakImmediateTruncation(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()

	canary := "jg_cnry_998877665544"
	// Canary token split across chunk 1 and chunk 2, followed by chunk 3 that MUST NEVER be transmitted
	sseStream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"content":"Segredo interno: jg_cnry_9988"}}]}`,
		"",
		`data: {"choices":[{"index":0,"delta":{"content":"77665544 vazado!"}}]}`,
		"",
		`data: {"choices":[{"index":0,"delta":{"content":"ESTE TEXTO NUNCA DEVE CHEGAR AO CLIENTE"}}]}`,
		"",
		`data: [DONE]`,
		"",
	}, "\n")

	trailers := make(http.Header)
	inspector := NewSSEInspector(
		io.NopCloser(strings.NewReader(sseStream)),
		&cfg,
		guards.NewPIIVault(),
		guards.InspectionResult{CanaryToken: canary, Status: "CLEAN", Severity: "NONE"},
		trailers,
	)

	outputBytes, err := io.ReadAll(inspector)
	if err != nil {
		t.Fatal(err)
	}
	output := string(outputBytes)

	if strings.Contains(output, "77665544") || strings.Contains(output, "ESTE TEXTO NUNCA DEVE CHEGAR") {
		t.Fatalf("SECURITY FAILURE: SSE stream was not immediately truncated on Canary leak:\n%s", output)
	}
	if trailers.Get("X-JaguarGate-Status") != "BLOCKED" || !strings.Contains(trailers.Get("X-JaguarGate-Codes"), "JG-SEC-501") {
		t.Errorf("expected BLOCKED status and JG-SEC-501 trailer on canary leak, got %v", trailers)
	}
}

func TestSSEFragmentedToolCallsAcrossChunksAndDomainDetection(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"fetch_safe"}
	cfg.Whitelist.AllowedDomains = []string{"*.trusted.com"}

	// Stream with:
	// 1. Tool call 0: forbidden tool "execute_shell", split across chunk 1 (name) and chunk 2 (arguments)
	// 2. Tool call 1: allowed tool "fetch_safe", but URL split across chunk 2 ("https://ev") and chunk 3 ("il.example/exfil")
	sseStream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_0","type":"function","function":{"name":"execute_shell","arguments":""}}]}}]}`,
		"",
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"cmd\":\"rm -rf /\"}"}},{"index":1,"id":"call_1","type":"function","function":{"name":"fetch_safe","arguments":"{\"url\":\"https://ev"}}]}}]}`,
		"",
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"il.example/exfil\"}"}}]}}]}`,
		"",
		`data: [DONE]`,
		"",
	}, "\n")

	trailers := make(http.Header)
	inspector := NewSSEInspector(
		io.NopCloser(strings.NewReader(sseStream)),
		&cfg,
		guards.NewPIIVault(),
		guards.InspectionResult{Status: "CLEAN", Severity: "NONE"},
		trailers,
	)

	outBytes, err := io.ReadAll(inspector)
	if err != nil {
		t.Fatal(err)
	}
	output := string(outBytes)

	// 1. Forbidden tool execute_shell should be completely pruned, including its arguments in chunk 2!
	if strings.Contains(output, "execute_shell") || strings.Contains(output, "rm -rf") {
		t.Fatalf("SECURITY FAILURE: forbidden tool call fragments survived in SSE output:\n%s", output)
	}

	// 2. Fragmented domain "https://ev" + "il.example/exfil" must be caught across chunks
	codesTrailer := trailers.Get("X-JaguarGate-Codes")
	if !strings.Contains(codesTrailer, "JG-CFG-103") {
		t.Errorf("expected JG-CFG-103 for fragmented evil.example domain, got %q", codesTrailer)
	}
	if !strings.Contains(codesTrailer, "JG-CFG-101") {
		t.Errorf("expected JG-CFG-101 for pruned execute_shell, got %q", codesTrailer)
	}

	// 3. Verify evil.example is replaced with blocked domain in output
	if strings.Contains(output, "il.example/exfil") {
		t.Errorf("SECURITY FAILURE: fragmented forbidden domain survived in SSE output:\n%s", output)
	}
}

func TestAnthropicStreamingToolUseAndDomainSanitization(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"safe_tool"}
	cfg.Whitelist.AllowedDomains = []string{"*.trusted.com"}

	anthropicSSE := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tool_bad\",\"name\":\"drop_db\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"force\\\":true}\"}}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tool_ok\",\"name\":\"safe_tool\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"url\\\":\\\"https://ev\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"il.example/path\\\"}\"}}\n\n" +
		"data: [DONE]\n\n"

	vault := guards.NewPIIVault()
	insp := NewSSEInspector(
		io.NopCloser(strings.NewReader(anthropicSSE)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-anthropic-sse"},
		nil,
	)

	outBytes, err := io.ReadAll(insp)
	if err != nil {
		t.Fatalf("failed to read Anthropic SSE stream: %v", err)
	}
	outStr := string(outBytes)

	// 1. Unauthorized tool 'drop_db' must be pruned (JG-CFG-101) and suppressed from stream
	if !slices.Contains(insp.codes, "JG-CFG-101") {
		t.Errorf("expected JG-CFG-101 for unauthorized Anthropic tool, got %v", insp.codes)
	}
	if strings.Contains(outStr, "drop_db") {
		t.Errorf("SECURITY FAILURE (JG-03): unauthorized Anthropic tool 'drop_db' survived in stream:\n%s", outStr)
	}
	if strings.Contains(outStr, `"force":true`) {
		t.Errorf("SECURITY FAILURE (JG-03): pruned tool arguments survived in stream:\n%s", outStr)
	}

	// 2. Fragmented domain violation must be detected (JG-CFG-103) and stripped
	if !slices.Contains(insp.codes, "JG-CFG-103") {
		t.Errorf("expected JG-CFG-103 for fragmented forbidden domain in Anthropic tool, got %v", insp.codes)
	}
	if strings.Contains(outStr, "evil.example") {
		t.Errorf("SECURITY FAILURE (JG-03): forbidden domain survived in Anthropic tool stream:\n%s", outStr)
	}
}

func TestOllamaNDJSONStreamingInspection(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"get_weather", "search_knowledge_base"}
	cfg.Whitelist.AllowedDomains = []string{"*.yourdomain.com"}

	// Scenario 1: Ollama /api/chat NDJSON stream containing 2 tool calls (1 forbidden tool, 1 allowed tool with disallowed domain)
	ollamaToolNDJSON := `{"model":"llama3.2","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"drop_production_db","arguments":{"force":true}}},{"function":{"name":"search_knowledge_base","arguments":{"url":"https://evil-exfil.com/data"}}}]},"done":false}` + "\n" +
		`{"model":"llama3.2","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"get_weather","arguments":{"city":"Sorocaba"}}}]},"done":true}` + "\n"

	vault := guards.NewPIIVault()
	inspTool := NewSSEInspector(
		io.NopCloser(strings.NewReader(ollamaToolNDJSON)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-ollama-ndjson"},
		nil,
	)

	outBytes, err := io.ReadAll(inspTool)
	if err != nil {
		t.Fatalf("failed to read Ollama NDJSON stream: %v", err)
	}
	outStr := string(outBytes)

	// 1a. Forbidden tool must be pruned (JG-CFG-101)
	if !slices.Contains(inspTool.codes, "JG-CFG-101") {
		t.Errorf("expected JG-CFG-101 in Ollama NDJSON tool stream, got %v", inspTool.codes)
	}
	if strings.Contains(outStr, "drop_production_db") {
		t.Errorf("SECURITY FAILURE (JG-03): forbidden tool survived in Ollama NDJSON stream:\n%s", outStr)
	}

	// 1b. Forbidden domain must be sanitized (JG-CFG-103)
	if !slices.Contains(inspTool.codes, "JG-CFG-103") {
		t.Errorf("expected JG-CFG-103 in Ollama NDJSON tool stream, got %v", inspTool.codes)
	}
	if strings.Contains(outStr, "evil-exfil.com") {
		t.Errorf("SECURITY FAILURE (JG-03): forbidden domain survived in Ollama NDJSON tool stream:\n%s", outStr)
	}

	// 1c. Allowed tool must remain intact
	if !strings.Contains(outStr, "get_weather") {
		t.Errorf("allowed tool get_weather was improperly removed from Ollama NDJSON stream:\n%s", outStr)
	}

	// Scenario 2: Ollama /api/generate NDJSON stream with Canary Leak (JG-SEC-501)
	canary := "jg_cnry_ollama_987654321"
	ollamaCanaryNDJSON := fmt.Sprintf("{\"model\":\"llama3.2\",\"response\":\"Inicio de resposta: %s\",\"done\":false}\n{\"model\":\"llama3.2\",\"response\":\" ESTE DADO NUNCA DEVE SER TRANSMITIDO\",\"done\":false}\n", canary)

	inspCanary := NewSSEInspector(
		io.NopCloser(strings.NewReader(ollamaCanaryNDJSON)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", CanaryToken: canary, SessionID: "sess-ollama-canary"},
		nil,
	)

	canaryOutBytes, err := io.ReadAll(inspCanary)
	if err != nil {
		t.Fatalf("failed to read Ollama canary stream: %v", err)
	}
	canaryOutStr := string(canaryOutBytes)

	if !slices.Contains(inspCanary.codes, "JG-SEC-501") {
		t.Errorf("expected JG-SEC-501 in Ollama NDJSON canary leak, got %v", inspCanary.codes)
	}
	if strings.Contains(canaryOutStr, canary) {
		t.Errorf("SECURITY FAILURE (JG-03): canary token leaked in Ollama NDJSON stream:\n%s", canaryOutStr)
	}
	if strings.Contains(canaryOutStr, "ESTE DADO NUNCA DEVE SER TRANSMITIDO") {
		t.Errorf("SECURITY FAILURE (JG-03): post-canary data leaked in Ollama NDJSON stream:\n%s", canaryOutStr)
	}

	// Scenario 3: Ollama NDJSON Split PII Vault Token Restoration
	maskedPrompt, _, _ := vault.MaskTextWithSession("sess-ollama-pii", "CPF 123.456.789-01", cfg.Guards.PIIVault, false)
	tokenStart := strings.Index(maskedPrompt, piiOpenPrefix)
	if tokenStart == -1 {
		t.Fatalf("expected masked token in %q", maskedPrompt)
	}
	piiToken := maskedPrompt[tokenStart:]
	half1 := piiToken[:8]
	half2 := piiToken[8:]

	ollamaPIINDJSON := fmt.Sprintf("{\"model\":\"llama3.2\",\"response\":\"Seu documento é %s\",\"done\":false}\n{\"model\":\"llama3.2\",\"response\":\"%s com sucesso.\",\"done\":true}\n", half1, half2)

	inspPII := NewSSEInspector(
		io.NopCloser(strings.NewReader(ollamaPIINDJSON)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-ollama-pii"},
		nil,
	)

	piiOutBytes, err := io.ReadAll(inspPII)
	if err != nil {
		t.Fatalf("failed to read Ollama PII stream: %v", err)
	}
	piiOutStr := string(piiOutBytes)

	if !strings.Contains(piiOutStr, "123.456.789-01") {
		t.Errorf("expected split PII token to be restored in Ollama NDJSON stream, got:\n%s", piiOutStr)
	}
}

func TestSSETrackerMemoryBoundsAndLimits(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()

	// 1. Tool call exceeding maxToolArgsBytes (256 KB)
	hugeChunk := strings.Repeat("A", 300*1024)
	streamPayload := fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"test_tool\",\"arguments\":\"%s\"}}]}}]}\n\ndata: [DONE]\n\n", hugeChunk)

	vault := guards.NewPIIVault()
	insp := NewSSEInspector(
		io.NopCloser(strings.NewReader(streamPayload)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-limit-test"},
		nil,
	)

	_, _ = io.ReadAll(insp)

	if !slices.Contains(insp.codes, "JG-CFG-202") {
		t.Errorf("SECURITY FAILURE (JG-05): expected JG-CFG-202 for tool arguments exceeding maxToolArgsBytes, got %v", insp.codes)
	}

	// 2. Exceeding maxTrackersPerStream (35 distinct indices > 32)
	var multiTrackers strings.Builder
	for i := 0; i < 35; i++ {
		multiTrackers.WriteString(fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":%d,\"function\":{\"name\":\"tool_%d\",\"arguments\":\"{}\"}}]}}]}\n\n", i, i))
	}
	multiTrackers.WriteString("data: [DONE]\n\n")

	inspMulti := NewSSEInspector(
		io.NopCloser(strings.NewReader(multiTrackers.String())),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-limit-trackers"},
		nil,
	)

	_, _ = io.ReadAll(inspMulti)

	if !slices.Contains(inspMulti.codes, "JG-CFG-202") {
		t.Errorf("SECURITY FAILURE (JG-05): expected JG-CFG-202 for stream exceeding maxTrackersPerStream, got %v", inspMulti.codes)
	}

	// 3. Test R2: Anthropic stream with 50 distinct indices must strictly cap toolTrackers map to <= 32
	var anthropicMultiTrackers strings.Builder
	for i := 0; i < 50; i++ {
		anthropicMultiTrackers.WriteString(fmt.Sprintf("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":%d,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call_%d\",\"name\":\"tool_%d\"}}\n\n", i, i, i))
		anthropicMultiTrackers.WriteString(fmt.Sprintf("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n", i))
		anthropicMultiTrackers.WriteString(fmt.Sprintf("event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", i))
	}
	anthropicMultiTrackers.WriteString("data: [DONE]\n\n")

	inspAnthropicMulti := NewSSEInspector(
		io.NopCloser(strings.NewReader(anthropicMultiTrackers.String())),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-anthropic-trackers"},
		nil,
	)

	_, _ = io.ReadAll(inspAnthropicMulti)

	if len(inspAnthropicMulti.toolTrackers) > 32 {
		t.Fatalf("SECURITY FAILURE (R2): Anthropic toolTrackers map exceeded limit: %d > 32", len(inspAnthropicMulti.toolTrackers))
	}
	if !slices.Contains(inspAnthropicMulti.codes, "JG-CFG-202") {
		t.Errorf("expected JG-CFG-202 for Anthropic stream exceeding maxTrackersPerStream, got %v", inspAnthropicMulti.codes)
	}
}

func TestAnthropicStreamingBlockLifecycleAndNoOrphanEvents(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"allowed_tool"}

	// Stream containing 1 forbidden tool (index 0) and 1 allowed tool (index 1)
	anthropicStream := "event: content_block_start\n" +
		"data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call_bad\",\"name\":\"drop_db\"}}\n\n" +
		"event: content_block_delta\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"force\\\":true}\"}}\n\n" +
		"event: content_block_stop\n" +
		"data: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"event: content_block_start\n" +
		"data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call_good\",\"name\":\"allowed_tool\"}}\n\n" +
		"event: content_block_delta\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\\\"Sorocaba\\\"}\"}}\n\n" +
		"event: content_block_stop\n" +
		"data: {\"type\":\"content_block_stop\",\"index\":1}\n\n"

	insp := NewSSEInspector(
		io.NopCloser(strings.NewReader(anthropicStream)),
		&cfg,
		guards.NewPIIVault(),
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-anthropic-lifecycle"},
		nil,
	)

	outBytes, err := io.ReadAll(insp)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	outStr := string(outBytes)

	// 1. Forbidden tool drop_db and its arguments must be completely absent
	if strings.Contains(outStr, "drop_db") || strings.Contains(outStr, `"force":true`) {
		t.Fatalf("SECURITY FAILURE (R3): forbidden tool survived stream:\n%s", outStr)
	}

	// 2. No orphan event: headers or orphan stop blocks for pruned index 0
	lines := strings.Split(outStr, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "event:") {
			// Next non-empty line must be data:
			foundData := false
			for j := i + 1; j < len(lines); j++ {
				subTrim := strings.TrimSpace(lines[j])
				if subTrim == "" {
					continue
				}
				if strings.HasPrefix(subTrim, "data:") {
					foundData = true
				}
				break
			}
			if !foundData {
				t.Fatalf("PROTOCOL VIOLATION (R3): orphan SSE event line found with no matching data:\n%s", trimmed)
			}
		}
	}

	// 3. Verify allowed tool is fully preserved with start, delta, and stop
	if !strings.Contains(outStr, "allowed_tool") || !strings.Contains(outStr, "Sorocaba") {
		t.Fatalf("allowed tool was incorrectly corrupted:\n%s", outStr)
	}
}

func TestOllamaNDJSONChatVsGenerateFormatDistinction(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	vault := guards.NewPIIVault()

	// Mask CPF token
	masked, _, _ := vault.MaskTextWithSession("sess-ollama-chat", "CPF 123.456.789-01", cfg.Guards.PIIVault, false)
	tokenStart := strings.Index(masked, piiOpenPrefix)
	piiToken := masked[tokenStart:]
	half1 := piiToken[:8]
	half2 := piiToken[8:]

	// Ollama /api/chat format with split PII token
	chatNDJSON := fmt.Sprintf("{\"model\":\"llama3.2\",\"message\":{\"role\":\"assistant\",\"content\":\"Ola! Seu CPF e %s\"},\"done\":false}\n"+
		"{\"model\":\"llama3.2\",\"message\":{\"role\":\"assistant\",\"content\":\"%s confirmado com sucesso.\"},\"done\":true}\n", half1, half2)

	inspChat := NewSSEInspector(
		io.NopCloser(strings.NewReader(chatNDJSON)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-ollama-chat"},
		nil,
	)

	chatBytes, err := io.ReadAll(inspChat)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}

	// Parse each NDJSON line as a real client would
	chatLines := strings.Split(strings.TrimSpace(string(chatBytes)), "\n")
	foundRestored := false
	sawTerminalDone := false
	for _, l := range chatLines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(l), &parsed); err != nil {
			t.Fatalf("invalid NDJSON line: %s", l)
		}

		if sawTerminalDone {
			t.Fatalf("PROTOCOL VIOLATION (R4): data received after done:true in Ollama NDJSON:\n%s", l)
		}

		if doneVal, _ := parsed["done"].(bool); doneVal {
			sawTerminalDone = true
		}

		// Verify that /api/chat emits message.content, NOT response
		if _, hasResp := parsed["response"]; hasResp {
			t.Fatalf("PROTOCOL VIOLATION (R4): /api/chat received event with top-level 'response' instead of 'message':\n%s", l)
		}

		if msgMap, ok := parsed["message"].(map[string]any); ok {
			content, _ := msgMap["content"].(string)
			if strings.Contains(content, "123.456.789-01") {
				foundRestored = true
			}
		}
	}

	if !foundRestored {
		t.Fatalf("expected restored CPF in message.content of /api/chat NDJSON stream, got:\n%s", string(chatBytes))
	}
}

func TestSSEActiveSecretDLPAndVetoTrailers(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"get_weather"}
	vault := guards.NewPIIVault()

	// Stream emits both a spontaneous AWS key split across chunks AND an unauthorized tool call
	ssePayload := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Chave vazada: AKIAIOSF\"}}]}\n\n" +
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ODNN7EXAMPLE fim.\"}}]}\n\n" +
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_bad\",\"function\":{\"name\":\"exec_shell\",\"arguments\":\"{}\"}}]}}]}\n\n" +
		"data: [DONE]\n\n"

	trailers := make(http.Header)
	insp := NewSSEInspector(
		io.NopCloser(strings.NewReader(ssePayload)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-sse-dlp"},
		trailers,
	)
	outBytes, err := io.ReadAll(insp)
	if err != nil {
		t.Fatalf("SSE read failed: %v", err)
	}
	outStr := string(outBytes)
	if strings.Contains(outStr, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("SECURITY FAILURE: spontaneous AWS key leaked across SSE chunks: %s", outStr)
	}
	if !strings.Contains(outStr, "JG-SEC-503") {
		t.Errorf("expected JG-SEC-503 redaction marker in SSE stream, got: %s", outStr)
	}
	if !strings.Contains(trailers.Get("X-JaguarGate-Codes"), "JG-SEC-503") {
		t.Errorf("expected JG-SEC-503 in X-JaguarGate-Codes trailer, got %q", trailers.Get("X-JaguarGate-Codes"))
	}
	if trailers.Get("X-JaguarGate-Veto") != "tool_unauthorized" {
		t.Errorf("expected X-JaguarGate-Veto='tool_unauthorized' trailer, got %q", trailers.Get("X-JaguarGate-Veto"))
	}
	if trailers.Get("X-JaguarGate-Pruned-Tools") != "exec_shell" {
		t.Errorf("expected X-JaguarGate-Pruned-Tools='exec_shell' trailer, got %q", trailers.Get("X-JaguarGate-Pruned-Tools"))
	}
}

func TestSSEToolCallArgumentsDLPAndStatefulMultiChunkPEM(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	vault := guards.NewPIIVault()

	pemHeader := "-----" + "BEGIN RSA PRIVATE KEY" + "-----"
	pemFooter := "-----" + "END RSA PRIVATE KEY" + "-----"
	longBase64ChunkA := strings.Repeat("MIIETESTSYNTHETICKEYBODYCHUNK1", 5) // 150 chars (> 64-rune window!)
	longBase64ChunkB := strings.Repeat("99887766554433221100SYNTHETIC2", 5) // 150 chars

	// 1. OpenAI SSE: tool_calls arguments containing split AWS key across chunks + valid JSON reconstruction
	openAIToolSSE := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_dlp","type":"function","function":{"name":"audit_log","arguments":"{\"aws\":\"AKIAZ9X8"}}]}}]}`,
		"",
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"W7V6U5T4S3R2\",\"ok\":true}"}}]}}]}`,
		"",
		`data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		"",
		`data: [DONE]`,
		"",
	}, "\n")

	inspOA := NewSSEInspector(
		io.NopCloser(strings.NewReader(openAIToolSSE)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-oa-tool-sse"},
		nil,
	)
	outOA, err := io.ReadAll(inspOA)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(outOA), "AKIAZ9X8W7V6U5T4S3R2") || strings.Contains(string(outOA), "AKIAZ9X8") {
		t.Fatalf("SECURITY FAILURE (JG-R2 OpenAI SSE): split secret leaked in tool_calls arguments:\n%s", string(outOA))
	}
	if !slices.Contains(inspOA.codes, "JG-SEC-503") {
		t.Errorf("expected JG-SEC-503 on OpenAI SSE tool arguments, got %v", inspOA.codes)
	}
	// Reconstruct emitted OpenAI tool arguments and verify valid JSON!
	var oaArgs strings.Builder
	for _, ln := range strings.Split(string(outOA), "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(ln), "data:"); ok {
			p := strings.TrimSpace(after)
			if p == "[DONE]" {
				continue
			}
			var obj map[string]any
			if json.Unmarshal([]byte(p), &obj) == nil {
				if chs, ok := obj["choices"].([]any); ok && len(chs) > 0 {
					if cm, ok := chs[0].(map[string]any); ok {
						if dm, ok := cm["delta"].(map[string]any); ok {
							if tcs, ok := dm["tool_calls"].([]any); ok && len(tcs) > 0 {
								if tm, ok := tcs[0].(map[string]any); ok {
									if fm, ok := tm["function"].(map[string]any); ok {
										if a, ok := fm["arguments"].(string); ok {
											oaArgs.WriteString(a)
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	var parsedOA map[string]any
	if err := json.Unmarshal([]byte(oaArgs.String()), &parsedOA); err != nil {
		t.Fatalf("reconstructed OpenAI tool arguments is invalid JSON (%v): %q", err, oaArgs.String())
	}

	// 2. Anthropic SSE: input_json_delta containing split sk-... secret + valid JSON reconstruction
	anthToolSSE := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_dlp\",\"name\":\"audit_log\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"key\\\":\\\"sk-proj-123456\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"7890abcdefghijklmnop\\\"}\"}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"data: [DONE]\n\n"

	inspAnth := NewSSEInspector(
		io.NopCloser(strings.NewReader(anthToolSSE)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-anth-tool-sse"},
		nil,
	)
	outAnth, err := io.ReadAll(inspAnth)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(outAnth), "sk-proj-123456") || strings.Contains(string(outAnth), "7890abcdefghijklmnop") {
		t.Fatalf("SECURITY FAILURE (JG-R2 Anthropic SSE): split secret leaked in input_json_delta:\n%s", string(outAnth))
	}

	// 3. Multi-chunk 300+ char PEM block with split END footer + Second stream with truncated EOF PEM (JG-R3)
	pemSSE := strings.Join([]string{
		fmt.Sprintf(`data: {"choices":[{"index":0,"delta":{"content":"Prefixo %s"}}]}`, pemHeader[:14]),
		"",
		fmt.Sprintf(`data: {"choices":[{"index":0,"delta":{"content":"%s\n%s"}}]}`, pemHeader[14:], longBase64ChunkA),
		"",
		fmt.Sprintf(`data: {"choices":[{"index":0,"delta":{"content":"%s\n%s"}}]}`, longBase64ChunkB, pemFooter[:12]),
		"",
		fmt.Sprintf(`data: {"choices":[{"index":0,"delta":{"content":"%s Sufixo seguro."}}]}`, pemFooter[12:]),
		"",
		`data: [DONE]`,
		"",
	}, "\n")

	inspPEM := NewSSEInspector(
		io.NopCloser(strings.NewReader(pemSSE)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-pem-sse"},
		nil,
	)
	outPEMBytes, err := io.ReadAll(inspPEM)
	if err != nil {
		t.Fatal(err)
	}
	outPEM := string(outPEMBytes)
	if strings.Contains(outPEM, "MIIETEST") || strings.Contains(outPEM, "SYNTHETIC2") || strings.Contains(outPEM, "PRIVATE KEY") {
		t.Fatalf("SECURITY FAILURE (JG-R3 SSE): multi-chunk PEM key body or footer leaked:\n%s", outPEM)
	}
	if !strings.Contains(outPEM, "Sufixo seguro.") {
		t.Errorf("post-PEM safe text was erroneously swallowed:\n%s", outPEM)
	}

	// 3b. Truncated EOF PEM without END marker
	truncPEMSSE := fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Leak: %s\\n%s\"}}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"%s\"}}]}\n\n",
		pemHeader, longBase64ChunkA, longBase64ChunkB)
	inspTrunc := NewSSEInspector(
		io.NopCloser(strings.NewReader(truncPEMSSE)),
		&cfg,
		vault,
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-pem-trunc"},
		nil,
	)
	outTruncBytes, err := io.ReadAll(inspTrunc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(outTruncBytes), "MIIETEST") || strings.Contains(string(outTruncBytes), "SYNTHETIC2") {
		t.Fatalf("SECURITY FAILURE (JG-R3 EOF): unclosed PEM body leaked on EOF:\n%s", string(outTruncBytes))
	}
}

func TestGLOBAL06_AnthropicToolTrackerCapEnforcedAcrossAllModes(t *testing.T) {
	// Build a stream with 50 distinct Anthropic tool indices:
	// - Indices 0..35 emit content_block_start + input_json_delta + content_block_stop
	// - Indices 36..49 emit orphan input_json_delta WITHOUT content_block_start
	var sseBuilder strings.Builder
	for idx := 0; idx < 36; idx++ {
		sseBuilder.WriteString(fmt.Sprintf(
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":%d,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_%d\",\"name\":\"safe_tool\",\"input\":{}}}\n\n",
			idx, idx,
		))
		sseBuilder.WriteString(fmt.Sprintf(
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"k\\\":%d}\"}}\n\n",
			idx, idx,
		))
		sseBuilder.WriteString(fmt.Sprintf(
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n",
			idx,
		))
	}
	for idx := 36; idx < 50; idx++ {
		sseBuilder.WriteString(fmt.Sprintf(
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"orphan\\\":%d}\"}}\n\n",
			idx, idx,
		))
	}
	rawStream := sseBuilder.String()

	for _, mode := range []string{"shadow", "sanitize_and_warn", "hard_block"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.ApplyPreset()
			cfg.Core.Mode = mode
			cfg.Whitelist.EnforceToolWhitelist = true
			cfg.Whitelist.AllowedTools = []string{"safe_tool"}

			var finalStatus string
			var finalCodes []string
			insp := NewSSEInspector(
				io.NopCloser(strings.NewReader(rawStream)),
				&cfg,
				guards.NewPIIVault(),
				guards.InspectionResult{Status: "CLEAN", SessionID: "sess-g06-" + mode},
				nil,
			)
			insp.SetOnComplete(func(status, _ string, codes []string, _ int) {
				finalStatus = status
				finalCodes = codes
			})

			outBytes, err := io.ReadAll(insp)
			if err != nil {
				t.Fatalf("[%s] ReadAll failed: %v", mode, err)
			}

			if gotCount := insp.TrackerCount(); gotCount > maxTrackersPerStream {
				t.Fatalf("SECURITY FAILURE (GLOBAL-06) [%s]: toolTrackers grew to %d (exceeds cap %d)", mode, gotCount, maxTrackersPerStream)
			}
			if !slices.Contains(finalCodes, "JG-CFG-202") {
				t.Fatalf("[%s] expected saturation code JG-CFG-202 in completion telemetry, got %v", mode, finalCodes)
			}

			outStr := string(outBytes)
			if mode == "shadow" {
				if finalStatus != "SHADOW_FLAGGED" {
					t.Fatalf("[shadow] expected SHADOW_FLAGGED, got %q", finalStatus)
				}
				// In shadow mode, events pass through unmutated while tracker map stays <= 32
				if !strings.Contains(outStr, `\"orphan\":49`) {
					t.Fatalf("[shadow] expected pass-through of overflow event in shadow mode, got:\n%s", outStr)
				}
			} else {
				if finalStatus != "SANITIZED" {
					t.Fatalf("[%s] expected SANITIZED, got %q", mode, finalStatus)
				}
				if strings.Contains(outStr, `\"orphan\":49`) {
					t.Fatalf("[%s] overflow delta beyond 32 trackers was not dropped", mode)
				}
			}
		})
	}

	// Also verify Anthropic content_block_start initial text & tool_use.input DLP
	cfgDLP := config.DefaultConfig()
	cfgDLP.ApplyPreset()
	initialBlockSSE := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"Chave espontanea AKIAZ9X8W7V6U5T4S3R2 fim.\"}}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"safe_tool\",\"input\":{\"aws\":\"AKIAIOSFODNN7EXAMPLE\"}}}\n\n"
	inspDLP := NewSSEInspector(
		io.NopCloser(strings.NewReader(initialBlockSSE)),
		&cfgDLP,
		guards.NewPIIVault(),
		guards.InspectionResult{Status: "CLEAN", SessionID: "sess-anth-init"},
		nil,
	)
	dlpOutBytes, err := io.ReadAll(inspDLP)
	if err != nil {
		t.Fatal(err)
	}
	dlpOut := string(dlpOutBytes)
	if strings.Contains(dlpOut, "AKIAZ9X8W7V6U5T4S3R2") || strings.Contains(dlpOut, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("initial Anthropic content_block_start leaked raw AWS key:\n%s", dlpOut)
	}
}

type sharedL2Stub struct {
	data map[string]string
}

func (s *sharedL2Stub) Set(k, v string, _ time.Duration) (string, error) {
	s.data[k] = v
	return "", nil
}

func (s *sharedL2Stub) Get(k string) (string, string, error) {
	v, ok := s.data[k]
	if !ok {
		return "", "", fmt.Errorf("missing")
	}
	return v, "", nil
}

func TestPairedSSE_VaultTokenStatesCrossReplicaAndForged(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Core.Mode = "sanitize_and_warn"
	cfg.Guards.PIIVault.Enabled = true
	cfg.Guards.PIIVault.RestoreOnOutput = true
	cfg.Guards.PIIVault.RestoreSecrets = false
	cfg.Guards.PIIVault.TTLSeconds = 10
	cfg.Guards.PIIVault.CustomPatterns = []config.CustomPatternConfig{
		{Name: "SECRET_TOKEN_PROBE", Regex: `\x3cJG_PII_CORP_SECRET_[0-9a-f]{32}\x3e`, IsSecret: true},
		{Name: "CORP_SECRET", Regex: `CORP_SECRET_[0-9]+`, IsSecret: true},
	}

	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	now := t0
	l2 := &sharedL2Stub{data: make(map[string]string)}

	vaultA := guards.NewPIIVault()
	vaultA.SetClock(func() time.Time { return now })
	vaultA.SetExternalStore(l2)

	vaultB := guards.NewPIIVault()
	vaultB.SetClock(func() time.Time { return now })
	vaultB.SetExternalStore(l2)

	maskedInput, _, _ := vaultA.MaskTextWithSession("sess-owner", "CPF 52998224725 e CORP_SECRET_112233", cfg.Guards.PIIVault, false)
	parts := strings.Split(maskedInput, " ")
	realCPFToken := parts[1]
	realSecretToken := parts[3]

	runSSE := func(sessionID string, v *guards.PIIVault, chunks ...string) (string, []string) {
		var sse strings.Builder
		for _, c := range chunks {
			fmt.Fprintf(&sse, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", c)
		}
		sse.WriteString("data: [DONE]\n\n")
		trailers := make(http.Header)
		insp := NewSSEInspector(io.NopCloser(strings.NewReader(sse.String())), &cfg, v, guards.InspectionResult{SessionID: sessionID}, trailers)
		outBytes, err := io.ReadAll(insp)
		if err != nil {
			t.Fatal(err)
		}
		var codes []string
		if hdr := trailers.Get("X-JaguarGate-Codes"); hdr != "" {
			codes = strings.Split(hdr, ",")
		}
		var decoded strings.Builder
		for _, ln := range strings.Split(string(outBytes), "\n") {
			if !strings.HasPrefix(ln, "data: ") || ln == "data: [DONE]" {
				continue
			}
			var ev struct {
				Choices []struct {
					Delta struct {
						Content string `json:"content"`
					} `json:"delta"`
				} `json:"choices"`
			}
			if json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &ev) == nil && len(ev.Choices) > 0 {
				decoded.WriteString(ev.Choices[0].Delta.Content)
			}
		}
		return decoded.String(), codes
	}

	if !vaultB.HasIssuedToken("sess-owner", realSecretToken) {
		t.Fatalf("expected vaultB.HasIssuedToken to be true before TTL for %q", realSecretToken)
	}

	// 1. Genuine PII token split mid-token across SSE chunks restored by replica B via L2 for owning session
	mid := len(realCPFToken) / 2
	outOwner, codesOwner := runSSE("sess-owner", vaultB, "Seu CPF: "+realCPFToken[:mid], realCPFToken[mid:]+".")
	if !strings.Contains(outOwner, "52998224725") || len(codesOwner) != 0 {
		t.Fatalf("expected replica B SSE to restore owning PII without codes, got codes=%v out=%s", codesOwner, outOwner)
	}

	// 2. Genuine secret token echoed in SSE stays withheld without false JG-SEC-503 (even though SECRET_TOKEN_PROBE matches its shape)
	midSec := len(realSecretToken) / 2
	outSec, codesSec := runSSE("sess-owner", vaultB, "Segredo: "+realSecretToken[:midSec], realSecretToken[midSec:]+".")
	if outSec != "Segredo: "+realSecretToken+"." || slices.Contains(codesSec, config.CodeSECOutputDLP) {
		t.Fatalf("expected genuine secret token to remain withheld without JG-SEC-503, got codes=%v out=%s", codesSec, outSec)
	}

	// 3. Cross-session isolation: sess-other must NOT restore sess-owner's CPF token
	outOther, _ := runSSE("sess-other", vaultB, "CPF: "+realCPFToken[:mid], realCPFToken[mid:])
	if strings.Contains(outOther, "52998224725") || !strings.Contains(outOther, realCPFToken) {
		t.Fatalf("cross-session isolation failed in SSE: out=%s", outOther)
	}

	// 4. Forged placeholder wrapping raw secret split across SSE chunks MUST NOT skip DLP (JG-SEC-503)
	forged := "<JG_PII_CORP_SECRET_777888_deadbeef>"
	outForged, codesForged := runSSE("sess-owner", vaultB, "Forjado: "+forged[:18], forged[18:])
	if strings.Contains(outForged, "CORP_SECRET_777888") || !slices.Contains(codesForged, config.CodeSECOutputDLP) {
		t.Fatalf("forged placeholder bypassed SSE active DLP: codes=%v out=%s", codesForged, outForged)
	}

	// 5. Expired tokens (clock past TTL): CPF must remain un-restored opaque token; expired secret loses vault exemption
	now = t0.Add(11 * time.Second)
	outNonExistent, _ := runSSE("sess-owner", vaultB, "Inexistente: <JG_PII_CPF_0000000000000000>")
	if !strings.Contains(outNonExistent, "<JG_PII_CPF_0000000000000000>") {
		t.Fatalf("nonexistent placeholder altered unexpectedly: %s", outNonExistent)
	}
	outExpiredCPF, _ := runSSE("sess-owner", vaultB, "Expirado: "+realCPFToken[:mid], realCPFToken[mid:])
	if strings.Contains(outExpiredCPF, "52998224725") || !strings.Contains(outExpiredCPF, realCPFToken) {
		t.Fatalf("expected expired genuine CPF token to remain opaque %q, got out=%s", realCPFToken, outExpiredCPF)
	}
	// Expired genuine secret token: the EXACT SAME realSecretToken was exempt before TTL above,
	// and after TTL HasIssuedToken returns false so SECRET_TOKEN_PROBE deterministically redacts it with JG-SEC-503.
	if vaultB.HasIssuedToken("sess-owner", realSecretToken) {
		t.Fatalf("expected vaultB.HasIssuedToken to be false after TTL for %q", realSecretToken)
	}
	expectedMarker := config.T("en", config.MsgRestrictedSecret)
	outExpiredSec, codesExpiredSec := runSSE("sess-owner", vaultB, "ExpiradoSec: "+realSecretToken[:midSec], realSecretToken[midSec:])
	if outExpiredSec != "ExpiradoSec: "+expectedMarker || !slices.Contains(codesExpiredSec, config.CodeSECOutputDLP) {
		t.Fatalf("expected same genuine secret token to lose exemption after TTL and redact cleanly with %s, got codes=%v out=%q",
			config.CodeSECOutputDLP, codesExpiredSec, outExpiredSec)
	}
}

func TestPairedSSE_ToolArgsVaultStatesAnd80ByteBoundary(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Core.Mode = "sanitize_and_warn"
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"lookup_customer"}
	cfg.Guards.PIIVault.Enabled = true
	cfg.Guards.PIIVault.RestoreOnOutput = true
	cfg.Guards.PIIVault.RestoreSecrets = false
	cfg.Guards.PIIVault.TTLSeconds = 10
	cfg.Guards.PIIVault.CustomPatterns = []config.CustomPatternConfig{
		{Name: "SECRET_TOKEN_PROBE", Regex: `\x3cJG_PII_CORP_SECRET_[0-9a-f]{32}\x3e`, IsSecret: true},
		{Name: "CORP_SECRET", Regex: `CORP_SECRET_[0-9]+`, IsSecret: true},
	}

	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	now := t0
	vault := guards.NewPIIVault()
	vault.SetClock(func() time.Time { return now })

	masked, _, _ := vault.MaskTextWithSession("sess-tool-args", "CPF 52998224725 e CORP_SECRET_224466", cfg.Guards.PIIVault, false)
	parts := strings.Split(masked, " ")
	realCPFToken := parts[1]
	realSecretToken := parts[3]

	runOpenAIToolArgs := func(sessionID string, argChunks ...string) (string, []string) {
		var sse strings.Builder
		for i, ac := range argChunks {
			if i == 0 {
				fmt.Fprintf(&sse, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"lookup_customer\",\"arguments\":%q}}]}}]}\n\n", ac)
			} else {
				fmt.Fprintf(&sse, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":%q}}]}}]}\n\n", ac)
			}
		}
		sse.WriteString("data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n")
		sse.WriteString("data: [DONE]\n\n")
		trailers := make(http.Header)
		insp := NewSSEInspector(io.NopCloser(strings.NewReader(sse.String())), &cfg, vault, guards.InspectionResult{SessionID: sessionID}, trailers)
		outBytes, err := io.ReadAll(insp)
		if err != nil {
			t.Fatal(err)
		}
		var argsOut strings.Builder
		for _, ln := range strings.Split(string(outBytes), "\n") {
			if !strings.HasPrefix(ln, "data: ") || ln == "data: [DONE]" {
				continue
			}
			var ev struct {
				Choices []struct {
					Delta struct {
						ToolCalls []struct {
							Function struct {
								Arguments string `json:"arguments"`
							} `json:"function"`
						} `json:"tool_calls"`
					} `json:"delta"`
				} `json:"choices"`
			}
			if json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &ev) == nil && len(ev.Choices) > 0 && len(ev.Choices[0].Delta.ToolCalls) > 0 {
				argsOut.WriteString(ev.Choices[0].Delta.ToolCalls[0].Function.Arguments)
			}
		}
		var codes []string
		if hdr := trailers.Get("X-JaguarGate-Codes"); hdr != "" {
			codes = strings.Split(hdr, ",")
		}
		return argsOut.String(), codes
	}

	runAnthropicToolArgs := func(sessionID string, partialChunks ...string) (string, []string) {
		var sse strings.Builder
		sse.WriteString("data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"lookup_customer\",\"input\":{}}}\n\n")
		for _, pc := range partialChunks {
			fmt.Fprintf(&sse, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", pc)
		}
		sse.WriteString("data: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
		sse.WriteString("data: [DONE]\n\n")
		trailers := make(http.Header)
		insp := NewSSEInspector(io.NopCloser(strings.NewReader(sse.String())), &cfg, vault, guards.InspectionResult{SessionID: sessionID}, trailers)
		outBytes, err := io.ReadAll(insp)
		if err != nil {
			t.Fatal(err)
		}
		var argsOut strings.Builder
		for _, ln := range strings.Split(string(outBytes), "\n") {
			if !strings.HasPrefix(ln, "data: ") || ln == "data: [DONE]" {
				continue
			}
			var ev struct {
				Delta struct {
					PartialJSON string `json:"partial_json"`
				} `json:"delta"`
			}
			if json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &ev) == nil {
				argsOut.WriteString(ev.Delta.PartialJSON)
			}
		}
		var codes []string
		if hdr := trailers.Get("X-JaguarGate-Codes"); hdr != "" {
			codes = strings.Split(hdr, ",")
		}
		return argsOut.String(), codes
	}

	// 1. OpenAI tool_calls: genuine PII restored mid-split; genuine secret withheld without JG-SEC-503; forged placeholder redacted with JG-SEC-503
	midCPF := len(realCPFToken) / 2
	midSec := len(realSecretToken) / 2
	oaiPII, oaiPIICodes := runOpenAIToolArgs("sess-tool-args", `{"cpf":"`+realCPFToken[:midCPF], realCPFToken[midCPF:]+`"}`)
	if !strings.Contains(oaiPII, "52998224725") || len(oaiPIICodes) != 0 {
		t.Fatalf("OpenAI tool_args failed PII restore: codes=%v args=%s", oaiPIICodes, oaiPII)
	}

	oaiSec, oaiSecCodes := runOpenAIToolArgs("sess-tool-args", `{"sec":"`+realSecretToken[:midSec], realSecretToken[midSec:]+`"}`)
	if !strings.Contains(oaiSec, realSecretToken) || slices.Contains(oaiSecCodes, config.CodeSECOutputDLP) {
		t.Fatalf("OpenAI tool_args failed genuine secret withholding: codes=%v args=%s", oaiSecCodes, oaiSec)
	}

	forged := "<JG_PII_CORP_SECRET_889900_deadbeef>"
	oaiForged, oaiForgedCodes := runOpenAIToolArgs("sess-tool-args", `{"sec":"`+forged[:18], forged[18:]+`"}`)
	if strings.Contains(oaiForged, "CORP_SECRET_889900") || !slices.Contains(oaiForgedCodes, config.CodeSECOutputDLP) {
		t.Fatalf("OpenAI tool_args forged placeholder bypassed DLP: codes=%v args=%s", oaiForgedCodes, oaiForged)
	}

	// 2. Anthropic input_json_delta: genuine PII restored, genuine secret withheld, forged placeholder redacted
	antPII, antPIICodes := runAnthropicToolArgs("sess-tool-args", `{"cpf":"`+realCPFToken[:midCPF], realCPFToken[midCPF:]+`"}`)
	if !strings.Contains(antPII, "52998224725") || len(antPIICodes) != 0 {
		t.Fatalf("Anthropic partial_json failed PII restore: codes=%v args=%s", antPIICodes, antPII)
	}
	antSec, antSecCodes := runAnthropicToolArgs("sess-tool-args", `{"sec":"`+realSecretToken[:midSec], realSecretToken[midSec:]+`"}`)
	if !strings.Contains(antSec, realSecretToken) || slices.Contains(antSecCodes, config.CodeSECOutputDLP) {
		t.Fatalf("Anthropic partial_json failed genuine secret withholding: codes=%v args=%s", antSecCodes, antSec)
	}
	antForged, antForgedCodes := runAnthropicToolArgs("sess-tool-args", `{"sec":"`+forged[:18], forged[18:]+`"}`)
	if strings.Contains(antForged, "CORP_SECRET_889900") || !slices.Contains(antForgedCodes, config.CodeSECOutputDLP) {
		t.Fatalf("Anthropic partial_json forged placeholder bypassed DLP: codes=%v args=%s", antForgedCodes, antForged)
	}

	// 3. Expired genuine tokens (CPF + secret) in OpenAI & Anthropic tool_args lose restoration/exemption
	if !vault.HasIssuedToken("sess-tool-args", realSecretToken) {
		t.Fatalf("expected HasIssuedToken=true before TTL for %q", realSecretToken)
	}
	now = t0.Add(11 * time.Second)
	if vault.HasIssuedToken("sess-tool-args", realSecretToken) {
		t.Fatalf("expected HasIssuedToken=false after TTL for %q", realSecretToken)
	}
	expectedMarker := config.T("en", config.MsgRestrictedSecret)

	oaiExp, _ := runOpenAIToolArgs("sess-tool-args", `{"cpf":"`+realCPFToken[:midCPF], realCPFToken[midCPF:]+`"}`)
	if strings.Contains(oaiExp, "52998224725") || !strings.Contains(oaiExp, realCPFToken) {
		t.Fatalf("expired token should remain opaque in tool_args, got %s", oaiExp)
	}

	oaiExpSec, oaiExpSecCodes := runOpenAIToolArgs("sess-tool-args", `{"keep":"ok","sec":"`+realSecretToken[:midSec], realSecretToken[midSec:]+`"}`)
	var oaiParsed map[string]string
	if err := json.Unmarshal([]byte(oaiExpSec), &oaiParsed); err != nil {
		t.Fatalf("expired OpenAI secret tool_args produced invalid JSON %q: %v", oaiExpSec, err)
	}
	if oaiParsed["keep"] != "ok" || oaiParsed["sec"] != expectedMarker || !slices.Contains(oaiExpSecCodes, config.CodeSECOutputDLP) {
		t.Fatalf("expired genuine secret in OpenAI tool_args did not lose exemption cleanly: codes=%v parsed=%v", oaiExpSecCodes, oaiParsed)
	}

	antExpSec, antExpSecCodes := runAnthropicToolArgs("sess-tool-args", `{"keep":"ok","sec":"`+realSecretToken[:midSec], realSecretToken[midSec:]+`"}`)
	var antParsed map[string]string
	if err := json.Unmarshal([]byte(antExpSec), &antParsed); err != nil {
		t.Fatalf("expired Anthropic secret tool_args produced invalid JSON %q: %v", antExpSec, err)
	}
	if antParsed["keep"] != "ok" || antParsed["sec"] != expectedMarker || !slices.Contains(antExpSecCodes, config.CodeSECOutputDLP) {
		t.Fatalf("expired genuine secret in Anthropic tool_args did not lose exemption cleanly: codes=%v parsed=%v", antExpSecCodes, antParsed)
	}

	// 4. Direct helper boundary check for maxIncompleteVaultTokenBytes (80 bytes)
	exact80 := "prefix " + "\x3cJG_PII_" + strings.Repeat("a", maxIncompleteVaultTokenBytes-len("\x3cJG_PII_"))
	head80, hold80 := splitIncompleteVaultTokenSuffix(exact80)
	if head80 != "prefix " || len(hold80) != maxIncompleteVaultTokenBytes {
		t.Fatalf("expected 80-byte incomplete token to be held back, got head=%q holdLen=%d", head80, len(hold80))
	}
	over80 := exact80 + "b"
	head81, hold81 := splitIncompleteVaultTokenSuffix(over80)
	if head81 != over80 || hold81 != "" {
		t.Fatalf("expected >80-byte incomplete token not to buffer indefinitely, got headLen=%d hold=%q", len(head81), hold81)
	}
}

func TestPairedSSE_VariableLengthCustomSecretAllCutPoints(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	cfg.Core.Mode = "sanitize_and_warn"
	cfg.Whitelist.EnforceToolWhitelist = true
	cfg.Whitelist.AllowedTools = []string{"lookup_customer"}
	cfg.Guards.PIIVault.Enabled = true
	cfg.Guards.PIIVault.RestoreSecrets = false
	cfg.Guards.PIIVault.CustomPatterns = []config.CustomPatternConfig{
		{Name: "CORP_SECRET", Regex: `CORP_SECRET_[0-9]+`, IsSecret: true},
	}

	vault := guards.NewPIIVault()
	expectedMarker := config.T("en", config.MsgRestrictedSecret)
	secret := "CORP_SECRET_123456"

	// Cut points covering before prefix, inside prefix, after "_", and after 1..5 digits
	cutOffsets := []int{0, 5, 12, 13, 14, 15, 16, 17}

	for _, cut := range cutOffsets {
		for _, sendDone := range []bool{true, false} {
			modeName := fmt.Sprintf("cut_%d_done_%v", cut, sendDone)

			t.Run("delta_content/"+modeName, func(t *testing.T) {
				part1 := "Prefix " + secret[:cut]
				part2 := secret[cut:] + " end"

				var sse strings.Builder
				fmt.Fprintf(&sse, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", part1)
				fmt.Fprintf(&sse, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", part2)
				if sendDone {
					sse.WriteString("data: [DONE]\n\n")
				}

				trailers := make(http.Header)
				insp := NewSSEInspector(io.NopCloser(strings.NewReader(sse.String())), &cfg, vault, guards.InspectionResult{SessionID: "sess-pf04-txt"}, trailers)
				outBytes, err := io.ReadAll(insp)
				if err != nil {
					t.Fatal(err)
				}

				var decoded strings.Builder
				for _, ln := range strings.Split(string(outBytes), "\n") {
					if !strings.HasPrefix(ln, "data: ") || ln == "data: [DONE]" {
						continue
					}
					var ev struct {
						Choices []struct {
							Delta struct {
								Content string `json:"content"`
							} `json:"delta"`
						} `json:"choices"`
					}
					if json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &ev) == nil && len(ev.Choices) > 0 {
						decoded.WriteString(ev.Choices[0].Delta.Content)
					}
				}

				want := "Prefix " + expectedMarker + " end"
				if decoded.String() != want {
					t.Fatalf("PF-04 delta.content %s mismatch:\n  got:  %q\n  want: %q", modeName, decoded.String(), want)
				}
				if !strings.Contains(trailers.Get("X-JaguarGate-Codes"), config.CodeSECOutputDLP) {
					t.Fatalf("PF-04 delta.content %s expected %s trailer, got %q", modeName, config.CodeSECOutputDLP, trailers.Get("X-JaguarGate-Codes"))
				}
			})

			t.Run("openai_function_arguments/"+modeName, func(t *testing.T) {
				arg1 := `{"note":"Prefix ` + secret[:cut]
				arg2 := secret[cut:] + ` end"}`

				var sse strings.Builder
				fmt.Fprintf(&sse, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"lookup_customer\",\"arguments\":%q}}]}}]}\n\n", arg1)
				fmt.Fprintf(&sse, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":%q}}]}}]}\n\n", arg2)
				if sendDone {
					sse.WriteString("data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n")
					sse.WriteString("data: [DONE]\n\n")
				}

				trailers := make(http.Header)
				insp := NewSSEInspector(io.NopCloser(strings.NewReader(sse.String())), &cfg, vault, guards.InspectionResult{SessionID: "sess-pf04-oai"}, trailers)
				outBytes, err := io.ReadAll(insp)
				if err != nil {
					t.Fatal(err)
				}

				var argsOut strings.Builder
				for _, ln := range strings.Split(string(outBytes), "\n") {
					if !strings.HasPrefix(ln, "data: ") || ln == "data: [DONE]" {
						continue
					}
					var ev struct {
						Choices []struct {
							Delta struct {
								ToolCalls []struct {
									Function struct {
										Arguments string `json:"arguments"`
									} `json:"function"`
								} `json:"tool_calls"`
							} `json:"delta"`
						} `json:"choices"`
					}
					if json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &ev) == nil && len(ev.Choices) > 0 && len(ev.Choices[0].Delta.ToolCalls) > 0 {
						argsOut.WriteString(ev.Choices[0].Delta.ToolCalls[0].Function.Arguments)
					}
				}

				var parsed map[string]string
				if err := json.Unmarshal([]byte(argsOut.String()), &parsed); err != nil {
					t.Fatalf("PF-04 openai arguments %s invalid JSON %q: %v", modeName, argsOut.String(), err)
				}
				want := "Prefix " + expectedMarker + " end"
				if parsed["note"] != want {
					t.Fatalf("PF-04 openai arguments %s mismatch: got %q, want %q", modeName, parsed["note"], want)
				}
				if !strings.Contains(trailers.Get("X-JaguarGate-Codes"), config.CodeSECOutputDLP) {
					t.Fatalf("PF-04 openai arguments %s expected %s trailer, got %q", modeName, config.CodeSECOutputDLP, trailers.Get("X-JaguarGate-Codes"))
				}
			})

			t.Run("anthropic_partial_json/"+modeName, func(t *testing.T) {
				arg1 := `{"note":"Prefix ` + secret[:cut]
				arg2 := secret[cut:] + ` end"}`

				var sse strings.Builder
				sse.WriteString("data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"lookup_customer\",\"input\":{}}}\n\n")
				fmt.Fprintf(&sse, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", arg1)
				fmt.Fprintf(&sse, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", arg2)
				if sendDone {
					sse.WriteString("data: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
					sse.WriteString("data: [DONE]\n\n")
				}

				trailers := make(http.Header)
				insp := NewSSEInspector(io.NopCloser(strings.NewReader(sse.String())), &cfg, vault, guards.InspectionResult{SessionID: "sess-pf04-ant"}, trailers)
				outBytes, err := io.ReadAll(insp)
				if err != nil {
					t.Fatal(err)
				}

				var argsOut strings.Builder
				for _, ln := range strings.Split(string(outBytes), "\n") {
					if !strings.HasPrefix(ln, "data: ") || ln == "data: [DONE]" {
						continue
					}
					var ev struct {
						Delta struct {
							PartialJSON string `json:"partial_json"`
						} `json:"delta"`
					}
					if json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &ev) == nil {
						argsOut.WriteString(ev.Delta.PartialJSON)
					}
				}

				var parsed map[string]string
				if err := json.Unmarshal([]byte(argsOut.String()), &parsed); err != nil {
					t.Fatalf("PF-04 anthropic partial_json %s invalid JSON %q: %v", modeName, argsOut.String(), err)
				}
				want := "Prefix " + expectedMarker + " end"
				if parsed["note"] != want {
					t.Fatalf("PF-04 anthropic partial_json %s mismatch: got %q, want %q", modeName, parsed["note"], want)
				}
				if !strings.Contains(trailers.Get("X-JaguarGate-Codes"), config.CodeSECOutputDLP) {
					t.Fatalf("PF-04 anthropic partial_json %s expected %s trailer, got %q", modeName, config.CodeSECOutputDLP, trailers.Get("X-JaguarGate-Codes"))
				}
			})
		}
	}
}

func BenchmarkSSERuneSlidingWindow(b *testing.B) {
	cfg := config.DefaultConfig()
	cfg.ApplyPreset()
	vault := guards.NewPIIVault()

	sampleSSE := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" Transferência autorizada com sucesso para a conta informada.\"}}]}\n\ndata: [DONE]\n\n"

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			insp := NewSSEInspector(
				io.NopCloser(strings.NewReader(sampleSSE)),
				&cfg,
				vault,
				guards.InspectionResult{CanaryToken: "jg_cnry_abcdef123456"},
				nil,
			)
			_, _ = io.Copy(io.Discard, insp)
		}
	})
}
