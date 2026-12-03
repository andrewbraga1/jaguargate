package config

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMinimalThreeLineConfigAndPresets(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "jaguargate.yaml")

	minimalYAML := `
core:
  version: "1.0"
  language: "pt-BR"
  preset: "strict"
`
	if err := os.WriteFile(cfgFile, []byte(minimalYAML), 0600); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}

	cfg, err := LoadFromFile(cfgFile)
	if err != nil {
		t.Fatalf("expected valid 3-line config, got error: %v", err)
	}

	if cfg.Core.Mode != "hard_block" {
		t.Errorf("expected strict preset to set mode='hard_block', got %q", cfg.Core.Mode)
	}
	if !cfg.Whitelist.EnforceToolWhitelist {
		t.Errorf("expected strict preset to enable EnforceToolWhitelist")
	}
}

func TestEnvVarInterpolation(t *testing.T) {
	t.Setenv("JAGUARGATE_WEBHOOK_URL", "https://hooks.slack.com/services/T00/B00/X00")
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "jaguargate.yaml")

	yamlContent := `
core:
  version: "1.0"
  language: "en"
  preset: "balanced"
telemetry:
  webhooks:
    enabled: true
    url: "${JAGUARGATE_WEBHOOK_URL}"
`
	if err := os.WriteFile(cfgFile, []byte(yamlContent), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFromFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Telemetry.Webhooks.URL != "https://hooks.slack.com/services/T00/B00/X00" {
		t.Errorf("env interpolation failed, got %q", cfg.Telemetry.Webhooks.URL)
	}
}

func TestConcurrentLockFreeAtomicReadsAndWrites(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "jaguargate.yaml")

	initial := `
core:
  version: "1.0"
  language: "pt-BR"
  preset: "balanced"
`
	if err := os.WriteFile(cfgFile, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()

	var wg sync.WaitGroup
	// Spawn 50 concurrent reader goroutines doing 200 reads each (10,000 reads)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				snap := mgr.Get()
				if snap.Core.Version != "1.0" {
					t.Errorf("unexpected version: %s", snap.Core.Version)
				}
			}
		}()
	}

	// Concurrently swap configuration pointers 50 times
	wg.Add(1)
	go func() {
		defer wg.Done()
		for k := 0; k < 50; k++ {
			alt := DefaultConfig()
			if k%2 == 0 {
				alt.Core.Preset = "strict"
			} else {
				alt.Core.Preset = "permissive"
			}
			alt.ApplyPreset()
			mgr.current.Store(&alt)
		}
	}()

	wg.Wait()
}

func TestStrictPresetEmptyMCPAllowlistWarnsAndIsRestricted(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Core.Preset = "strict"
	cfg.ApplyPreset()
	if !cfg.IsMCPServerRestricted() || len(cfg.Whitelist.AllowedMCPServers) != 0 {
		t.Fatalf("expected strict default to yield restricted empty allowlist, got %v", cfg.Whitelist.AllowedMCPServers)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("expected advisory warning for strict + empty allowed_mcp_servers")
	}

	cfg.Whitelist.AllowedMCPServers = []string{"mcp-a"}
	if len(cfg.Warnings()) != 0 {
		t.Fatalf("unexpected warnings with explicit allowlist: %v", cfg.Warnings())
	}

	cfg.Network.MCP.Enabled = false
	cfg.Whitelist.AllowedMCPServers = nil
	if len(cfg.Warnings()) != 0 {
		t.Fatalf("no warning expected when MCP is disabled: %v", cfg.Warnings())
	}
}

func TestGLOBAL07_StrictKnownFieldsEnumsPatternsAndHotReloadPreservation(t *testing.T) {
	invalidYAMLFixtures := []struct {
		name    string
		ext     string
		content string
		wantErr string
	}{
		{
			name: "misplaced_authorized_servers_under_mcp",
			ext:  ".yaml",
			content: `
core:
  version: "1.0"
  preset: "strict"
network:
  mcp:
    authorized_servers:
      - "mcp-allowed"
`,
			wantErr: "authorized_servers",
		},
		{
			name: "typo_in_allowed_mcp_servers",
			ext:  ".yaml",
			content: `
core:
  version: "1.0"
whitelist:
  allowed_mcp_server:
    - "mcp-a"
`,
			wantErr: "allowed_mcp_server",
		},
		{
			name:    "unknown_field_in_json",
			ext:     ".json",
			content: `{"core":{"version":"1.0","preset":"balanced"},"unknown_root":true}`,
			wantErr: "unknown field",
		},
		{
			name:    "trailing_garbage_in_json",
			ext:     ".json",
			content: `{"core":{"version":"1.0"}}{"extra":1}`,
			wantErr: "trailing data",
		},
		{
			name: "typo_in_preset_enum",
			ext:  ".yaml",
			content: `
core:
  version: "1.0"
  preset: "stict"
`,
			wantErr: "invalid core.preset",
		},
		{
			name: "invalid_custom_regex",
			ext:  ".yaml",
			content: `
core:
  version: "1.0"
guards:
  pii_vault:
    custom_patterns:
      - name: "BROKEN"
        regex: "[unclosed"
        is_secret: true
`,
			wantErr: "custom_patterns",
		},
	}

	tmpDir := t.TempDir()
	for _, tc := range invalidYAMLFixtures {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmpDir, tc.name+tc.ext)
			if err := os.WriteFile(p, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadFromFile(p)
			if err == nil {
				t.Fatalf("expected LoadFromFile to reject invalid config %s, but it succeeded", tc.name)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}

	// Hot-reload test: invalid edit with unknown field must trigger onError and preserve previous valid snapshot
	liveCfgPath := filepath.Join(tmpDir, "live_jaguargate.yaml")
	validInitial := `
core:
  version: "1.0"
  preset: "balanced"
whitelist:
  allowed_mcp_servers:
    - "mcp-prod-a"
`
	if err := os.WriteFile(liveCfgPath, []byte(validInitial), 0600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(liveCfgPath)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	var reloadCount atomic.Int32
	var errCount atomic.Int32
	if err := mgr.StartHotReload(
		func(_ *Config) { reloadCount.Add(1) },
		func(_ error) { errCount.Add(1) },
	); err != nil {
		t.Fatalf("StartHotReload failed: %v", err)
	}

	// Write invalid YAML containing unknown key
	brokenUpdate := `
core:
  version: "1.0"
  preset: "strict"
network:
  mcp:
    authorized_servers: ["bad-key"]
`
	if err := os.WriteFile(liveCfgPath, []byte(brokenUpdate), 0600); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && errCount.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if errCount.Load() == 0 {
		t.Fatalf("expected hot-reload onError callback to fire on unknown YAML field")
	}

	snapAfterBadEdit := mgr.Get()
	if snapAfterBadEdit.Core.Preset != "balanced" || snapAfterBadEdit.Core.Mode != "sanitize_and_warn" {
		t.Fatalf("previous valid config was NOT preserved after rejected hot-reload: %+v", snapAfterBadEdit.Core)
	}

	// Now write a valid strict update and confirm atomic swap succeeds
	validStrictUpdate := `
core:
  version: "1.0"
  preset: "strict"
whitelist:
  allowed_mcp_servers:
    - "mcp-prod-strict"
`
	if err := os.WriteFile(liveCfgPath, []byte(validStrictUpdate), 0600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && reloadCount.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if reloadCount.Load() == 0 || mgr.Get().Core.Mode != "hard_block" {
		t.Fatalf("expected valid hot-reload update to swap config to hard_block, got mode=%q", mgr.Get().Core.Mode)
	}
}

func BenchmarkAtomicConfigRead(b *testing.B) {
	tmpDir := b.TempDir()
	cfgFile := filepath.Join(tmpDir, "jaguargate.yaml")
	_ = os.WriteFile(cfgFile, []byte("core:\n  version: \"1.0\"\n  language: \"en\"\n  preset: \"balanced\"\n"), 0600)

	mgr, err := NewManager(cfgFile)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = mgr.Get()
		}
	})
}
