package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadMissingFile(t *testing.T) {
	t.Setenv("GEMINI_HANDS_HOME", t.TempDir())
	_, err := Load()
	if err != ErrNotFound {
		t.Fatalf("got %v", err)
	}
}

func TestParseWorkspaceAndRejectBadPort(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GEMINI_HANDS_HOME", home)
	t.Setenv("HOME", home)
	cfg, err := Parse([]byte(`{"connect":"local","workspace":"~","listenPort":7676,"holdMs":45000}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Workspace != home {
		t.Fatalf("workspace %s, want %s", cfg.Workspace, home)
	}
	if _, err := Parse([]byte(`{"listenPort":0}`)); err == nil {
		t.Fatal("port 0 should fail")
	}
	if _, err := Parse([]byte(`{"connect":"public"}`)); err == nil {
		t.Fatal("public mode without a URL should fail")
	}
}

func TestHTTPSModeParseAndEndpointResolution(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GEMINI_HANDS_HOME", home)
	t.Setenv("HOME", home)

	cfg, err := Parse([]byte(`{"connect":"https","domain":"MCP.Example.com","httpsStaging":true,"acmeEmail":"ops@example.com","workspace":"~"}`))
	if err != nil {
		t.Fatalf("unexpected https parse error: %v", err)
	}
	if cfg.Connect != "https" || cfg.ListenPort != DefaultHTTPSPort || cfg.PublicBaseURL != "https://mcp.example.com" {
		t.Fatalf("unexpected parsed https config: %+v", cfg)
	}
	if cfg.HTTPSDomain() != "mcp.example.com" || !cfg.HTTPSStaging || cfg.ACMEEmail != "ops@example.com" {
		t.Fatalf("unexpected https fields: %+v", cfg)
	}

	ep := ResolveEndpoint(cfg)
	if ep.ListenHost != "0.0.0.0" || ep.ListenPort != 443 {
		t.Fatalf("unexpected https endpoint host/port: %+v", ep)
	}
	if ep.LocalBaseURL != "" {
		t.Fatalf("https endpoint must not emit plaintext LocalBaseURL, got %q", ep.LocalBaseURL)
	}
	if len(ep.MCPURLs) != 1 || ep.MCPURLs[0] != "https://mcp.example.com/mcp" {
		t.Fatalf("https endpoint MCPURLs polluted: %#v", ep.MCPURLs)
	}
	for _, u := range ep.MCPURLs {
		if strings.HasPrefix(u, "http://") {
			t.Fatalf("unexpected http:// URL in https endpoint: %q", u)
		}
	}

	for _, bad := range []string{
		`{"connect":"https"}`,
		`{"connect":"https","publicBaseUrl":"http://mcp.example.com"}`,
		`{"connect":"https","publicBaseUrl":"https://1.2.3.4"}`,
		`{"connect":"https","publicBaseUrl":"https://localhost"}`,
		`{"connect":"https","publicBaseUrl":"https://*.example.com"}`,
		`{"connect":"https","publicBaseUrl":"https://mcp.example.com:8443"}`,
		`{"connect":"https","publicBaseUrl":"https://mcp.example.com","listenPort":8443}`,
		`{"connect":"https","publicBaseUrl":"https://mcp.example.com","acmeEmail":"not-an-email"}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("expected invalid https config to fail: %s", bad)
		}
	}

	// Switching between modes via ApplyUpdates manages port 443 <-> 7676 automatically.
	localCfg, err := Defaults()
	if err != nil {
		t.Fatal(err)
	}
	updates, err := ParseSetPairs([]string{"connect=https", "domain=mcp.example.com", "staging=true"})
	if err != nil {
		t.Fatalf("ParseSetPairs failed: %v", err)
	}
	toHTTPS, err := ApplyUpdates(localCfg, updates)
	if err != nil {
		t.Fatalf("ApplyUpdates to https failed: %v", err)
	}
	if toHTTPS.Connect != "https" || toHTTPS.ListenPort != 443 || toHTTPS.PublicBaseURL != "https://mcp.example.com" || !toHTTPS.HTTPSStaging {
		t.Fatalf("unexpected toHTTPS config: %+v", toHTTPS)
	}

	backUpdates, err := ParseSetPairs([]string{"connect=local"})
	if err != nil {
		t.Fatal(err)
	}
	backLocal, err := ApplyUpdates(toHTTPS, backUpdates)
	if err != nil {
		t.Fatalf("ApplyUpdates back to local failed: %v", err)
	}
	if backLocal.Connect != "local" || backLocal.ListenPort != DefaultPort || backLocal.PublicBaseURL != "" {
		t.Fatalf("unexpected backLocal config: %+v", backLocal)
	}
}

func TestDefaultsUseHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg, err := Defaults()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Workspace != home || cfg.ListenPort != DefaultPort || cfg.HoldMs != DefaultHold {
		t.Fatalf("%+v", cfg)
	}
	if _, err := os.Stat(filepath.Join(home, "missing")); !os.IsNotExist(err) && err != nil {
		t.Fatal(err)
	}
}

func TestExpandWorkspaceWindowsEnvQuotesAndDollarDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	gotPercent, err := ExpandWorkspace(`%USERPROFILE%/Desktop`)
	if err != nil {
		t.Fatalf("ExpandWorkspace percent var failed: %v", err)
	}
	if gotPercent != filepath.Join(home, "Desktop") {
		t.Fatalf("got %q, want %q", gotPercent, filepath.Join(home, "Desktop"))
	}

	gotQuoted, err := ExpandWorkspace(`"` + filepath.Join(home, "work") + `"`)
	if err != nil {
		t.Fatalf("ExpandWorkspace quoted path failed: %v", err)
	}
	if gotQuoted != filepath.Join(home, "work") {
		t.Fatalf("got %q, want %q", gotQuoted, filepath.Join(home, "work"))
	}

	// Unset $variables must stay intact so folders like $shared or C$ are not corrupted.
	dollarDir := filepath.Join(home, "$shared_unset_dir")
	gotDollar, err := ExpandWorkspace(dollarDir)
	if err != nil {
		t.Fatalf("ExpandWorkspace dollar dir failed: %v", err)
	}
	if gotDollar != dollarDir {
		t.Fatalf("dollar dir corrupted: got %q, want %q", gotDollar, dollarDir)
	}
}
