package doctor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luckfu/gemini-hands/internal/auth"
	"github.com/luckfu/gemini-hands/internal/config"
	"github.com/luckfu/gemini-hands/internal/httpsmode"
)

type stubResolver struct {
	ipv4 []net.IP
	ipv6 []net.IP
	err  error
}

func (s stubResolver) LookupIP(_ context.Context, network, _ string) ([]net.IP, error) {
	if s.err != nil {
		return nil, s.err
	}
	if network == "ip4" {
		return s.ipv4, nil
	}
	return s.ipv6, nil
}

func writeTestSelfSignedCert(t *testing.T, storageDir, issuerKey, domain string, notBefore, notAfter time.Time) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: domain},
		Issuer:       pkix.Name{CommonName: "Test Let's Encrypt R3", Organization: []string{"Let's Encrypt"}},
		DNSNames:     []string{domain},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(storageDir, "certificates", issuerKey, domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, domain+".crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, domain+".key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorHTTPSReadOnlyHealthyAndStatus(t *testing.T) {
	home := t.TempDir()
	ws := t.TempDir()
	t.Setenv("GEMINI_HANDS_HOME", home)
	t.Setenv("GEMINI_SPACE_HOME", "")

	cfg := config.Config{
		Connect:       "https",
		ListenHost:    "0.0.0.0",
		ListenPort:    443,
		PublicBaseURL: "https://mcp.example.com",
		HTTPSStaging:  true,
		HoldMs:        45000,
		Workspace:     ws,
		Language:      "en",
	}
	if _, err := config.Write(cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.EnsureOwnerToken(); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	storageDir := httpsmode.StorageDirFor(true)
	writeTestSelfSignedCert(t, storageDir, "acme-staging-v02", "mcp.example.com", now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour))

	// Write a stale http.json (dead PID) and a historical renewal error in https-status.json.
	// Read-only doctor/status MUST NOT delete stale http.json or mutate any files.
	staleHTTPPath := filepath.Join(home, "http.json")
	if err := os.WriteFile(staleHTTPPath, []byte(`{"pid":99999999,"connect":"https","listenHost":"0.0.0.0","listenPort":443}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := httpsmode.SaveStatus("", httpsmode.StatusRecord{
		Domain:              "mcp.example.com",
		Staging:             true,
		LastError:           "temporary ACME timeout",
		LastErrorAt:         "2026-12-26T00:00:00Z",
		LastErrorWasRenewal: true,
	}); err != nil {
		t.Fatal(err)
	}

	code, report := ReportWithOptions(Options{
		Now: func() time.Time { return now },
		Resolver: stubResolver{
			ipv4: []net.IP{net.ParseIP("203.0.113.10")},
		},
		EnvOptions: &httpsmode.EnvCheckOptions{
			ListenHost: "0.0.0.0",
			HTTPSPort:  443,
			HTTPPort:   80,
			Workspace:  ws,
			Domain:     "mcp.example.com",
			Staging:    true,
			StorageDir: storageDir,
			Now:        func() time.Time { return now },
			ListenFn: func(_, address string) (net.Listener, error) {
				if strings.HasSuffix(address, ":80") {
					return nil, &net.OpError{Op: "listen", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EADDRINUSE}}
				}
				return dummyListener{}, nil
			},
		},
	})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d:\n%s", code, report)
	}
	if strings.Contains(report, "http://127.0.0.1:443") {
		t.Fatalf("doctor report leaked plaintext 127.0.0.1:443 URL:\n%s", report)
	}
	for _, want := range []string{
		"https://mcp.example.com/mcp",
		"HTTPS Domain: mcp.example.com (Let's Encrypt Staging)",
		"HTTPS Service: stopped",
		"DNS Resolution: ok (203.0.113.10)",
		"Port 443 (HTTPS / TLS-ALPN-01): available",
		"Port 80 (optional ACME HTTP-01): unavailable",
		"Certificate Storage: " + storageDir + " (writable)",
		"Certificate Validity:",
		"80.0 days remaining",
		"Auto-Renewal: ready",
		"Last Certificate Error (renewal at 2026-12-26T00:00:00Z): temporary ACME timeout",
		"OAuth: enabled (owner password configured",
		"Sandbox:",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("doctor report missing %q:\n%s", want, report)
		}
	}

	// Verify read-only guarantee: stale http.json must still exist untouched.
	if _, err := os.Stat(staleHTTPPath); err != nil {
		t.Fatalf("read-only doctor deleted or mutated stale http.json: %v", err)
	}
}

func TestDoctorHTTPSDetectsPermissionAndExpiredCertErrors(t *testing.T) {
	home := t.TempDir()
	ws := t.TempDir()
	t.Setenv("GEMINI_HANDS_HOME", home)
	t.Setenv("GEMINI_SPACE_HOME", "")

	cfg := config.Config{
		Connect:       "https",
		ListenHost:    "0.0.0.0",
		ListenPort:    443,
		PublicBaseURL: "https://expired.example.com",
		HoldMs:        45000,
		Workspace:     ws,
		Language:      "en",
	}
	if _, err := config.Write(cfg); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	storageDir := httpsmode.StorageDirFor(false)
	writeTestSelfSignedCert(t, storageDir, "acme-v02", "expired.example.com", now.Add(-100*24*time.Hour), now.Add(-2*24*time.Hour))

	// Read-only doctor when certmagic/production doesn't exist for another fresh dir must NOT create certmagic/ directory.
	code, report := ReportWithOptions(Options{
		Now: func() time.Time { return now },
		Resolver: stubResolver{},
		EnvOptions: &httpsmode.EnvCheckOptions{
			ListenHost: "0.0.0.0",
			HTTPSPort:  443,
			HTTPPort:   80,
			Workspace:  ws,
			Domain:     "expired.example.com",
			Staging:    false,
			StorageDir: storageDir,
			Now:        func() time.Time { return now },
			ListenFn: func(_, _ string) (net.Listener, error) {
				return nil, &net.OpError{Op: "listen", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EACCES}}
			},
		},
	})
	if code == 0 {
		t.Fatalf("expected non-zero exit code for expired cert + port 443 EACCES + missing DNS:\n%s", report)
	}
	for _, want := range []string{
		"Port 443 (HTTPS): permission denied",
		"cap_net_bind_service=+ep",
		"Certificate Validity: EXPIRED",
		"DNS Resolution: no A or AAAA DNS records found",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("error report missing %q:\n%s", want, report)
		}
	}
}

type dummyListener struct{}

func (dummyListener) Accept() (net.Conn, error) { return nil, os.ErrClosed }
func (dummyListener) Close() error              { return nil }
func (dummyListener) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4zero, Port: 443} }
