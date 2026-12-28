package httpsmode

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/luckfu/gemini-hands/internal/codemode"
	"github.com/luckfu/gemini-hands/internal/runtime"
	"github.com/luckfu/gemini-hands/internal/server"
)

func TestMain(m *testing.M) {
	if codemode.IsWorker(os.Args[1:]) {
		codemode.RunWorker()
		return
	}
	os.Exit(m.Run())
}

// testCAIssuer is an in-memory X.509 Certificate Authority implementing certmagic.Issuer.
// It signs real leaf certificates for CertMagic CSRs without any external network traffic.
type testCAIssuer struct {
	key        string
	caCert     *x509.Certificate
	caPriv     *ecdsa.PrivateKey
	caDER      []byte
	rootPool   *x509.CertPool
	issueCount atomic.Int64
	serialSeq  atomic.Int64

	mu        sync.Mutex
	notBefore time.Time
	notAfter  time.Time
	failErr   error
}

func newTestCAIssuer(t *testing.T, issuerKey string) *testCAIssuer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Gemini Hands Local Test Root CA", Organization: []string{"Gemini Hands Test CA"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	iss := &testCAIssuer{
		key:       issuerKey,
		caCert:    caCert,
		caPriv:    priv,
		caDER:     der,
		rootPool:  pool,
		notBefore: now.Add(-1 * time.Hour),
		notAfter:  now.Add(90 * 24 * time.Hour),
	}
	iss.serialSeq.Store(100)
	return iss
}

func (c *testCAIssuer) setValidity(notBefore, notAfter time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.notBefore = notBefore
	c.notAfter = notAfter
}

func (c *testCAIssuer) setFailure(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failErr = err
}

func (c *testCAIssuer) IssuerKey() string {
	return c.key
}

func (c *testCAIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	c.issueCount.Add(1)
	c.mu.Lock()
	failErr := c.failErr
	nb := c.notBefore
	na := c.notAfter
	c.mu.Unlock()
	if failErr != nil {
		return nil, failErr
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %w", err)
	}
	serial := c.serialSeq.Add(1)
	cn := csr.Subject.CommonName
	if cn == "" && len(csr.DNSNames) > 0 {
		cn = csr.DNSNames[0]
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     append([]string(nil), csr.DNSNames...),
		IPAddresses:  append([]net.IP(nil), csr.IPAddresses...),
		NotBefore:    nb,
		NotAfter:     na,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, c.caCert, csr.PublicKey, c.caPriv)
	if err != nil {
		return nil, err
	}
	var chain bytes.Buffer
	_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: c.caDER})
	return &certmagic.IssuedCertificate{
		Certificate: chain.Bytes(),
	}, nil
}

func writeSyntheticManagedCert(t *testing.T, ca *testCAIssuer, storageDir, domain string, serial int64, notBefore, notAfter time.Time) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, ca.caCert, &priv.PublicKey, ca.caPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(storageDir, "certificates", ca.IssuerKey(), domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var certPEM bytes.Buffer
	_ = pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	_ = pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: ca.caDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	metaJSON := fmt.Sprintf(`{"sans":[%q],"issuer_data":{}}`, domain)

	if err := os.WriteFile(filepath.Join(dir, domain+".crt"), certPEM.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, domain+".key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, domain+".json"), []byte(metaJSON), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStoragePathsStatusAndStagingIsolation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GEMINI_HANDS_HOME", home)
	t.Setenv("GEMINI_SPACE_HOME", "")

	prodDir := StorageDirFor(false)
	stgDir := StorageDirFor(true)
	if prodDir == stgDir {
		t.Fatalf("production and staging directories must be isolated, both were %q", prodDir)
	}
	if !strings.HasSuffix(prodDir, filepath.Join("certmagic", "production")) {
		t.Fatalf("unexpected prodDir %q", prodDir)
	}
	if !strings.HasSuffix(stgDir, filepath.Join("certmagic", "staging")) {
		t.Fatalf("unexpected stgDir %q", stgDir)
	}

	// Read-only InspectStoredCert on non-existent storage directory must not create directories.
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	missing := InspectStoredCert(prodDir, "mcp.example.com", now)
	if missing.Exists || missing.Err != nil {
		t.Fatalf("expected clean non-existent result, got %+v", missing)
	}
	if _, err := os.Stat(prodDir); !os.IsNotExist(err) {
		t.Fatalf("InspectStoredCert must be strictly read-only, stat err=%v", err)
	}

	// SaveStatus writes 0600 atomic JSON; LoadStatus reads it back cleanly.
	rec := StatusRecord{
		Domain:              "mcp.example.com",
		Staging:             true,
		StorageDir:          stgDir,
		State:               "renewal_error",
		LastError:           "rateLimited",
		LastErrorAt:         "2026-12-27T11:00:00Z",
		LastErrorWasRenewal: true,
	}
	if err := SaveStatus("", rec); err != nil {
		t.Fatalf("SaveStatus: %v", err)
	}
	stInfo, err := os.Stat(StatusFilePath())
	if err != nil {
		t.Fatalf("stat status file: %v", err)
	}
	if stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on https-status.json, got %04o", stInfo.Mode().Perm())
	}
	loaded, ok, err := LoadStatus("")
	if err != nil || !ok || loaded.LastError != "rateLimited" || !loaded.LastErrorWasRenewal || !loaded.Staging {
		t.Fatalf("unexpected loaded status: ok=%v err=%v rec=%+v", ok, err, loaded)
	}

	// Valid certificate outside renewal window.
	ca := newTestCAIssuer(t, "test-acme-v02")
	writeSyntheticManagedCert(t, ca, prodDir, "mcp.example.com", 201, now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour))
	validInfo := InspectStoredCert(prodDir, "mcp.example.com", now)
	if !validInfo.Exists || validInfo.Expired || validInfo.NeedsRenewal || validInfo.Err != nil {
		t.Fatalf("expected healthy cert outside renewal window, got %+v", validInfo)
	}

	// Staging storage remains empty while production has a cert.
	if stgCheck := InspectStoredCert(stgDir, "mcp.example.com", now); stgCheck.Exists {
		t.Fatalf("staging storage should not see production certificate: %+v", stgCheck)
	}

	// Valid certificate inside renewal window (< 1/3 of 90d = < 30d remaining).
	writeSyntheticManagedCert(t, ca, stgDir, "mcp.example.com", 202, now.Add(-70*24*time.Hour), now.Add(20*24*time.Hour))
	renewInfo := InspectStoredCert(stgDir, "mcp.example.com", now)
	if !renewInfo.Exists || renewInfo.Expired || !renewInfo.NeedsRenewal {
		t.Fatalf("expected cert inside renewal window, got %+v", renewInfo)
	}

	// Expired certificate.
	expDir := filepath.Join(home, "expired-store")
	writeSyntheticManagedCert(t, ca, expDir, "mcp.example.com", 203, now.Add(-95*24*time.Hour), now.Add(-5*24*time.Hour))
	expInfo := InspectStoredCert(expDir, "mcp.example.com", now)
	if !expInfo.Exists || !expInfo.Expired || !expInfo.NeedsRenewal {
		t.Fatalf("expected expired cert, got %+v", expInfo)
	}

	// Corrupted private key file.
	corruptDir := filepath.Join(home, "corrupt-store")
	writeSyntheticManagedCert(t, ca, corruptDir, "mcp.example.com", 204, now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour))
	keyFile := filepath.Join(corruptDir, "certificates", ca.IssuerKey(), "mcp.example.com", "mcp.example.com.key")
	if err := os.WriteFile(keyFile, []byte("not-a-valid-pem-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptInfo := InspectStoredCert(corruptDir, "mcp.example.com", now)
	if !corruptInfo.Corrupted || corruptInfo.Err == nil {
		t.Fatalf("expected corrupted key error, got %+v", corruptInfo)
	}
}

type mockDNSResolver struct {
	v4  []net.IP
	v6  []net.IP
	err error
}

func (m mockDNSResolver) LookupIP(_ context.Context, network, _ string) ([]net.IP, error) {
	if m.err != nil {
		return nil, m.err
	}
	if network == "ip4" {
		return m.v4, nil
	}
	return m.v6, nil
}

func TestPreflightAndDNSStates(t *testing.T) {
	// 1. Domain record splitting & DNSPod guide (including multi-part TLDs & IPv6 AAAA).
	cases := []struct {
		domain   string
		ip       string
		wantHost string
		wantZone string
		wantType string
	}{
		{"mcp.example.com", "203.0.113.10", "mcp", "example.com", "A"},
		{"example.com", "203.0.113.10", "@", "example.com", "A"},
		{"api.dev.example.com.cn", "203.0.113.10", "api.dev", "example.com.cn", "A"},
		{"example.com.cn", "2001:db8::8", "@", "example.com.cn", "AAAA"},
	}
	for _, tc := range cases {
		guide := BuildDNSGuide(tc.domain, tc.ip)
		if guide.HostRecord != tc.wantHost || guide.Zone != tc.wantZone || guide.RecordType != tc.wantType {
			t.Fatalf("BuildDNSGuide(%q, %q) = %+v, want host=%q zone=%q type=%q",
				tc.domain, tc.ip, guide, tc.wantHost, tc.wantZone, tc.wantType)
		}
	}

	// 2. DNS resolution states: OK, Mismatch (NAT), NotFound (NXDOMAIN), Private/Fake-IP, NetworkError.
	ctx := context.Background()
	okCheck := CheckDNS(ctx, mockDNSResolver{v4: []net.IP{net.ParseIP("203.0.113.10")}}, "mcp.example.com", "203.0.113.10")
	if okCheck.Status != DNSStatusOK || !okCheck.Matched {
		t.Fatalf("expected DNSStatusOK, got %+v", okCheck)
	}

	mismatch := CheckDNS(ctx, mockDNSResolver{v4: []net.IP{net.ParseIP("203.0.113.99")}}, "mcp.example.com", "203.0.113.10")
	if mismatch.Status != DNSStatusMismatch || mismatch.Matched {
		t.Fatalf("expected DNSStatusMismatch, got %+v", mismatch)
	}

	nxErr := &net.DNSError{Err: "no such host", Name: "mcp.example.com", IsNotFound: true}
	notFound := CheckDNS(ctx, mockDNSResolver{err: nxErr}, "mcp.example.com", "203.0.113.10")
	if notFound.Status != DNSStatusNotFound {
		t.Fatalf("expected DNSStatusNotFound, got %+v", notFound)
	}

	for _, badIP := range []string{"198.18.0.25", "10.0.0.5", "127.0.0.1", "100.64.1.9"} {
		priv := CheckDNS(ctx, mockDNSResolver{v4: []net.IP{net.ParseIP(badIP)}}, "mcp.example.com", "")
		if priv.Status != DNSStatusPrivateOrFakeIP {
			t.Fatalf("expected DNSStatusPrivateOrFakeIP for %s, got %+v", badIP, priv)
		}
	}

	netTimeout := &net.DNSError{Err: "i/o timeout", Name: "mcp.example.com", IsTimeout: true}
	netErrCheck := CheckDNS(ctx, mockDNSResolver{err: netTimeout}, "mcp.example.com", "203.0.113.10")
	if netErrCheck.Status != DNSStatusNetworkError {
		t.Fatalf("expected DNSStatusNetworkError, got %+v", netErrCheck)
	}

	// 3. Environment preflight: NAT private IP, port 443 EACCES, port 80 EADDRINUSE, read-only unwritable dir, clock skew.
	home := t.TempDir()
	ws := t.TempDir()
	unwritableParent := filepath.Join(home, "locked")
	if err := os.MkdirAll(unwritableParent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unwritableParent, 0o700) })

	skewedClock := time.Date(2024, 5, 1, 0, 0, 0, 0, time.UTC)
	rep := CheckEnvironment(EnvCheckOptions{
		ListenHost: "0.0.0.0",
		HTTPSPort:  443,
		HTTPPort:   80,
		Workspace:  ws,
		Domain:     "mcp.example.com",
		StorageDir: filepath.Join(unwritableParent, "certmagic"),
		ReadOnly:   true,
		Now:        func() time.Time { return skewedClock },
		InterfaceIPs: func() ([]net.Addr, error) {
			ip, ipNet, _ := net.ParseCIDR("172.16.10.5/24")
			ipNet.IP = ip
			return []net.Addr{ipNet}, nil
		},
		ListenFn: func(_, addr string) (net.Listener, error) {
			if strings.HasSuffix(addr, ":443") {
				return nil, &net.OpError{Op: "listen", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EACCES}}
			}
			return nil, &net.OpError{Op: "listen", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EADDRINUSE}}
		},
	})
	if !rep.BehindNAT || len(rep.PrivateIPv4) != 1 || rep.PrivateIPv4[0] != "172.16.10.5" {
		t.Fatalf("expected NAT detection, got %+v", rep)
	}
	if rep.Port443.State != PortPermissionDenied {
		t.Fatalf("expected Port443 PortPermissionDenied, got %+v", rep.Port443)
	}
	if rep.Port80.State != PortInUse {
		t.Fatalf("expected Port80 PortInUse, got %+v", rep.Port80)
	}
	if rep.StorageOK {
		t.Fatalf("expected unwritable StorageDir to report StorageOK=false")
	}
	if rep.ClockOK || rep.ClockWarning == "" {
		t.Fatalf("expected skewed system clock warning, got %+v", rep)
	}
	if rep.ReadyToBind443() {
		t.Fatalf("ReadyToBind443 must be false when port 443 and storage fail")
	}
}

func TestHostAllowedAndWrapHostGuard(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	guarded := WrapHostGuard("mcp.example.com", 18443, inner)

	for _, goodHost := range []string{"mcp.example.com", "MCP.EXAMPLE.COM", "mcp.example.com:443", "mcp.example.com:18443"} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Host = goodHost
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected Host %q to pass, got %d", goodHost, rec.Code)
		}
	}

	for _, badHost := range []string{"", "127.0.0.1", "127.0.0.1:443", "203.0.113.10", "evil.example.com", "mcp.example.com.evil.com", "mcp.example.com:9999"} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Host = badHost
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Fatalf("expected Host %q to fail with 421, got %d", badHost, rec.Code)
		}
	}
}

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveLoopbackPort (requires local loopback socket bind permission): %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func newDomainMappedHTTPSClient(domain, targetLoopbackAddr string, rootPool *x509.CertPool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, _, err := net.SplitHostPort(addr)
			if err == nil && strings.EqualFold(h, domain) {
				return dialer.DialContext(ctx, network, targetLoopbackAddr)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    rootPool,
			MinVersion: tls.VersionTLS12,
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}
}

func fetchPeerLeafCert(t *testing.T, addr, serverName string, rootPool *x509.CertPool) (*x509.Certificate, uint16) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		ServerName: serverName,
		RootCAs:    rootPool,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Dial(%s, SNI=%q) failed: %v", addr, serverName, err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		t.Fatalf("no peer certificates returned")
	}
	return state.PeerCertificates[0], state.Version
}

func TestCertMagicFullCertificateLifecycle(t *testing.T) {
	home := t.TempDir()
	ws1 := t.TempDir()
	ws2 := t.TempDir()
	t.Setenv("GEMINI_HANDS_HOME", home)
	t.Setenv("GEMINI_SPACE_HOME", "")

	ca := newTestCAIssuer(t, "local-test-ca")
	storageDir := StorageDirFor(false)
	statusPath := StatusFilePath()
	const domain = "mcp.example.com"

	// --- 1. First Start (no cert on disk -> auto-issues synchronously, port 80 active for ACME HTTP-01 only) ---
	httpsPort := reserveLoopbackPort(t)
	http80Port := reserveLoopbackPort(t)
	rt1 := runtime.New(2000, ws1)
	handler1 := server.HandlerWith(rt1, server.Options{
		Connect:    "https",
		PublicBase: "https://" + domain,
		ListenHost: "127.0.0.1",
		ListenPort: httpsPort,
		OwnerToken: "owner-secret-token-12345",
		Workspace:  ws1,
	})

	ctx1, cancel1 := context.WithCancel(context.Background())
	ready1 := make(chan RunningInfo, 1)
	errCh1 := make(chan error, 1)
	var log1 bytes.Buffer
	go func() {
		errCh1 <- ListenAndServe(ctx1, rt1, handler1, ServeOptions{
			Domain:       domain,
			ListenHost:   "127.0.0.1",
			HTTPSPort:    httpsPort,
			HTTPPort:     http80Port,
			StorageDir:   storageDir,
			StatusPath:   statusPath,
			StatusOut:    &log1,
			CustomIssuer: ca,
			ReadyCh:      ready1,
		})
	}()

	var info1 RunningInfo
	select {
	case info1 = <-ready1:
	case err := <-errCh1:
		t.Fatalf("first ListenAndServe failed unexpectedly: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for first HTTPS server ready")
	}
	if ca.issueCount.Load() != 1 {
		t.Fatalf("expected exactly 1 certificate issuance on first start, got %d", ca.issueCount.Load())
	}
	if !info1.HTTP80Active {
		t.Fatalf("expected optional HTTP-80 challenge listener to be active, got %+v", info1)
	}

	leaf1, tlsVer := fetchPeerLeafCert(t, info1.HTTPSAddr, domain, ca.rootPool)
	if tlsVer < tls.VersionTLS12 {
		t.Fatalf("expected TLS >= 1.2, got 0x%x", tlsVer)
	}
	if leaf1.VerifyHostname(domain) != nil {
		t.Fatalf("issued leaf cert SANs %v did not match %s", leaf1.DNSNames, domain)
	}
	firstSerial := leaf1.SerialNumber.Int64()

	// Verify HTTPS /healthz succeeds via mapped domain client.
	httpsClient1 := newDomainMappedHTTPSClient(domain, info1.HTTPSAddr, ca.rootPool)
	resp, err := httpsClient1.Get("https://" + domain + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	healthBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(healthBody), `"connect":"https"`) {
		t.Fatalf("unexpected healthz response: %d %s", resp.StatusCode, string(healthBody))
	}

	// Verify Port 80 exposes ZERO business endpoints (/healthz, /mcp, /web must all return 404).
	for _, p := range []string{"/healthz", "/mcp", "/web"} {
		r80, err := http.Get("http://" + info1.HTTP80Addr + p)
		if err != nil {
			t.Fatalf("port 80 GET %s: %v", p, err)
		}
		r80.Body.Close()
		if r80.StatusCode != http.StatusNotFound {
			t.Fatalf("port 80 %s must return 404 (ACME challenge only), got %d", p, r80.StatusCode)
		}
	}

	cancel1()
	if err := <-errCh1; err != nil {
		t.Fatalf("graceful shutdown 1 failed: %v", err)
	}

	// --- 2. Restart + Workspace Change + Port 80 Occupied -> Reuses Valid Cert (0 new orders) & Port 443 TLS-ALPN-01 Fallback ---
	busy80Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy80Ln.Close()
	occupied80Port := busy80Ln.Addr().(*net.TCPAddr).Port

	httpsPort2 := reserveLoopbackPort(t)
	rt2 := runtime.New(2000, ws2) // Modified workspace!
	handler2 := server.HandlerWith(rt2, server.Options{
		Connect:    "https",
		PublicBase: "https://" + domain,
		ListenHost: "127.0.0.1",
		ListenPort: httpsPort2,
		OwnerToken: "owner-secret-token-12345",
		Workspace:  ws2,
	})
	ctx2, cancel2 := context.WithCancel(context.Background())
	ready2 := make(chan RunningInfo, 1)
	errCh2 := make(chan error, 1)
	var log2 bytes.Buffer
	go func() {
		errCh2 <- ListenAndServe(ctx2, rt2, handler2, ServeOptions{
			Domain:       domain,
			ListenHost:   "127.0.0.1",
			HTTPSPort:    httpsPort2,
			HTTPPort:     occupied80Port, // Port 80 is busy!
			StorageDir:   storageDir,
			StatusPath:   statusPath,
			StatusOut:    &log2,
			CustomIssuer: ca,
			ReadyCh:      ready2,
		})
	}()

	var info2 RunningInfo
	select {
	case info2 = <-ready2:
	case err := <-errCh2:
		t.Fatalf("restart ListenAndServe failed: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for restarted HTTPS server")
	}
	if ca.issueCount.Load() != 1 {
		t.Fatalf("restart/workspace change MUST reuse existing valid certificate without re-issuing; issueCount=%d", ca.issueCount.Load())
	}
	if info2.HTTP80Active {
		t.Fatalf("expected HTTP80Active=false when port 80 is occupied")
	}
	if !strings.Contains(log2.String(), "Loaded existing valid HTTPS certificate") {
		t.Fatalf("expected reuse log notice, got:\n%s", log2.String())
	}
	leaf2, _ := fetchPeerLeafCert(t, info2.HTTPSAddr, domain, ca.rootPool)
	if leaf2.SerialNumber.Int64() != firstSerial {
		t.Fatalf("expected reused certificate serial %d, got %d", firstSerial, leaf2.SerialNumber.Int64())
	}
	cancel2()
	if err := <-errCh2; err != nil {
		t.Fatalf("graceful shutdown 2 failed: %v", err)
	}

	// --- 3. Port 443 Occupied -> Fails Closed Immediately (No Port Shift, No HTTP Fallback) ---
	busy443Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	occupied443Port := busy443Ln.Addr().(*net.TCPAddr).Port
	errBusy := ListenAndServe(context.Background(), rt2, handler2, ServeOptions{
		Domain:        domain,
		ListenHost:    "127.0.0.1",
		HTTPSPort:     occupied443Port,
		DisableHTTP80: true,
		StorageDir:    storageDir,
		StatusPath:    statusPath,
		CustomIssuer:  ca,
	})
	_ = busy443Ln.Close()
	if errBusy == nil || !strings.Contains(errBusy.Error(), "already in use") || !strings.Contains(errBusy.Error(), "automatic port switching is disabled") {
		t.Fatalf("expected clear port-in-use fail-closed error, got: %v", errBusy)
	}

	// --- 4. Domain Change -> Automatically Requests Certificate for New Domain ---
	const newDomain = "api2.example.com"
	httpsPortNewDom := reserveLoopbackPort(t)
	ctxDom, cancelDom := context.WithCancel(context.Background())
	readyDom := make(chan RunningInfo, 1)
	errChDom := make(chan error, 1)
	go func() {
		errChDom <- ListenAndServe(ctxDom, rt2, handler2, ServeOptions{
			Domain:        newDomain,
			ListenHost:    "127.0.0.1",
			HTTPSPort:     httpsPortNewDom,
			DisableHTTP80: true,
			StorageDir:    storageDir,
			StatusPath:    statusPath,
			CustomIssuer:  ca,
			ReadyCh:       readyDom,
		})
	}()
	infoDom := <-readyDom
	if ca.issueCount.Load() != 2 {
		t.Fatalf("expected new certificate order for changed domain %s, issueCount=%d", newDomain, ca.issueCount.Load())
	}
	leafDom, _ := fetchPeerLeafCert(t, infoDom.HTTPSAddr, newDomain, ca.rootPool)
	if leafDom.VerifyHostname(newDomain) != nil {
		t.Fatalf("expected leaf cert for %s, got SANs %v", newDomain, leafDom.DNSNames)
	}
	cancelDom()
	<-errChDom

	// --- 5. Automatic Background Renewal Inside Renewal Window (Hot-Swaps New Cert) ---
	renewStore := filepath.Join(home, "renew-ok-store")
	now := time.Now().UTC()
	writeSyntheticManagedCert(t, ca, renewStore, domain, 500, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour))
	ca.setValidity(now.Add(-1*time.Hour), now.Add(90*24*time.Hour))
	beforeRenewCount := ca.issueCount.Load()

	httpsPortRenew := reserveLoopbackPort(t)
	ctxRen, cancelRen := context.WithCancel(context.Background())
	readyRen := make(chan RunningInfo, 1)
	errChRen := make(chan error, 1)
	go func() {
		errChRen <- ListenAndServe(ctxRen, rt2, handler2, ServeOptions{
			Domain:        domain,
			ListenHost:    "127.0.0.1",
			HTTPSPort:     httpsPortRenew,
			DisableHTTP80: true,
			StorageDir:    renewStore,
			StatusPath:    statusPath,
			CustomIssuer:  ca,
			ReadyCh:       readyRen,
		})
	}()
	infoRen := <-readyRen
	var renewedSerial int64
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		leafNow, _ := fetchPeerLeafCert(t, infoRen.HTTPSAddr, domain, ca.rootPool)
		renewedSerial = leafNow.SerialNumber.Int64()
		if renewedSerial != 500 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if ca.issueCount.Load() <= beforeRenewCount || renewedSerial == 500 {
		t.Fatalf("expected background auto-renewal to replace serial 500, got serial=%d issueCount=%d->%d",
			renewedSerial, beforeRenewCount, ca.issueCount.Load())
	}
	cancelRen()
	<-errChRen

	// --- 6. Renewal Failure While Old Cert Is Still Valid -> Preserves Service With Valid Old Cert ---
	failRenewStore := filepath.Join(home, "renew-fail-store")
	failStatusPath := filepath.Join(home, "renew-fail-status.json")
	writeSyntheticManagedCert(t, ca, failRenewStore, domain, 600, now.Add(-75*24*time.Hour), now.Add(15*24*time.Hour))
	ca.setFailure(errors.New("simulated Let's Encrypt outage"))

	httpsPortFailRen := reserveLoopbackPort(t)
	ctxFailRen, cancelFailRen := context.WithCancel(context.Background())
	readyFailRen := make(chan RunningInfo, 1)
	errChFailRen := make(chan error, 1)
	go func() {
		errChFailRen <- ListenAndServe(ctxFailRen, rt2, handler2, ServeOptions{
			Domain:        domain,
			ListenHost:    "127.0.0.1",
			HTTPSPort:     httpsPortFailRen,
			DisableHTTP80: true,
			StorageDir:    failRenewStore,
			StatusPath:    failStatusPath,
			CustomIssuer:  ca,
			ReadyCh:       readyFailRen,
		})
	}()

	select {
	case infoFailRen := <-readyFailRen:
		deadlineFail := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadlineFail) {
			if st, ok, _ := LoadStatus(failStatusPath); ok && strings.Contains(st.LastError, "simulated Let's Encrypt outage") {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		leafStillServing, _ := fetchPeerLeafCert(t, infoFailRen.HTTPSAddr, domain, ca.rootPool)
		if leafStillServing.SerialNumber.Int64() != 600 {
			t.Fatalf("expected valid old cert serial 600 to keep serving during renewal outage, got %d", leafStillServing.SerialNumber.Int64())
		}
		stRec, ok, _ := LoadStatus(failStatusPath)
		if !ok || !strings.Contains(stRec.LastError, "simulated Let's Encrypt outage") || !stRec.LastErrorWasRenewal {
			t.Fatalf("expected renewal error persisted in https-status.json, got ok=%v rec=%+v", ok, stRec)
		}
	case err := <-errChFailRen:
		t.Fatalf("renewal failure must NOT crash service while old cert is still valid: %v", err)
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for server with failing background renewal")
	}
	cancelFailRen()
	<-errChFailRen
	ca.setFailure(nil)

	// --- 7. Expired Cert + CA Failure Fails Closed; Corrupted Key Fails Closed With Clear Error ---
	expiredStore := filepath.Join(home, "expired-live-store")
	writeSyntheticManagedCert(t, ca, expiredStore, domain, 700, now.Add(-100*24*time.Hour), now.Add(-1*time.Hour))
	ca.setFailure(errors.New("CA unreachable for expired cert"))
	errExpFail := ListenAndServe(context.Background(), rt2, handler2, ServeOptions{
		Domain:        domain,
		ListenHost:    "127.0.0.1",
		HTTPSPort:     reserveLoopbackPort(t),
		DisableHTTP80: true,
		StorageDir:    expiredStore,
		StatusPath:    filepath.Join(home, "exp-status.json"),
		CustomIssuer:  ca,
	})
	if errExpFail == nil || !strings.Contains(errExpFail.Error(), "failed to obtain HTTPS certificate") {
		t.Fatalf("expected expired unrenewable cert to fail closed, got: %v", errExpFail)
	}
	ca.setFailure(nil)

	corruptLiveStore := filepath.Join(home, "corrupt-live-store")
	writeSyntheticManagedCert(t, ca, corruptLiveStore, domain, 701, now.Add(-5*24*time.Hour), now.Add(85*24*time.Hour))
	badKeyPath := filepath.Join(corruptLiveStore, "certificates", ca.IssuerKey(), domain, domain+".key")
	if err := os.WriteFile(badKeyPath, []byte("CORRUPT_KEY_DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	errCorrupt := ListenAndServe(context.Background(), rt2, handler2, ServeOptions{
		Domain:        domain,
		ListenHost:    "127.0.0.1",
		HTTPSPort:     reserveLoopbackPort(t),
		DisableHTTP80: true,
		StorageDir:    corruptLiveStore,
		StatusPath:    filepath.Join(home, "corrupt-status.json"),
		CustomIssuer:  ca,
	})
	if errCorrupt == nil || !strings.Contains(errCorrupt.Error(), "corrupted or missing private key") {
		t.Fatalf("expected descriptive corrupted key error, got: %v", errCorrupt)
	}
}

func TestEndToEndTLS_SNI_OAuth_MCP_Web_AndKeyProtection(t *testing.T) {
	home := t.TempDir()
	workspace := t.TempDir()
	t.Setenv("GEMINI_HANDS_HOME", home)
	t.Setenv("GEMINI_SPACE_HOME", "")

	const (
		domain     = "mcp.example.com"
		ownerToken = "owner-password-https-e2e-2026"
	)
	ca := newTestCAIssuer(t, "e2e-staging-ca")
	httpsPort := reserveLoopbackPort(t)

	rt := runtime.New(3000, workspace)
	handler := server.HandlerWith(rt, server.Options{
		Connect:    "https",
		PublicBase: "https://" + domain,
		ListenHost: "127.0.0.1",
		ListenPort: httpsPort,
		OwnerToken: ownerToken,
		Workspace:  workspace,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan RunningInfo, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- ListenAndServe(ctx, rt, handler, ServeOptions{
			Domain:        domain,
			ListenHost:    "127.0.0.1",
			HTTPSPort:     httpsPort,
			DisableHTTP80: true,
			Staging:       true,
			CustomIssuer:  ca,
			ReadyCh:       ready,
		})
	}()

	var info RunningInfo
	select {
	case info = <-ready:
	case err := <-errCh:
		t.Fatalf("ListenAndServe failed: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for E2E HTTPS server")
	}
	if !strings.HasSuffix(info.StorageDir, filepath.Join("certmagic", "staging")) {
		t.Fatalf("expected staging storage dir, got %s", info.StorageDir)
	}
	ordersBeforeAttacks := ca.issueCount.Load()

	// --- 1. Strict TLS SNI Security: Reject Empty SNI, Bare IP SNI, and Unconfigured Domain SNI ---
	for _, badSNI := range []string{"", "127.0.0.1", "evil.example.com"} {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", info.HTTPSAddr, &tls.Config{
			ServerName:         badSNI,
			InsecureSkipVerify: true,
		})
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected TLS handshake with SNI=%q to be rejected, but it succeeded", badSNI)
		}
	}
	if ca.issueCount.Load() != ordersBeforeAttacks {
		t.Fatalf("unknown SNI must NEVER trigger dynamic on-demand certificate requests")
	}

	// --- 2. HTTP Host Header Mismatch over Valid TLS Handshake -> 421 Misdirected Request ---
	httpsClient := newDomainMappedHTTPSClient(domain, info.HTTPSAddr, ca.rootPool)
	spoofReq, err := http.NewRequest(http.MethodGet, "https://"+domain+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	spoofReq.Host = "spoofed.example.com"
	spoofResp, err := httpsClient.Do(spoofReq)
	if err != nil {
		t.Fatalf("spoofed Host request failed: %v", err)
	}
	spoofResp.Body.Close()
	if spoofResp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 Misdirected Request for spoofed Host header, got %d", spoofResp.StatusCode)
	}

	// --- 3. Web Console (/web) & OAuth Protected Resource Metadata over Native HTTPS ---
	webResp, err := httpsClient.Get("https://" + domain + "/web")
	if err != nil {
		t.Fatalf("GET /web over HTTPS: %v", err)
	}
	webHTML, _ := io.ReadAll(webResp.Body)
	webResp.Body.Close()
	if webResp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(webHTML)), "<html") {
		t.Fatalf("unexpected /web response: %d", webResp.StatusCode)
	}

	metaResp, err := httpsClient.Get("https://" + domain + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatalf("GET oauth-protected-resource: %v", err)
	}
	metaBytes, _ := io.ReadAll(metaResp.Body)
	metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusOK || strings.Contains(string(metaBytes), "http://127.0.0.1") || !strings.Contains(string(metaBytes), "https://"+domain+"/mcp") {
		t.Fatalf("unexpected oauth protected resource metadata: %d %s", metaResp.StatusCode, string(metaBytes))
	}

	// --- 4. Unauthenticated /mcp Returns 401 With HTTPS WWW-Authenticate Discovery ---
	unauthResp, err := httpsClient.Post("https://"+domain+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatalf("unauthenticated /mcp POST: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthResp.Header.Get("WWW-Authenticate"), "https://"+domain+"/.well-known/oauth-protected-resource/mcp") {
		t.Fatalf("expected 401 with https WWW-Authenticate, got %d hdr=%q", unauthResp.StatusCode, unauthResp.Header.Get("WWW-Authenticate"))
	}

	// --- 5. Full OAuth 2.0 Dynamic Client Registration + PKCE S256 + Owner Approval + Token Exchange over TLS ---
	accessToken := obtainOAuthTokenOverHTTPS(t, httpsClient, "https://"+domain, ownerToken)

	// --- 6. Real Go MCP SDK Streamable HTTP Client over Native HTTPS ---
	mcpHTTPClient := &http.Client{
		Transport: oauthBearerTransport{
			token: accessToken,
			base:  httpsClient.Transport,
		},
		Timeout: 15 * time.Second,
	}
	mcpCtx, mcpCancel := context.WithTimeout(ctx, 15*time.Second)
	defer mcpCancel()
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "gemini-https-e2e", Version: "1.0"}, nil)
	session, err := mcpClient.Connect(mcpCtx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + domain + "/mcp",
		HTTPClient:           mcpHTTPClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect over native HTTPS failed: %v", err)
	}

	// Verify server_info reports connect="https", localMcp=null, publicMcp="https://mcp.example.com/mcp".
	infoRes, err := session.CallTool(mcpCtx, &mcp.CallToolParams{Name: "server_info"})
	if err != nil || infoRes.IsError {
		t.Fatalf("server_info over HTTPS failed: %+v err=%v", infoRes, err)
	}
	infoJSON := extractMCPText(infoRes)
	if strings.Contains(infoJSON, "http://127.0.0.1") {
		t.Fatalf("server_info leaked plaintext 127.0.0.1 URL: %s", infoJSON)
	}
	var srvInfo map[string]any
	if err := json.Unmarshal([]byte(infoJSON), &srvInfo); err != nil {
		t.Fatalf("unmarshal server_info: %v (%s)", err, infoJSON)
	}
	if srvInfo["connect"] != "https" || srvInfo["localMcp"] != nil || srvInfo["publicMcp"] != "https://"+domain+"/mcp" {
		t.Fatalf("unexpected https server_info: %#v", srvInfo)
	}

	// Verify write_file + read_file inside workspace over native HTTPS.
	targetFile := filepath.Join(workspace, "hello-https.txt")
	wRes, err := session.CallTool(mcpCtx, &mcp.CallToolParams{
		Name:      "write_file",
		Arguments: map[string]any{"Path": targetFile, "Content": "native certmagic https works!\n"},
	})
	if err != nil || wRes.IsError {
		t.Fatalf("write_file over HTTPS failed: %+v err=%v", wRes, err)
	}
	rRes, err := session.CallTool(mcpCtx, &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"Path": targetFile},
	})
	if err != nil || rRes.IsError || !strings.Contains(extractMCPText(rRes), "native certmagic https works!") {
		t.Fatalf("read_file over HTTPS failed: %+v err=%v", rRes, err)
	}

	// Verify existing workspace/sensitive-root confinement blocks MCP read_file & list_dir on ~/.gemini-hands/certmagic/!
	keyPath := filepath.Join(info.StorageDir, "certificates", ca.IssuerKey(), domain, domain+".key")
	if _, statErr := os.Stat(keyPath); statErr != nil {
		t.Fatalf("expected private key file on disk at %s: %v", keyPath, statErr)
	}
	readKeyAttempt, err := session.CallTool(mcpCtx, &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"Path": keyPath},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !readKeyAttempt.IsError || strings.Contains(extractMCPText(readKeyAttempt), "PRIVATE KEY") {
		t.Fatalf("MCP read_file MUST NOT allow reading TLS private key in ~/.gemini-hands/certmagic: %s", extractMCPText(readKeyAttempt))
	}
	listCertDirAttempt, err := session.CallTool(mcpCtx, &mcp.CallToolParams{
		Name:      "list_dir",
		Arguments: map[string]any{"Path": info.StorageDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !listCertDirAttempt.IsError {
		t.Fatalf("MCP list_dir MUST NOT allow listing ~/.gemini-hands/certmagic: %s", extractMCPText(listCertDirAttempt))
	}

	_ = session.Close()
	cancel()
	select {
	case srvErr := <-errCh:
		if srvErr != nil {
			t.Fatalf("expected clean graceful shutdown error=nil, got %v", srvErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("graceful shutdown timed out")
	}
}

type oauthBearerTransport struct {
	token string
	base  http.RoundTripper
}

func (o oauthBearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+o.token)
	return o.base.RoundTrip(clone)
}

func obtainOAuthTokenOverHTTPS(t *testing.T, httpsClient *http.Client, baseOrigin, ownerToken string) string {
	t.Helper()
	const redirectURI = "http://127.0.0.1/oauth-cb"
	regPayload := fmt.Sprintf(`{"client_name":"Gemini Web","token_endpoint_auth_method":"none","redirect_uris":[%q]}`, redirectURI)
	regResp, err := httpsClient.Post(baseOrigin+"/register", "application/json", strings.NewReader(regPayload))
	if err != nil {
		t.Fatalf("OAuth /register failed: %v", err)
	}
	defer regResp.Body.Close()
	var regDoc map[string]any
	if err := json.NewDecoder(regResp.Body).Decode(&regDoc); err != nil {
		t.Fatal(err)
	}
	clientID, _ := regDoc["client_id"].(string)
	if regResp.StatusCode != http.StatusCreated || clientID == "" {
		t.Fatalf("unexpected /register response %d: %#v", regResp.StatusCode, regDoc)
	}

	verifier := "pkce-verifier-https-native-test-0123456789"
	challengeBytes := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challengeBytes[:])},
		"code_challenge_method": {"S256"},
		"response_type":         {"code"},
		"state":                 {"https-state-1"},
	}

	noRedirect := &http.Client{
		Transport:     httpsClient.Transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	authResp, err := noRedirect.Get(baseOrigin + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatalf("OAuth /authorize failed: %v", err)
	}
	authResp.Body.Close()
	loc, err := url.Parse(authResp.Header.Get("Location"))
	if err != nil || authResp.StatusCode != http.StatusFound || loc.Query().Get("txn") == "" {
		t.Fatalf("unexpected /authorize redirect %d %q", authResp.StatusCode, authResp.Header.Get("Location"))
	}

	approveForm := url.Values{
		"txn":         {loc.Query().Get("txn")},
		"owner_token": {ownerToken},
	}
	approveResp, err := noRedirect.Post(baseOrigin+"/oauth/approve", "application/x-www-form-urlencoded", strings.NewReader(approveForm.Encode()))
	if err != nil {
		t.Fatalf("OAuth /oauth/approve failed: %v", err)
	}
	approveResp.Body.Close()
	cbURL, err := url.Parse(approveResp.Header.Get("Location"))
	if err != nil || approveResp.StatusCode != http.StatusSeeOther || cbURL.Query().Get("code") == "" {
		t.Fatalf("unexpected /oauth/approve redirect %d %q", approveResp.StatusCode, approveResp.Header.Get("Location"))
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {cbURL.Query().Get("code")},
		"code_verifier": {verifier},
		"client_id":     {clientID},
	}
	tokResp, err := httpsClient.Post(baseOrigin+"/token", "application/x-www-form-urlencoded", strings.NewReader(tokForm.Encode()))
	if err != nil {
		t.Fatalf("OAuth /token failed: %v", err)
	}
	defer tokResp.Body.Close()
	var tokDoc map[string]any
	if err := json.NewDecoder(tokResp.Body).Decode(&tokDoc); err != nil {
		t.Fatal(err)
	}
	access, _ := tokDoc["access_token"].(string)
	if tokResp.StatusCode != http.StatusOK || access == "" {
		t.Fatalf("unexpected /token response %d: %#v", tokResp.StatusCode, tokDoc)
	}
	return access
}

func extractMCPText(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var b strings.Builder
	for _, item := range res.Content {
		if tc, ok := item.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}
