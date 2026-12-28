package httpsmode

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"

	"github.com/luckfu/gemini-hands/internal/config"
	"github.com/luckfu/gemini-hands/internal/runtime"
)

// ServeOptions configures the native CertMagic HTTPS server.
type ServeOptions struct {
	Domain         string
	ListenHost     string
	HTTPSPort      int
	HTTPPort       int
	DisableHTTP80  bool
	Staging        bool
	ACMEEmail      string
	StorageDir     string
	StatusPath     string
	StatusOut      io.Writer

	// Optional overrides for local ACME/Pebble integration tests and deterministic unit tests.
	CustomCA           string
	TrustedRoots       *x509.CertPool
	CustomIssuer       certmagic.Issuer
	RenewalWindowRatio float64
	ReadyCh            chan<- RunningInfo
}

// RunningInfo reports the live bound ports and HTTP-80 challenge state once serving starts.
type RunningInfo struct {
	Domain       string
	HTTPSAddr    string
	HTTP80Addr   string
	HTTP80Active bool
	HTTP80Note   string
	Staging      bool
	StorageDir   string
}

// WrapHostGuard enforces that every incoming HTTPS request has an HTTP Host header
// matching the configured domain (and port 443 or httpsPort), rejecting bare-IP or spoofed Host requests.
func WrapHostGuard(domain string, httpsPort int, next http.Handler) http.Handler {
	canonDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if httpsPort <= 0 {
		httpsPort = config.DefaultHTTPSPort
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !HostAllowed(r.Host, canonDomain, httpsPort) {
			http.Error(w, "misdirected request: Host does not match configured HTTPS domain", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// HostAllowed reports whether hostHeader matches domain on standard port 443 (or explicit httpsPort).
func HostAllowed(hostHeader, domain string, httpsPort int) bool {
	raw := strings.TrimSpace(hostHeader)
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if raw == "" || domain == "" || strings.ContainsAny(raw, " \t\r\n/") {
		return false
	}
	if httpsPort <= 0 {
		httpsPort = config.DefaultHTTPSPort
	}
	host := raw
	port := ""
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host = h
		port = p
	} else if strings.Contains(raw, ":") {
		return false
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host != domain {
		return false
	}
	if port == "" || port == "443" || port == strconv.Itoa(httpsPort) {
		return true
	}
	return false
}

// ListenAndServe binds mandatory HTTPS port 443 (never shifting ports or falling back to HTTP),
// optionally binds port 80 strictly for ACME HTTP-01 challenges (no business routes),
// obtains or reuses certificates via CertMagic, and serves handler until ctx is canceled.
func ListenAndServe(ctx context.Context, rt *runtime.Runtime, handler http.Handler, opts ServeOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	domain, _, err := config.NormalizeHTTPSDomain(opts.Domain)
	if err != nil {
		return err
	}
	host := strings.TrimSpace(opts.ListenHost)
	if host == "" {
		host = "0.0.0.0"
	}
	httpsPort := opts.HTTPSPort
	if httpsPort <= 0 {
		httpsPort = config.DefaultHTTPSPort
	}
	httpPort := opts.HTTPPort
	if httpPort <= 0 {
		httpPort = config.DefaultHTTPChallengePort
	}
	storageDir := strings.TrimSpace(opts.StorageDir)
	if storageDir == "" {
		storageDir = StorageDirFor(opts.Staging)
	}
	statusPath := strings.TrimSpace(opts.StatusPath)
	if statusPath == "" {
		statusPath = StatusFilePath()
	}

	if ok, msg := checkStorageDir(storageDir, false); !ok {
		return &config.Error{Msg: msg}
	}

	httpsBindAddr := net.JoinHostPort(host, strconv.Itoa(httpsPort))
	ln443, err := net.Listen("tcp", httpsBindAddr)
	if err != nil {
		return formatHTTPSBindError(host, httpsPort, err)
	}
	actualHTTPSPort := httpsPort
	if tcpAddr, ok := ln443.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		actualHTTPSPort = tcpAddr.Port
	}

	var (
		ln80         net.Listener
		http80Active bool
		http80Note   string
		actualHTTP80 int
	)
	if opts.DisableHTTP80 {
		http80Note = "port 80 disabled; using port 443 TLS-ALPN-01"
	} else {
		http80Addr := net.JoinHostPort(host, strconv.Itoa(httpPort))
		opened80, err80 := net.Listen("tcp", http80Addr)
		if err80 != nil {
			http80Active = false
			http80Note = fmt.Sprintf("port %d unavailable (%v); continuing with port %d TLS-ALPN-01 only", httpPort, err80, actualHTTPSPort)
			writeNotice(opts.StatusOut, "Note: %s\n", http80Note)
		} else {
			ln80 = opened80
			http80Active = true
			actualHTTP80 = httpPort
			if tcpAddr, ok := ln80.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
				actualHTTP80 = tcpAddr.Port
			}
			http80Note = fmt.Sprintf("listening on %s for ACME HTTP-01 challenges only", ln80.Addr().String())
		}
	}

	tracker := newStatusTracker(statusPath, StatusRecord{
		Domain:       domain,
		Staging:      opts.Staging,
		StorageDir:   storageDir,
		State:        "starting",
		HTTP80Active: http80Active,
		HTTP80Note:   http80Note,
	})
	// Preserve previous last-success / last-error timestamps across restarts when domain & staging match.
	tracker.mergeExisting()
	_ = tracker.persist()

	var (
		magicCfg   *certmagic.Config
		acmeIssuer *certmagic.ACMEIssuer
	)
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return magicCfg, nil
		},
		Logger: zap.NewNop(),
	})

	baseCfg := certmagic.Config{
		Storage:            &certmagic.FileStorage{Path: storageDir},
		Logger:             zap.NewNop(),
		RenewalWindowRatio: opts.RenewalWindowRatio,
		DisableARI:         opts.CustomIssuer != nil,
		OnDemand:           nil, // Explicitly disallow dynamic domain certificate requests.
		OnEvent: func(_ context.Context, event string, data map[string]any) error {
			tracker.onEvent(event, data, opts.StatusOut)
			return nil
		},
	}
	magicCfg = certmagic.New(cache, baseCfg)

	if opts.CustomIssuer != nil {
		magicCfg.Issuers = []certmagic.Issuer{opts.CustomIssuer}
	} else {
		caURL := strings.TrimSpace(opts.CustomCA)
		if caURL == "" {
			caURL = strings.TrimSpace(os.Getenv("GEMINI_HANDS_ACME_CA"))
		}
		if caURL == "" {
			if opts.Staging {
				caURL = certmagic.LetsEncryptStagingCA
			} else {
				caURL = certmagic.LetsEncryptProductionCA
			}
		}
		listenHostForACME := host
		if listenHostForACME == "0.0.0.0" || listenHostForACME == "::" {
			listenHostForACME = ""
		}
		tmpl := certmagic.ACMEIssuer{
			CA:                      caURL,
			Email:                   strings.TrimSpace(opts.ACMEEmail),
			Agreed:                  true,
			ListenHost:              listenHostForACME,
			DisableHTTPChallenge:    !http80Active,
			DisableTLSALPNChallenge: false,
			TrustedRoots:            opts.TrustedRoots,
			Logger:                  zap.NewNop(),
		}
		if actualHTTPSPort != 443 {
			tmpl.AltTLSALPNPort = actualHTTPSPort
		}
		if http80Active && actualHTTP80 != 80 {
			tmpl.AltHTTPPort = actualHTTP80
		}
		acmeIssuer = certmagic.NewACMEIssuer(magicCfg, tmpl)
		magicCfg.Issuers = []certmagic.Issuer{acmeIssuer}
	}

	tlsCfg := magicCfg.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12
	tlsCfg.NextProtos = mergeNextProtos([]string{"h2", "http/1.1"}, tlsCfg.NextProtos)
	origGetCert := tlsCfg.GetCertificate
	tlsCfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		sni := ""
		if hello != nil {
			sni = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
		}
		if sni == "" || sni != domain {
			return nil, fmt.Errorf("tls: unrecognized server name %q", sni)
		}
		return origGetCert(hello)
	}

	var http80Srv *http.Server
	if ln80 != nil {
		var challengeHandler http.Handler = http.NotFoundHandler()
		if acmeIssuer != nil {
			// Port 80 strictly answers ACME HTTP-01 challenges; every other path returns 404 Not Found.
			challengeHandler = acmeIssuer.HTTPChallengeHandler(http.NotFoundHandler())
		}
		http80Srv = &http.Server{
			Handler:           challengeHandler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       15 * time.Second,
		}
		go func() {
			_ = http80Srv.Serve(ln80)
		}()
	}

	httpsSrv := &http.Server{
		Handler:           WrapHostGuard(domain, actualHTTPSPort, handler),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	tlsLn := tls.NewListener(ln443, tlsCfg)
	httpsErrCh := make(chan error, 1)
	go func() {
		httpsErrCh <- httpsSrv.Serve(tlsLn)
	}()

	stopAll := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if http80Srv != nil {
			_ = http80Srv.Shutdown(shutdownCtx)
		}
		_ = httpsSrv.Shutdown(shutdownCtx)
		cache.Stop()
		if rt != nil {
			rt.KillAll()
		}
	}

	// Lifecycle management:
	// Inspect on-disk certificate read-only BEFORE calling CertMagic's ManageSync/ManageAsync,
	// because pre-populating certCache via CacheManagedCertificate sets cert.managed=true and
	// causes CertMagic's manageOne() to short-circuit renewal.
	storedInfo := InspectStoredCertWithRatio(storageDir, domain, time.Now(), opts.RenewalWindowRatio)
	switch {
	case storedInfo.Err != nil:
		tracker.recordFatal("cert_load_error", storedInfo.Err, false)
		stopAll()
		return &config.Error{Msg: fmt.Sprintf("failed to load stored certificate for %s (%s): %v", domain, storageDir, storedInfo.Err)}

	case storedInfo.Exists && !storedInfo.Expired && storedInfo.NeedsRenewal:
		// Valid certificate inside renewal window: ManageAsync caches the valid cert synchronously
		// so HTTPS serves immediately, then submits background renewal with native backoff so
		// temporary CA failures never interrupt service.
		writeNotice(opts.StatusOut, "Loaded valid HTTPS certificate for %s (expires %s, in renewal window); renewing in background...\n", domain, storedInfo.NotAfter.UTC().Format(time.RFC3339))
		if mErr := magicCfg.ManageAsync(ctx, []string{domain}); mErr != nil {
			tracker.recordFatal("cert_load_error", mErr, true)
			stopAll()
			return &config.Error{Msg: fmt.Sprintf("failed to initialize certificate renewal for %s: %v", domain, mErr)}
		}
		tracker.markReady("cached_managed_cert")

	case storedInfo.Exists && !storedInfo.Expired:
		// Valid certificate outside renewal window: ManageSync caches from disk with zero CA calls
		// and registers it for periodic background maintenance.
		if mErr := magicCfg.ManageSync(ctx, []string{domain}); mErr != nil {
			tracker.recordFatal("cert_load_error", mErr, false)
			stopAll()
			return &config.Error{Msg: fmt.Sprintf("failed to load stored certificate for %s: %v", domain, mErr)}
		}
		writeNotice(opts.StatusOut, "Loaded existing valid HTTPS certificate for %s (expires %s)\n", domain, storedInfo.NotAfter.UTC().Format(time.RFC3339))
		tracker.markReady("cached_managed_cert")

	default:
		// Missing or expired certificate: ManageSync obtains/renews synchronously and fails closed on error.
		if storedInfo.Exists && storedInfo.Expired {
			writeNotice(opts.StatusOut, "Stored certificate for %s expired at %s; requesting renewal...\n", domain, storedInfo.NotAfter.UTC().Format(time.RFC3339))
		} else {
			writeNotice(opts.StatusOut, "Requesting HTTPS certificate for %s (CertMagic)...\n", domain)
		}
		if mErr := magicCfg.ManageSync(ctx, []string{domain}); mErr != nil {
			tracker.recordFatal("cert_failed", mErr, storedInfo.Exists && storedInfo.Expired)
			stopAll()
			return &config.Error{Msg: fmt.Sprintf("failed to obtain HTTPS certificate for %s: %v", domain, mErr)}
		}
		tracker.markReady("cert_obtained")
	}

	if opts.ReadyCh != nil {
		http80AddrStr := ""
		if ln80 != nil {
			http80AddrStr = ln80.Addr().String()
		}
		select {
		case opts.ReadyCh <- RunningInfo{
			Domain:       domain,
			HTTPSAddr:    ln443.Addr().String(),
			HTTP80Addr:   http80AddrStr,
			HTTP80Active: http80Active,
			HTTP80Note:   http80Note,
			Staging:      opts.Staging,
			StorageDir:   storageDir,
		}:
		default:
		}
	}

	select {
	case <-ctx.Done():
		stopAll()
		return nil
	case srvErr := <-httpsErrCh:
		stopAll()
		if srvErr == nil || errors.Is(srvErr, http.ErrServerClosed) {
			return nil
		}
		return srvErr
	}
}

func formatHTTPSBindError(host string, port int, err error) error {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if IsPermissionError(err) {
		return &config.Error{
			Msg: fmt.Sprintf(
				"permission denied binding HTTPS port %s (%v); grant low-port capability on Linux with: sudo setcap 'cap_net_bind_service=+ep' <path-to-gemini-hands>",
				addr, err,
			),
		}
	}
	if IsAddrInUseError(err) {
		return &config.Error{
			Msg: fmt.Sprintf(
				"HTTPS port %s is already in use (%v); automatic port switching is disabled in https mode — stop the conflicting service on port %d first",
				addr, err, port,
			),
		}
	}
	return &config.Error{Msg: fmt.Sprintf("failed to bind HTTPS port %s: %v", addr, err)}
}

func mergeNextProtos(preferred, existing []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, list := range [][]string{preferred, existing} {
		for _, p := range list {
			if p == "" {
				continue
			}
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	return out
}

func writeNotice(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, format, args...)
}

type statusTracker struct {
	mu   sync.Mutex
	path string
	rec  StatusRecord
}

func newStatusTracker(path string, initial StatusRecord) *statusTracker {
	return &statusTracker{path: path, rec: initial}
}

func (t *statusTracker) mergeExisting() {
	t.mu.Lock()
	defer t.mu.Unlock()
	prev, ok, err := LoadStatus(t.path)
	if err != nil || !ok {
		return
	}
	if strings.EqualFold(prev.Domain, t.rec.Domain) && prev.Staging == t.rec.Staging {
		t.rec.LastSuccessAt = prev.LastSuccessAt
		t.rec.IssuerKey = prev.IssuerKey
		t.rec.LastError = prev.LastError
		t.rec.LastErrorAt = prev.LastErrorAt
		t.rec.LastErrorWasRenewal = prev.LastErrorWasRenewal
	}
}

func (t *statusTracker) persist() error {
	t.mu.Lock()
	snap := t.rec
	path := t.path
	t.mu.Unlock()
	return SaveStatus(path, snap)
}

func (t *statusTracker) markReady(event string) {
	now := time.Now().UTC().Format(time.RFC3339)
	t.mu.Lock()
	t.rec.State = "ready"
	t.rec.LastEvent = event
	t.rec.LastEventAt = now
	if event == "cert_obtained" || t.rec.LastSuccessAt == "" {
		t.rec.LastSuccessAt = now
	}
	if event == "cert_obtained" {
		t.rec.LastError = ""
		t.rec.LastErrorAt = ""
		t.rec.LastErrorWasRenewal = false
	}
	snap := t.rec
	path := t.path
	t.mu.Unlock()
	_ = SaveStatus(path, snap)
}

func (t *statusTracker) recordFatal(event string, err error, renewal bool) {
	now := time.Now().UTC().Format(time.RFC3339)
	t.mu.Lock()
	if renewal {
		t.rec.State = "renewal_error"
	} else {
		t.rec.State = "obtain_error"
	}
	t.rec.LastEvent = event
	t.rec.LastEventAt = now
	if err != nil {
		t.rec.LastError = err.Error()
		t.rec.LastErrorAt = now
		t.rec.LastErrorWasRenewal = renewal
	}
	snap := t.rec
	path := t.path
	t.mu.Unlock()
	_ = SaveStatus(path, snap)
}

func (t *statusTracker) onEvent(event string, data map[string]any, out io.Writer) {
	switch event {
	case "cert_obtaining", "cert_obtained", "cert_failed", "cached_managed_cert":
	default:
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	renewal, _ := data["renewal"].(bool)

	t.mu.Lock()
	t.rec.LastEvent = event
	t.rec.LastEventAt = now
	switch event {
	case "cached_managed_cert":
		t.rec.State = "ready"
	case "cert_obtaining":
		if renewal {
			t.rec.State = "renewing"
			writeNotice(out, "Renewing HTTPS certificate for %s...\n", t.rec.Domain)
		} else {
			t.rec.State = "obtaining"
			writeNotice(out, "Validating domain and obtaining HTTPS certificate for %s...\n", t.rec.Domain)
		}
	case "cert_obtained":
		t.rec.State = "ready"
		t.rec.LastSuccessAt = now
		if issuer, ok := data["issuer"].(string); ok && issuer != "" {
			t.rec.IssuerKey = issuer
		}
		t.rec.LastError = ""
		t.rec.LastErrorAt = ""
		t.rec.LastErrorWasRenewal = false
		if renewal {
			writeNotice(out, "Renewed HTTPS certificate for %s\n", t.rec.Domain)
		} else {
			writeNotice(out, "Issued HTTPS certificate for %s\n", t.rec.Domain)
		}
	case "cert_failed":
		if renewal {
			t.rec.State = "renewal_error"
		} else {
			t.rec.State = "obtain_error"
		}
		t.rec.LastErrorWasRenewal = renewal
		t.rec.LastErrorAt = now
		if errVal, ok := data["error"]; ok && errVal != nil {
			t.rec.LastError = fmt.Sprint(errVal)
		}
		writeNotice(out, "HTTPS certificate operation failed for %s: %s\n", t.rec.Domain, t.rec.LastError)
	}
	snap := t.rec
	path := t.path
	t.mu.Unlock()
	_ = SaveStatus(path, snap)
}
