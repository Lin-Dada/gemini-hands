package doctor

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luckfu/gemini-hands/internal/config"
	"github.com/luckfu/gemini-hands/internal/httpsmode"
	"github.com/luckfu/gemini-hands/internal/i18n"
	"github.com/luckfu/gemini-hands/internal/instance"
	"github.com/luckfu/gemini-hands/internal/runtime"
	"github.com/luckfu/gemini-hands/internal/setup"
	"github.com/luckfu/gemini-hands/internal/tunnel"
)

// Options allows deterministic injection of DNS/environment probes in tests while keeping Report() zero-arg for CLI.
type Options struct {
	Resolver   httpsmode.LookupResolver
	EnvOptions *httpsmode.EnvCheckOptions
	Now        func() time.Time
}

// Report matches `gemini-hands doctor` and `gemini-hands status` (strictly read-only).
func Report() (int, string) {
	return ReportWithOptions(Options{})
}

// ReportWithOptions runs a strictly read-only inspection of configuration, certificates, ports, OAuth, and sandbox state.
func ReportWithOptions(opts Options) (int, string) {
	cfg, err := config.Load()
	if err != nil {
		return 1, err.Error()
	}
	i18n.ApplyConfig(cfg.Language)
	endpoint := config.ResolveEndpoint(cfg)
	lines := []string{
		i18n.T("doctor.connect", map[string]any{"connect": endpoint.Connect}),
	}
	lines = append(lines, setup.ClientLines(cfg)...)
	lines = append(lines,
		i18n.T("doctor.stdio", nil),
		"  gemini-hands stdio",
		i18n.T("doctor.change", nil),
		i18n.T("doctor.password", nil),
	)
	// Use read-only Inspect so doctor/status never mutates or deletes http.json.
	live := instance.Inspect(&cfg)
	if live != nil {
		lines = append(lines, "", instance.Format(*live))
	}
	notes, errors := checks(cfg, endpoint, live, opts)
	if len(notes)+len(errors) > 0 {
		lines = append(lines, "")
		lines = append(lines, notes...)
		lines = append(lines, errors...)
	}
	code := 0
	if len(errors) > 0 {
		code = 1
	}
	return code, strings.Join(lines, "\n")
}

func checks(cfg config.Config, endpoint config.Endpoint, live *instance.Live, opts Options) (notes, errors []string) {
	switch endpoint.Connect {
	case "tailscale":
		if tunnel.FindTailscale() == "" {
			return nil, []string{i18n.T("doctor.missing_tailscale", map[string]any{"install": i18n.T("install.tailscale", nil)})}
		}
		notes = []string{i18n.T("doctor.funnel_auto", nil)}
		if found := setup.DetectPublicURL("tailscale"); found != "" {
			notes = append(notes, i18n.T("doctor.funnel_current", map[string]any{"url": found}))
		} else {
			notes = append(notes, i18n.T("doctor.funnel_none", nil))
		}
	case "cloudflare":
		settings, cfErr := tunnel.LoadCloudflareSettings()
		if cfErr != nil && !stderrors.Is(cfErr, tunnel.ErrSettingsNotFound) {
			return nil, []string{cfErr.Error()}
		}
		cf := tunnel.FindCloudflared()
		if settings.Token != "" {
			domain := endpoint.PublicBaseURL
			if domain == "" {
				domain = "(auto-detect from Cloudflare ingress on start)"
			}
			notes = append(notes, fmt.Sprintf("Cloudflare Named Tunnel: %s (%s)", settings.TunnelID, domain))
		} else if endpoint.PublicBaseURL != "" && !strings.Contains(endpoint.PublicBaseURL, "trycloudflare.com") {
			notes = append(notes, i18n.T("doctor.named_host", nil))
		} else {
			notes = append(notes, i18n.T("doctor.trycloudflare", nil))
		}
		proto := settings.Protocol
		if envProto := strings.TrimSpace(os.Getenv("GEMINI_HANDS_TUNNEL_PROTOCOL")); envProto != "" {
			proto = envProto + " (from GEMINI_HANDS_TUNNEL_PROTOCOL)"
		} else if proto == "" {
			proto = "auto"
		}
		notes = append(notes, "Cloudflare protocol: "+proto)
		if settings.Proxy != "" {
			notes = append(notes, "Cloudflare proxy: "+tunnel.MaskProxyURL(settings.Proxy))
		} else if envProxy, envName := tunnel.ResolveEnvProxy(); envProxy != "" {
			notes = append(notes, fmt.Sprintf("Cloudflare proxy: %s (from %s)", tunnel.MaskProxyURL(envProxy), envName))
		}
		if settings.BearerToken != "" {
			notes = append(notes, "Static Bearer token: "+tunnel.MaskSecret(settings.BearerToken)+" (enabled alongside OAuth)")
		}
		if cf.Path != "" {
			ver := tunnel.CloudflaredVersion(cf.Path)
			if ver != "" {
				notes = append(notes, fmt.Sprintf("cloudflared: %s (source=%s, %s)", cf.Path, cf.Source, ver))
			} else {
				notes = append(notes, fmt.Sprintf("cloudflared: %s (source=%s)", cf.Path, cf.Source))
			}
		} else {
			notes = append(notes, fmt.Sprintf("cloudflared: %s (auto-downloads on serve)", tunnel.ManagedCloudflaredPath()))
		}
	case "public":
		notes = []string{i18n.T("doctor.public", map[string]any{"host": endpoint.ListenHost, "port": endpoint.ListenPort})}
	case "https":
		return checkHTTPS(cfg, endpoint, live, opts)
	}
	return notes, errors
}

func checkHTTPS(cfg config.Config, endpoint config.Endpoint, live *instance.Live, opts Options) (notes, errors []string) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	domain := cfg.HTTPSDomain()
	storageDir := httpsmode.StorageDirFor(cfg.HTTPSStaging)

	envOpts := httpsmode.EnvCheckOptions{
		ListenHost:  endpoint.ListenHost,
		HTTPSPort:   endpoint.ListenPort,
		HTTPPort:    config.DefaultHTTPChallengePort,
		Workspace:   cfg.Workspace,
		Domain:      domain,
		Staging:     cfg.HTTPSStaging,
		StorageDir:  storageDir,
		ReadOnly:    true,
		RunningSelf: live,
		Now:         nowFn,
	}
	if opts.EnvOptions != nil {
		custom := *opts.EnvOptions
		custom.ReadOnly = true
		if custom.Domain == "" {
			custom.Domain = domain
		}
		if custom.StorageDir == "" {
			custom.StorageDir = storageDir
		}
		if custom.RunningSelf == nil {
			custom.RunningSelf = live
		}
		envOpts = custom
	}
	envRep := httpsmode.CheckEnvironment(envOpts)

	// 1. Domain & environment
	caLabel := "Let's Encrypt Production"
	if cfg.HTTPSStaging {
		caLabel = "Let's Encrypt Staging"
	}
	notes = append(notes, fmt.Sprintf("HTTPS Domain: %s (%s)", domain, caLabel))

	// 2. HTTPS service runtime status
	if live != nil {
		notes = append(notes, fmt.Sprintf("HTTPS Service: running (pid %d on %s:%d)", live.PID, live.ListenHost, live.ListenPort))
	} else {
		notes = append(notes, "HTTPS Service: stopped (start with: gemini-hands serve)")
	}

	// 3. DNS resolution status (read-only)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	dnsRep := httpsmode.CheckDNS(ctx, opts.Resolver, domain, envRep.SuggestedIP)
	switch dnsRep.Status {
	case httpsmode.DNSStatusOK:
		notes = append(notes, fmt.Sprintf("DNS Resolution: ok (%s)", strings.Join(dnsRep.AllIPs(), ", ")))
	case httpsmode.DNSStatusMismatch:
		notes = append(notes, fmt.Sprintf("DNS Resolution: warning — %s (verify NAT / public IP)", dnsRep.Detail))
	case httpsmode.DNSStatusPrivateOrFakeIP:
		errors = append(errors, fmt.Sprintf("DNS Resolution: %s", dnsRep.Detail))
	case httpsmode.DNSStatusNotFound:
		errors = append(errors, fmt.Sprintf("DNS Resolution: %s", dnsRep.Detail))
	default:
		notes = append(notes, fmt.Sprintf("DNS Resolution: lookup failed (%s)", dnsRep.Detail))
	}

	// 4. Port 443 (mandatory) & Port 80 (optional) status
	switch envRep.Port443.State {
	case httpsmode.PortActiveBySelf:
		notes = append(notes, fmt.Sprintf("Port %d (HTTPS / TLS-ALPN-01): active (pid %d)", envRep.Port443.Port, envRep.Port443.PID))
	case httpsmode.PortAvailable:
		notes = append(notes, fmt.Sprintf("Port %d (HTTPS / TLS-ALPN-01): available to bind on %s", envRep.Port443.Port, envRep.Port443.Host))
	case httpsmode.PortPermissionDenied:
		errors = append(errors, fmt.Sprintf("Port %d (HTTPS): permission denied (%s); on Linux grant capability: sudo setcap 'cap_net_bind_service=+ep' <binary>", envRep.Port443.Port, envRep.Port443.Detail))
	case httpsmode.PortInUse:
		errors = append(errors, fmt.Sprintf("Port %d (HTTPS): occupied by another process (%s)", envRep.Port443.Port, envRep.Port443.Detail))
	default:
		errors = append(errors, fmt.Sprintf("Port %d (HTTPS): error (%s)", envRep.Port443.Port, envRep.Port443.Detail))
	}

	switch envRep.Port80.State {
	case httpsmode.PortAvailable:
		notes = append(notes, "Port 80 (optional ACME HTTP-01): available")
	case httpsmode.PortActiveBySelf:
		notes = append(notes, fmt.Sprintf("Port 80 (optional ACME HTTP-01): active (pid %d)", envRep.Port80.PID))
	default:
		notes = append(notes, fmt.Sprintf("Port 80 (optional ACME HTTP-01): unavailable (%s) — TLS-ALPN-01 on port 443 will be used", envRep.Port80.State))
	}

	// 5. Certificate storage location & permissions
	if envRep.StorageOK {
		notes = append(notes, fmt.Sprintf("Certificate Storage: %s (writable)", envRep.StorageDir))
	} else {
		errors = append(errors, fmt.Sprintf("Certificate Storage: %s (%s)", envRep.StorageDir, envRep.StorageErr))
	}

	// 6. Certificate issuer, validity, remaining days, and auto-renewal status
	certInfo := envRep.ExistingCert
	switch {
	case certInfo.Err != nil:
		errors = append(errors, fmt.Sprintf("Certificate Status: error — %v", certInfo.Err))
	case !certInfo.Exists:
		notes = append(notes, "Certificate Status: not issued yet (will be obtained automatically when `gemini-hands serve` starts)")
		notes = append(notes, "Auto-Renewal: CertMagic automatic management (enabled on serve)")
	default:
		notes = append(notes, fmt.Sprintf("Certificate Issuer: %s", certInfo.Issuer))
		if certInfo.Expired {
			errors = append(errors, fmt.Sprintf(
				"Certificate Validity: EXPIRED at %s (valid from %s)",
				certInfo.NotAfter.UTC().Format(time.RFC3339),
				certInfo.NotBefore.UTC().Format(time.RFC3339),
			))
		} else {
			notes = append(notes, fmt.Sprintf(
				"Certificate Validity: %s to %s (%.1f days remaining)",
				certInfo.NotBefore.UTC().Format("2006-01-02"),
				certInfo.NotAfter.UTC().Format("2006-01-02"),
				certInfo.RemainingDays,
			))
		}
		switch {
		case certInfo.Expired:
			notes = append(notes, "Auto-Renewal: renewal required immediately (start or restart `gemini-hands serve`)")
		case certInfo.NeedsRenewal && live != nil:
			notes = append(notes, "Auto-Renewal: in renewal window (CertMagic background renewal active)")
		case certInfo.NeedsRenewal:
			notes = append(notes, "Auto-Renewal: due for renewal on next `gemini-hands serve`")
		case live != nil:
			notes = append(notes, "Auto-Renewal: active (CertMagic background maintenance running)")
		default:
			notes = append(notes, "Auto-Renewal: ready (CertMagic renews automatically while serving)")
		}
	}

	// 7. Last issuance or renewal error (from https-status.json, read-only)
	statusRec, hasStatus, statusErr := httpsmode.LoadStatus("")
	switch {
	case statusErr != nil:
		notes = append(notes, fmt.Sprintf("Last Certificate Error: could not read status file (%v)", statusErr))
	case hasStatus && strings.EqualFold(statusRec.Domain, domain) && statusRec.Staging == cfg.HTTPSStaging && statusRec.LastError != "":
		kind := "issuance"
		if statusRec.LastErrorWasRenewal {
			kind = "renewal"
		}
		notes = append(notes, fmt.Sprintf("Last Certificate Error (%s at %s): %s", kind, statusRec.LastErrorAt, statusRec.LastError))
	default:
		notes = append(notes, "Last Certificate Error: none")
	}

	// 8. System clock check
	if !envRep.ClockOK && envRep.ClockWarning != "" {
		errors = append(errors, "System Clock: "+envRep.ClockWarning)
	}

	// 9. OAuth status (read-only check of auth.json and oauth.json)
	notes = append(notes, inspectOAuthReadOnly())

	// 10. Sandbox status (read-only)
	rt := runtime.New(cfg.HoldMs, cfg.Workspace)
	notes = append(notes, fmt.Sprintf("Sandbox: %s", rt.SandboxMode()))

	return notes, errors
}

func inspectOAuthReadOnly() string {
	authPath := filepath.Join(config.Dir(), "auth.json")
	ownerReady := false
	if raw, err := os.ReadFile(authPath); err == nil {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			if tok, _ := m["ownerToken"].(string); len(strings.TrimSpace(tok)) >= 16 {
				ownerReady = true
			}
		}
	}
	clientsCount := 0
	tokensCount := 0
	oauthPath := filepath.Join(config.Dir(), "oauth.json")
	if raw, err := os.ReadFile(oauthPath); err == nil {
		var root map[string]map[string]json.RawMessage
		if json.Unmarshal(raw, &root) == nil {
			clientsCount = len(root["clients"])
			tokensCount = len(root["access_tokens"])
		}
	}
	ownerState := "will be generated on init/serve"
	if ownerReady {
		ownerState = "owner password configured"
	}
	return fmt.Sprintf("OAuth: enabled (%s, %d registered client(s), %d active token(s))", ownerState, clientsCount, tokensCount)
}
