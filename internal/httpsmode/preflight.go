package httpsmode

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/luckfu/gemini-hands/internal/config"
	"github.com/luckfu/gemini-hands/internal/instance"
)

// PortState classifies a TCP listen port probe.
type PortState string

const (
	PortAvailable        PortState = "available"
	PortActiveBySelf     PortState = "self"
	PortInUse            PortState = "in_use"
	PortPermissionDenied PortState = "permission_denied"
	PortError            PortState = "error"
)

// PortCheck is the result of inspecting one TCP port (443 or 80).
type PortCheck struct {
	Host   string
	Port   int
	State  PortState
	PID    int
	Detail string
}

// OK reports whether this port is usable for starting or already running by us.
func (p PortCheck) OK() bool {
	return p.State == PortAvailable || p.State == PortActiveBySelf
}

// DNSStatus classifies domain A/AAAA resolution results.
type DNSStatus string

const (
	DNSStatusOK              DNSStatus = "ok"
	DNSStatusMismatch        DNSStatus = "mismatch"
	DNSStatusNotFound        DNSStatus = "not_found"
	DNSStatusPrivateOrFakeIP DNSStatus = "private_ip"
	DNSStatusNetworkError    DNSStatus = "network_error"
)

// DNSCheck holds the A/AAAA resolution outcome for a domain.
type DNSCheck struct {
	Domain     string
	ExpectedIP string
	IPv4       []string
	IPv6       []string
	Status     DNSStatus
	Matched    bool
	Detail     string
}

// AllIPs returns resolved IPv4 followed by IPv6 addresses.
func (d DNSCheck) AllIPs() []string {
	out := make([]string, 0, len(d.IPv4)+len(d.IPv6))
	out = append(out, d.IPv4...)
	out = append(out, d.IPv6...)
	return out
}

// DNSGuide provides user-facing DNS record values and DNSPod instructions.
type DNSGuide struct {
	Domain     string
	Zone       string
	HostRecord string
	RecordType string
	TargetIP   string
}

// EnvCheckOptions configures CheckEnvironment for interactive setup, doctor, or unit tests.
type EnvCheckOptions struct {
	ListenHost  string
	HTTPSPort   int
	HTTPPort    int
	Workspace   string
	Domain      string
	Staging     bool
	StorageDir  string
	ReadOnly    bool
	RunningSelf *instance.Live

	// Injectable hooks for deterministic unit tests (nil uses real OS defaults).
	Now           func() time.Time
	ReferenceTime *time.Time
	ListenFn      func(network, address string) (net.Listener, error)
	InterfaceIPs  func() ([]net.Addr, error)
}

// EnvReport summarizes the step-1 environment preflight check.
type EnvReport struct {
	PublicIPv4     []string
	PublicIPv6     []string
	PrivateIPv4    []string
	SuggestedIP    string
	BehindNAT      bool
	Port443        PortCheck
	Port80         PortCheck
	StorageDir     string
	StorageOK      bool
	StorageErr     string
	Workspace      string
	WorkspaceOK    bool
	WorkspaceErr   string
	ExistingCert   StoredCertInfo
	SystemTime     time.Time
	ClockOK        bool
	ClockWarning   string
	OS             string
	FirewallNotice bool
}

// ReadyToBind443 reports whether mandatory preflight conditions (443, storage, workspace) pass.
func (r EnvReport) ReadyToBind443() bool {
	return r.Port443.OK() && r.StorageOK && r.WorkspaceOK
}

// LookupResolver abstracts net.Resolver for deterministic DNS tests.
type LookupResolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

var minReasonableClock = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// CheckEnvironment runs environment preflight checks without contacting any ACME CA.
func CheckEnvironment(opts EnvCheckOptions) EnvReport {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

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

	pub4, pub6, priv4 := DetectInterfaceIPs(opts.InterfaceIPs)
	suggested := ""
	if len(pub4) > 0 {
		suggested = pub4[0]
	} else if len(pub6) > 0 {
		suggested = pub6[0]
	}
	behindNAT := len(pub4) == 0 && len(pub6) == 0 && len(priv4) > 0

	p443 := CheckPort(host, httpsPort, opts.RunningSelf, opts.ListenFn)
	p80 := CheckPort(host, httpPort, nil, opts.ListenFn)

	storageOK, storageErr := checkStorageDir(storageDir, opts.ReadOnly)
	wsPath, wsOK, wsErr := checkWorkspaceDir(opts.Workspace, opts.ReadOnly)

	var existingCert StoredCertInfo
	if strings.TrimSpace(opts.Domain) != "" {
		if normDomain, _, dErr := config.NormalizeHTTPSDomain(opts.Domain); dErr == nil {
			existingCert = InspectStoredCert(storageDir, normDomain, now)
		}
	}

	clockOK := true
	clockWarn := ""
	if now.Before(minReasonableClock) {
		clockOK = false
		clockWarn = fmt.Sprintf("system clock (%s) appears earlier than 2025-01-01; sync NTP before requesting certificates", now.UTC().Format(time.RFC3339))
	} else if opts.ReferenceTime != nil {
		drift := now.Sub(*opts.ReferenceTime)
		if drift < 0 {
			drift = -drift
		}
		if drift > 10*time.Minute {
			clockOK = false
			clockWarn = fmt.Sprintf("system clock differs from reference time by %s; sync system NTP", drift.Round(time.Second))
		}
	}

	return EnvReport{
		PublicIPv4:     pub4,
		PublicIPv6:     pub6,
		PrivateIPv4:    priv4,
		SuggestedIP:    suggested,
		BehindNAT:      behindNAT,
		Port443:        p443,
		Port80:         p80,
		StorageDir:     storageDir,
		StorageOK:      storageOK,
		StorageErr:     storageErr,
		Workspace:      wsPath,
		WorkspaceOK:    wsOK,
		WorkspaceErr:   wsErr,
		ExistingCert:   existingCert,
		SystemTime:     now,
		ClockOK:        clockOK,
		ClockWarning:   clockWarn,
		OS:             runtime.GOOS,
		FirewallNotice: true,
	}
}

// CheckPort inspects whether host:port is already served by us, available to bind, busy, or permission-denied.
func CheckPort(host string, port int, runningSelf *instance.Live, listenFn func(network, address string) (net.Listener, error)) PortCheck {
	if strings.TrimSpace(host) == "" {
		host = "0.0.0.0"
	}
	res := PortCheck{Host: host, Port: port}
	if runningSelf != nil && runningSelf.ListenPort == port && runningSelf.PID > 0 {
		res.State = PortActiveBySelf
		res.PID = runningSelf.PID
		res.Detail = fmt.Sprintf("listening by current gemini-hands instance (pid %d)", runningSelf.PID)
		return res
	}
	if listenFn == nil {
		if pid := instance.ListenerPID(port); pid > 0 && instance.IsOurs(pid) {
			res.State = PortActiveBySelf
			res.PID = pid
			res.Detail = fmt.Sprintf("listening by gemini-hands (pid %d)", pid)
			return res
		}
		listenFn = net.Listen
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	ln, err := listenFn("tcp", addr)
	if err == nil {
		_ = ln.Close()
		res.State = PortAvailable
		res.Detail = "available"
		return res
	}
	switch {
	case IsPermissionError(err):
		res.State = PortPermissionDenied
		res.Detail = err.Error()
	case IsAddrInUseError(err):
		res.State = PortInUse
		res.Detail = err.Error()
	default:
		res.State = PortError
		res.Detail = err.Error()
	}
	return res
}

// IsPermissionError reports whether err is an OS low-port / filesystem permission denial.
func IsPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "permission denied") || strings.Contains(lower, "access is denied")
}

// IsAddrInUseError reports whether err indicates a TCP port is already bound.
func IsAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "address already in use") || strings.Contains(lower, "only one usage of each socket address")
}

// DetectInterfaceIPs classifies non-loopback local interface addresses into public IPv4, public IPv6, and private/NAT IPv4.
func DetectInterfaceIPs(addrsFn func() ([]net.Addr, error)) (publicV4, publicV6, privateV4 []string) {
	if addrsFn == nil {
		addrsFn = net.InterfaceAddrs
	}
	addrs, err := addrsFn()
	if err != nil {
		return nil, nil, nil
	}
	seen4 := map[string]struct{}{}
	seen6 := map[string]struct{}{}
	seenPriv := map[string]struct{}{}

	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			s := v4.String()
			if isPublicIPv4(v4) {
				if _, ok := seen4[s]; !ok {
					seen4[s] = struct{}{}
					publicV4 = append(publicV4, s)
				}
			} else {
				if _, ok := seenPriv[s]; !ok {
					seenPriv[s] = struct{}{}
					privateV4 = append(privateV4, s)
				}
			}
			continue
		}
		if isPublicIPv6(ip) {
			s := ip.String()
			if _, ok := seen6[s]; !ok {
				seen6[s] = struct{}{}
				publicV6 = append(publicV6, s)
			}
		}
	}
	sort.Strings(publicV4)
	sort.Strings(publicV6)
	sort.Strings(privateV4)
	return publicV4, publicV6, privateV4
}

func isPublicIPv4(v4 net.IP) bool {
	if v4 == nil || v4.IsLoopback() || v4.IsPrivate() || v4.IsLinkLocalUnicast() || v4.IsUnspecified() {
		return false
	}
	// RFC 6598 CGNAT 100.64.0.0/10
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return false
	}
	// RFC 2544 / Clash Fake-IP benchmark range 198.18.0.0/15
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return false
	}
	// TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) remain usable in examples/tests if needed?
	// Keep TEST-NET treated as public-shaped in unit tests, while blocking reserved 0.0.0.0/8 & 240.0.0.0/4.
	if v4[0] == 0 || v4[0] >= 240 {
		return false
	}
	return true
}

func isPublicIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	// Global Unicast 2000::/3
	return (ip[0] & 0xe0) == 0x20
}

func isNonPublicResolvedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return !isPublicIPv4(v4)
	}
	return !isPublicIPv6(ip)
}

func checkStorageDir(storageDir string, readOnly bool) (bool, string) {
	if strings.TrimSpace(storageDir) == "" {
		return false, "certificate storage directory is empty"
	}
	if readOnly {
		cur := filepath.Clean(storageDir)
		for {
			info, err := os.Stat(cur)
			if err == nil {
				if !info.IsDir() {
					return false, fmt.Sprintf("%s exists and is not a directory", cur)
				}
				if info.Mode().Perm()&0o200 == 0 {
					return false, fmt.Sprintf("directory %s is not writable (mode %04o)", cur, info.Mode().Perm())
				}
				f, oErr := os.Open(cur)
				if oErr != nil {
					return false, fmt.Sprintf("cannot read directory %s: %v", cur, oErr)
				}
				_ = f.Close()
				return true, ""
			}
			if !os.IsNotExist(err) {
				return false, fmt.Sprintf("cannot access %s: %v", cur, err)
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				return false, fmt.Sprintf("no accessible parent directory for %s", storageDir)
			}
			cur = parent
		}
	}
	if err := os.MkdirAll(storageDir, 0o700); err != nil {
		return false, fmt.Sprintf("cannot create certificate directory %s: %v", storageDir, err)
	}
	probe, err := os.CreateTemp(storageDir, ".write-check-*")
	if err != nil {
		return false, fmt.Sprintf("certificate directory %s is not writable: %v", storageDir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true, ""
}

func checkWorkspaceDir(raw string, readOnly bool) (string, bool, string) {
	if strings.TrimSpace(raw) == "" {
		raw = "~"
	}
	expanded, err := config.ExpandWorkspace(raw)
	if err != nil {
		return raw, false, err.Error()
	}
	info, err := os.Stat(expanded)
	if err == nil {
		if !info.IsDir() {
			return expanded, false, fmt.Sprintf("workspace %s is a file, not a directory", expanded)
		}
		return expanded, true, ""
	}
	if !os.IsNotExist(err) {
		return expanded, false, fmt.Sprintf("cannot access workspace %s: %v", expanded, err)
	}
	if readOnly {
		parent := filepath.Dir(expanded)
		if pInfo, pErr := os.Stat(parent); pErr != nil || !pInfo.IsDir() {
			return expanded, false, fmt.Sprintf("workspace %s does not exist and parent %s is unavailable", expanded, parent)
		}
		return expanded, true, ""
	}
	parent := filepath.Dir(expanded)
	pInfo, pErr := os.Stat(parent)
	if pErr != nil || !pInfo.IsDir() {
		return expanded, false, fmt.Sprintf("workspace %s does not exist and parent %s is not a directory", expanded, parent)
	}
	return expanded, true, ""
}

var twoPartTLDs = map[string]struct{}{
	"com.cn": {}, "net.cn": {}, "org.cn": {}, "gov.cn": {}, "edu.cn": {}, "ac.cn": {},
	"co.uk": {}, "org.uk": {}, "ac.uk": {}, "gov.uk": {},
	"com.hk": {}, "org.hk": {}, "edu.hk": {},
	"com.tw": {}, "org.tw": {}, "edu.tw": {},
	"co.jp": {}, "ne.jp": {}, "or.jp": {}, "ac.jp": {},
	"com.au": {}, "net.au": {}, "org.au": {},
	"com.sg": {}, "co.kr": {}, "com.br": {},
}

// SplitDomainRecord splits a FQDN like "mcp.example.com" into ("mcp", "example.com")
// or "example.com" into ("@", "example.com") for DNS configuration guides.
func SplitDomainRecord(domain string) (hostRecord, zone string) {
	clean := strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	parts := strings.Split(clean, ".")
	if len(parts) < 2 {
		return "@", clean
	}
	zoneLabels := 2
	if len(parts) >= 3 {
		lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if _, ok := twoPartTLDs[lastTwo]; ok {
			zoneLabels = 3
		}
	}
	if len(parts) <= zoneLabels {
		return "@", clean
	}
	hostRecord = strings.Join(parts[:len(parts)-zoneLabels], ".")
	zone = strings.Join(parts[len(parts)-zoneLabels:], ".")
	return hostRecord, zone
}

// BuildDNSGuide derives the DNS record specification for domain and targetIP.
func BuildDNSGuide(domain, targetIP string) DNSGuide {
	norm, _, err := config.NormalizeHTTPSDomain(domain)
	if err == nil {
		domain = norm
	} else {
		domain = strings.ToLower(strings.TrimSpace(domain))
	}
	hostRec, zone := SplitDomainRecord(domain)
	recType := "A"
	ipTrimmed := strings.TrimSpace(targetIP)
	if parsed := net.ParseIP(ipTrimmed); parsed != nil && parsed.To4() == nil {
		recType = "AAAA"
	}
	return DNSGuide{
		Domain:     domain,
		Zone:       zone,
		HostRecord: hostRec,
		RecordType: recType,
		TargetIP:   ipTrimmed,
	}
}

// CheckDNS resolves A and AAAA records for domain and compares them against expectedIP (when provided).
func CheckDNS(ctx context.Context, resolver LookupResolver, domain, expectedIP string) DNSCheck {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	norm, _, err := config.NormalizeHTTPSDomain(domain)
	if err != nil {
		return DNSCheck{
			Domain:     strings.TrimSpace(domain),
			ExpectedIP: strings.TrimSpace(expectedIP),
			Status:     DNSStatusNotFound,
			Detail:     err.Error(),
		}
	}
	expected := strings.TrimSpace(expectedIP)
	if parsed := net.ParseIP(expected); parsed != nil {
		expected = parsed.String()
	}

	v4IPs, err4 := resolver.LookupIP(ctx, "ip4", norm)
	v6IPs, err6 := resolver.LookupIP(ctx, "ip6", norm)

	seen4 := map[string]struct{}{}
	var ipv4 []string
	var hasNonPublic bool
	for _, ip := range v4IPs {
		if v4 := ip.To4(); v4 != nil {
			s := v4.String()
			if _, ok := seen4[s]; !ok {
				seen4[s] = struct{}{}
				ipv4 = append(ipv4, s)
			}
			if isNonPublicResolvedIP(v4) {
				hasNonPublic = true
			}
		}
	}
	seen6 := map[string]struct{}{}
	var ipv6 []string
	for _, ip := range v6IPs {
		if ip.To4() == nil && len(ip) == net.IPv6len {
			s := ip.String()
			if _, ok := seen6[s]; !ok {
				seen6[s] = struct{}{}
				ipv6 = append(ipv6, s)
			}
			if isNonPublicResolvedIP(ip) {
				hasNonPublic = true
			}
		}
	}
	sort.Strings(ipv4)
	sort.Strings(ipv6)

	out := DNSCheck{
		Domain:     norm,
		ExpectedIP: expected,
		IPv4:       ipv4,
		IPv6:       ipv6,
	}

	if len(ipv4) == 0 && len(ipv6) == 0 {
		primaryErr := err4
		if primaryErr == nil {
			primaryErr = err6
		}
		if isDNSNotFound(primaryErr) {
			out.Status = DNSStatusNotFound
			out.Detail = fmt.Sprintf("no A or AAAA DNS records found for %s", norm)
			return out
		}
		if primaryErr != nil {
			out.Status = DNSStatusNetworkError
			out.Detail = primaryErr.Error()
			return out
		}
		out.Status = DNSStatusNotFound
		out.Detail = fmt.Sprintf("no A or AAAA DNS records found for %s", norm)
		return out
	}

	if hasNonPublic {
		// Check whether an expected private/loopback IP was explicitly provided in local testing.
		if expected != "" && containsIP(out.AllIPs(), expected) {
			out.Status = DNSStatusPrivateOrFakeIP
			out.Matched = true
			out.Detail = fmt.Sprintf("%s resolves to non-public IP (%s); Let's Encrypt requires a publicly routable IP", norm, strings.Join(out.AllIPs(), ", "))
			return out
		}
		out.Status = DNSStatusPrivateOrFakeIP
		out.Detail = fmt.Sprintf("%s resolves to private/loopback/Fake-IP (%s); disable local proxy Fake-IP or point DNS to a public server IP", norm, strings.Join(out.AllIPs(), ", "))
		return out
	}

	if expected == "" {
		out.Status = DNSStatusOK
		out.Matched = true
		out.Detail = fmt.Sprintf("resolved %s -> %s", norm, strings.Join(out.AllIPs(), ", "))
		return out
	}

	if containsIP(out.AllIPs(), expected) {
		out.Status = DNSStatusOK
		out.Matched = true
		out.Detail = fmt.Sprintf("DNS matches target IP %s (%s)", expected, strings.Join(out.AllIPs(), ", "))
		return out
	}

	out.Status = DNSStatusMismatch
	out.Matched = false
	out.Detail = fmt.Sprintf("resolved [%s], expected %s", strings.Join(out.AllIPs(), ", "), expected)
	return out
}

func containsIP(list []string, target string) bool {
	want := net.ParseIP(strings.TrimSpace(target))
	for _, item := range list {
		if item == target {
			return true
		}
		if want != nil {
			if got := net.ParseIP(item); got != nil && got.Equal(want) {
				return true
			}
		}
	}
	return false
}

func isDNSNotFound(err error) bool {
	if err == nil {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return true
		}
		lower := strings.ToLower(dnsErr.Err)
		if strings.Contains(lower, "no such host") || strings.Contains(lower, "server misbehaving") && dnsErr.IsNotFound {
			return true
		}
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "no such host") || strings.Contains(lower, "nxdomain")
}
