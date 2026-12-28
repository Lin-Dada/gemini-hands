package config

import (
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/luckfu/gemini-hands/internal/i18n"
)

// Endpoint is how this process is reached.
type Endpoint struct {
	Connect        string
	ListenHost     string
	ListenPort     int
	LocalBaseURL   string
	PublicBaseURL  string
	MCPURLs        []string
	AllowedHosts   []string
	AllowedOrigins []string
}

// ToJSON serializes the config document to JSON.
func (c Config) ToJSON() map[string]any {
	var host any
	if c.ListenHost != "" {
		host = c.ListenHost
	}
	var public any
	if c.PublicBaseURL != "" {
		public = c.PublicBaseURL
	}
	doc := map[string]any{
		"connect":       c.Connect,
		"listenHost":    host,
		"listenPort":    c.ListenPort,
		"publicBaseUrl": public,
		"holdMs":        c.HoldMs,
		"workspace":     c.Workspace,
		"language":      c.Language,
	}
	if c.HTTPSStaging {
		doc["httpsStaging"] = true
	}
	if c.ACMEEmail != "" {
		doc["acmeEmail"] = c.ACMEEmail
	}
	return doc
}

// Write stores config.json as mode 0600.
func Write(cfg Config) (string, error) {
	path := Path()
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(cfg.ToJSON(), "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := writeSecret(path, raw); err != nil {
		return "", err
	}
	return path, nil
}

func writeSecret(path string, data []byte) error {
	temp := path + ".tmp"
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

// ResolveEndpoint builds listen addresses and the MCP URL list.
func ResolveEndpoint(cfg Config) Endpoint {
	port := cfg.ListenPort
	if cfg.Connect == "https" && port == 0 {
		port = DefaultHTTPSPort
	}
	host := cfg.ListenHost
	if host == "" {
		if cfg.Connect == "public" || cfg.Connect == "https" {
			host = "0.0.0.0"
		} else {
			host = "127.0.0.1"
		}
	}

	var local string
	var urls []string
	if cfg.Connect == "https" {
		// Native HTTPS serves TLS directly on port 443; never emit a broken http://127.0.0.1:443/mcp URL.
		if cfg.PublicBaseURL != "" {
			urls = []string{strings.TrimRight(cfg.PublicBaseURL, "/") + "/mcp"}
		}
	} else {
		local = "http://127.0.0.1:" + itoa(port)
		urls = []string{local + "/mcp"}
		if cfg.PublicBaseURL != "" {
			urls = append(urls, strings.TrimRight(cfg.PublicBaseURL, "/")+"/mcp")
		}
	}

	hosts := map[string]struct{}{}
	origins := map[string]struct{}{
		"https://gemini.google.com": {},
	}
	if cfg.Connect != "https" {
		hosts["localhost"] = struct{}{}
		hosts["127.0.0.1"] = struct{}{}
		hosts["::1"] = struct{}{}
		hosts["localhost:*"] = struct{}{}
		hosts["127.0.0.1:*"] = struct{}{}
		hosts["[::1]:*"] = struct{}{}
		origins["http://127.0.0.1:*"] = struct{}{}
		origins["http://localhost:*"] = struct{}{}
		origins["http://[::1]:*"] = struct{}{}
	}
	if host != "0.0.0.0" && host != "::" && cfg.Connect != "https" {
		hosts[host] = struct{}{}
		hosts[host+":*"] = struct{}{}
	}
	if cfg.PublicBaseURL != "" {
		parsed, err := url.Parse(cfg.PublicBaseURL)
		if err == nil && parsed.Hostname() != "" {
			hosts[parsed.Hostname()] = struct{}{}
			if cfg.Connect == "https" {
				hosts[parsed.Hostname()+":443"] = struct{}{}
				origins[cfg.PublicBaseURL] = struct{}{}
			} else {
				hosts[parsed.Hostname()+":*"] = struct{}{}
				origins[cfg.PublicBaseURL] = struct{}{}
				origins[parsed.Scheme+"://"+parsed.Hostname()+":*"] = struct{}{}
			}
		}
	}
	return Endpoint{
		Connect:        cfg.Connect,
		ListenHost:     host,
		ListenPort:     port,
		LocalBaseURL:   local,
		PublicBaseURL:  cfg.PublicBaseURL,
		MCPURLs:        urls,
		AllowedHosts:   keys(hosts),
		AllowedOrigins: keys(origins),
	}
}

// ApplyUpdates merges a partial document the way `config set` does.
func ApplyUpdates(cfg Config, updates map[string]any) (Config, error) {
	raw := cfg.ToJSON()
	connectChanged := false
	nextConnect := cfg.Connect
	if next, ok := updates["connect"]; ok {
		nextConnect = stringify(next)
		if nextConnect != cfg.Connect {
			connectChanged = true
		}
	}
	for key, value := range updates {
		if key == "domain" {
			key = "publicBaseUrl"
		}
		if value == nil {
			delete(raw, key)
			raw[key] = nil
		} else {
			raw[key] = value
		}
	}
	if connectChanged {
		_, hasPublic := updates["publicBaseUrl"]
		_, hasDomain := updates["domain"]
		if !hasPublic && !hasDomain {
			// Keep an existing https://domain when switching between public and https; clear otherwise.
			if !((cfg.Connect == "public" && nextConnect == "https") || (cfg.Connect == "https" && nextConnect == "public")) {
				raw["publicBaseUrl"] = nil
			}
		}
		if _, hasPort := updates["listenPort"]; !hasPort {
			if nextConnect == "https" {
				raw["listenPort"] = DefaultHTTPSPort
			} else if cfg.Connect == "https" && cfg.ListenPort == DefaultHTTPSPort {
				raw["listenPort"] = DefaultPort
			}
		}
	} else if nextConnect == "https" {
		if _, hasPort := updates["listenPort"]; !hasPort {
			raw["listenPort"] = DefaultHTTPSPort
		}
	}
	if stringify(raw["connect"]) == "local" {
		raw["publicBaseUrl"] = nil
	}
	if stringify(raw["publicBaseUrl"]) == "" {
		raw["publicBaseUrl"] = nil
	}
	if stringify(raw["listenHost"]) == "" {
		raw["listenHost"] = nil
	}
	if b, ok := raw["httpsStaging"].(bool); ok && !b {
		delete(raw, "httpsStaging")
	}
	if stringify(raw["acmeEmail"]) == "" {
		delete(raw, "acmeEmail")
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return Config{}, err
	}
	return Parse(encoded)
}

var setKeys = map[string]string{
	"connect": "connect", "port": "listenPort", "listenport": "listenPort", "listen-port": "listenPort",
	"host": "listenHost", "listenhost": "listenHost", "listen-host": "listenHost",
	"url": "publicBaseUrl", "publicurl": "publicBaseUrl", "public-url": "publicBaseUrl",
	"domain": "domain",
	"staging": "httpsStaging", "https-staging": "httpsStaging", "httpsstaging": "httpsStaging", "https_staging": "httpsStaging",
	"acme-email": "acmeEmail", "acmeemail": "acmeEmail", "acme_email": "acmeEmail",
	"workspace": "workspace", "hold": "holdMs", "holdms": "holdMs", "hold-ms": "holdMs",
	"language": "language", "lang": "language", "locale": "language",
}

// ParseSetPairs reads key=value items, including a single space-separated pair.
func ParseSetPairs(pairs []string) (map[string]any, error) {
	if len(pairs) == 2 && !strings.Contains(pairs[0], "=") && !strings.Contains(pairs[1], "=") {
		if _, ok := setKeys[strings.ToLower(strings.TrimSpace(pairs[0]))]; ok {
			pairs = []string{pairs[0] + "=" + pairs[1]}
		}
	}
	updates := map[string]any{}
	for _, item := range pairs {
		if !strings.Contains(item, "=") {
			return nil, configErr("%s", i18n.T("err.set_pair", map[string]any{"value": item}))
		}
		key, value, _ := strings.Cut(item, "=")
		field, ok := setKeys[strings.ToLower(strings.TrimSpace(key))]
		if !ok {
			return nil, configErr("%s", i18n.T("err.unknown_key", map[string]any{
				"key": key, "known": "acme-email, connect, domain, hold-ms, language, listen-host, port, public-url, staging, workspace",
			}))
		}
		coerced, err := coerce(field, value)
		if err != nil {
			return nil, err
		}
		updates[field] = coerced
	}
	return updates, nil
}

func coerce(field, value string) (any, error) {
	text := strings.TrimSpace(value)
	if field == "listenPort" || field == "holdMs" {
		n, err := atoi(text)
		if err != nil {
			return nil, configErr("%s", i18n.T("err.field_int", map[string]any{"field": field, "value": value}))
		}
		return n, nil
	}
	if field == "httpsStaging" {
		switch strings.ToLower(text) {
		case "true", "1", "yes", "on":
			return true, nil
		case "false", "0", "no", "off", "":
			return false, nil
		default:
			return nil, configErr("staging must be true or false, got %q", value)
		}
	}
	if (field == "publicBaseUrl" || field == "domain" || field == "listenHost" || field == "acmeEmail") && text == "" {
		return nil, nil
	}
	return text, nil
}

func keys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func stringify(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func atoi(text string) (int, error) {
	n := 0
	if text == "" {
		return 0, configErr("empty")
	}
	for _, r := range text {
		if r < '0' || r > '9' {
			return 0, configErr("nan")
		}
		n = n*10 + int(r-'0')
	}
	return n, nil
}
