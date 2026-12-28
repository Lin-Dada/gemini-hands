// Package httpsmode provides native HTTPS certificate lifecycle management,
// preflight environment/DNS checks, and TLS/HTTP host enforcement via CertMagic.
package httpsmode

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luckfu/gemini-hands/internal/config"
)

const defaultRenewalRatio = 1.0 / 3.0

// BaseDir returns ~/.gemini-hands/certmagic (respecting GEMINI_HANDS_HOME).
func BaseDir() string {
	return filepath.Join(config.Dir(), "certmagic")
}

// StorageDirFor returns the isolated CertMagic storage directory for production or staging.
func StorageDirFor(staging bool) string {
	env := "production"
	if staging {
		env = "staging"
	}
	return filepath.Join(BaseDir(), env)
}

// StatusFilePath returns ~/.gemini-hands/https-status.json.
func StatusFilePath() string {
	return filepath.Join(config.Dir(), "https-status.json")
}

// StatusRecord records the most recent certificate issuance/renewal lifecycle state
// so read-only CLI commands (`doctor`, `status`) can inspect errors out-of-process.
type StatusRecord struct {
	Domain              string `json:"domain"`
	Staging             bool   `json:"staging"`
	StorageDir          string `json:"storageDir"`
	State               string `json:"state"`
	IssuerKey           string `json:"issuerKey,omitempty"`
	HTTP80Active        bool   `json:"http80Active"`
	HTTP80Note          string `json:"http80Note,omitempty"`
	LastEvent           string `json:"lastEvent,omitempty"`
	LastEventAt         string `json:"lastEventAt,omitempty"`
	LastSuccessAt       string `json:"lastSuccessAt,omitempty"`
	LastError           string `json:"lastError,omitempty"`
	LastErrorAt         string `json:"lastErrorAt,omitempty"`
	LastErrorWasRenewal bool   `json:"lastErrorWasRenewal,omitempty"`
}

// LoadStatus reads https-status.json without creating or modifying any files.
func LoadStatus(path string) (StatusRecord, bool, error) {
	if strings.TrimSpace(path) == "" {
		path = StatusFilePath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return StatusRecord{}, false, nil
		}
		return StatusRecord{}, false, err
	}
	var rec StatusRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return StatusRecord{}, false, fmt.Errorf("invalid https status file %s: %w", path, err)
	}
	return rec, true, nil
}

// SaveStatus atomically writes https-status.json with 0600 permissions.
func SaveStatus(path string, rec StatusRecord) error {
	if strings.TrimSpace(path) == "" {
		path = StatusFilePath()
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// StoredCertInfo summarizes an on-disk certificate in CertMagic storage (read-only).
type StoredCertInfo struct {
	Exists        bool
	Corrupted     bool
	CertPath      string
	KeyPath       string
	Subject       string
	SANs          []string
	Issuer        string
	NotBefore     time.Time
	NotAfter      time.Time
	Remaining     time.Duration
	RemainingDays float64
	Expired       bool
	NeedsRenewal  bool
	Err           error
}

// InspectStoredCert scans storageDir in strictly read-only mode for a managed certificate
// matching domain, reporting validity, issuer, remaining lifetime, or corruption/permission errors.
func InspectStoredCert(storageDir, domain string, now time.Time) StoredCertInfo {
	return InspectStoredCertWithRatio(storageDir, domain, now, 0)
}

// InspectStoredCertWithRatio is like InspectStoredCert with an explicit renewal window ratio (0 uses CertMagic's default 1/3).
func InspectStoredCertWithRatio(storageDir, domain string, now time.Time, renewalRatio float64) StoredCertInfo {
	if now.IsZero() {
		now = time.Now()
	}
	if renewalRatio <= 0 {
		renewalRatio = defaultRenewalRatio
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || strings.TrimSpace(storageDir) == "" {
		return StoredCertInfo{}
	}
	certsRoot := filepath.Join(storageDir, "certificates")
	info, err := os.Stat(certsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			// Also check storageDir itself for permission errors.
			if _, sErr := os.Stat(storageDir); sErr != nil && !os.IsNotExist(sErr) {
				return StoredCertInfo{Err: fmt.Errorf("cannot access certificate storage %s: %w", storageDir, sErr)}
			}
			return StoredCertInfo{}
		}
		return StoredCertInfo{Err: fmt.Errorf("cannot access certificate directory %s: %w", certsRoot, err)}
	}
	if !info.IsDir() {
		return StoredCertInfo{Corrupted: true, Err: fmt.Errorf("certificate storage path %s is not a directory", certsRoot)}
	}

	var best *StoredCertInfo
	var corruptErr error
	var permErr error

	walkErr := filepath.WalkDir(certsRoot, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			if os.IsPermission(wErr) && permErr == nil {
				permErr = fmt.Errorf("permission denied reading %s: %w", path, wErr)
			}
			return nil
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".crt") {
			return nil
		}
		base := strings.TrimSuffix(d.Name(), filepath.Ext(d.Name()))
		parentBase := strings.ToLower(filepath.Base(filepath.Dir(path)))
		nameLikelyMatches := strings.EqualFold(base, domain) || parentBase == domain

		certPEM, rErr := os.ReadFile(path)
		if rErr != nil {
			if nameLikelyMatches {
				if os.IsPermission(rErr) {
					permErr = fmt.Errorf("permission denied reading certificate %s: %w", path, rErr)
				} else {
					corruptErr = fmt.Errorf("failed reading certificate %s: %w", path, rErr)
				}
			}
			return nil
		}
		leaf, pErr := parseLeafCertificate(certPEM)
		if pErr != nil {
			if nameLikelyMatches {
				corruptErr = fmt.Errorf("corrupted certificate %s: %w", path, pErr)
			}
			return nil
		}
		if leaf.VerifyHostname(domain) != nil {
			return nil
		}

		keyPath := filepath.Join(filepath.Dir(path), base+".key")
		if err := verifyPrivateKeyPEMFile(keyPath); err != nil {
			if os.IsPermission(err) {
				permErr = fmt.Errorf("permission denied reading private key %s: %w", keyPath, err)
			} else {
				corruptErr = fmt.Errorf("corrupted or missing private key %s: %w", keyPath, err)
			}
			return nil
		}

		rem := leaf.NotAfter.Sub(now)
		days := float64(rem) / float64(24*time.Hour)
		lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
		needsRenewal := !now.Before(leaf.NotAfter)
		if !needsRenewal && lifetime > 0 {
			needsRenewal = float64(rem) < float64(lifetime)*renewalRatio
		}

		cand := &StoredCertInfo{
			Exists:        true,
			CertPath:      path,
			KeyPath:       keyPath,
			Subject:       leaf.Subject.CommonName,
			SANs:          append([]string(nil), leaf.DNSNames...),
			Issuer:        formatIssuer(leaf),
			NotBefore:     leaf.NotBefore,
			NotAfter:      leaf.NotAfter,
			Remaining:     rem,
			RemainingDays: days,
			Expired:       !now.Before(leaf.NotAfter),
			NeedsRenewal:  needsRenewal,
		}
		if best == nil || cand.NotAfter.After(best.NotAfter) {
			best = cand
		}
		return nil
	})
	if walkErr != nil && permErr == nil {
		permErr = walkErr
	}
	if best != nil {
		return *best
	}
	if permErr != nil {
		return StoredCertInfo{Err: permErr}
	}
	if corruptErr != nil {
		return StoredCertInfo{Corrupted: true, Err: corruptErr}
	}
	return StoredCertInfo{}
}

func parseLeafCertificate(pemBytes []byte) (*x509.Certificate, error) {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert, nil
	}
	return nil, errors.New("no CERTIFICATE PEM block found")
}

func verifyPrivateKeyPEMFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "PRIVATE KEY") && len(block.Bytes) > 0 {
			if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				return nil
			}
			if _, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return nil
			}
			if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				return nil
			}
			return errors.New("invalid private key bytes")
		}
	}
	return errors.New("no PRIVATE KEY PEM block found")
}

func formatIssuer(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	org := strings.TrimSpace(strings.Join(cert.Issuer.Organization, ", "))
	cn := strings.TrimSpace(cert.Issuer.CommonName)
	switch {
	case org != "" && cn != "" && !strings.EqualFold(org, cn):
		return org + " (" + cn + ")"
	case cn != "":
		return cn
	case org != "":
		return org
	default:
		return cert.Issuer.String()
	}
}
