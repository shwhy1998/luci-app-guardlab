package certs

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	StatusValid        = "valid"
	StatusExpiringSoon = "expiring_soon"
	StatusExpired      = "expired"
	StatusNotYetValid  = "not_yet_valid"
	StatusKeyMismatch  = "key_mismatch"
	StatusUnreadable   = "unreadable"

	expiringSoonWindowDays       = 14
	maxCertFileBytes       int64 = 1 << 20
)

// CertInfo describes public X.509 metadata for an ACME certificate/key pair.
// Private key material is never stored in or returned from this struct.
type CertInfo struct {
	Name         string   `json:"name"`
	CertPath     string   `json:"cert_path"`
	KeyPath      string   `json:"key_path"`
	CommonName   string   `json:"common_name"`
	DNSNames     []string `json:"dns_names"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	DaysLeft     int      `json:"days_left"`
	Expired      bool     `json:"expired"`
	NotYetValid  bool     `json:"not_yet_valid"`
	ExpiringSoon bool     `json:"expiring_soon"`
	KeyMatch     bool     `json:"key_match"`
	Status       string   `json:"status"`
	Error        string   `json:"error,omitempty"`
}

// ScanDir scans dir for <base>.key paired with <base>.fullchain.crt (preferred)
// or <base>.crt, validates each pair, and returns results sorted by Name.
// A missing directory returns an empty slice and nil error.
func ScanDir(dir string) ([]CertInfo, error) {
	if strings.TrimSpace(dir) == "" {
		return []CertInfo{}, nil
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []CertInfo{}, nil
		}
		return nil, fmt.Errorf("read certificate directory: %w", err)
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve certificate directory: %w", err)
	}

	out := make([]CertInfo, 0)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".key") || len(name) <= len(".key") {
			continue
		}
		base := strings.TrimSuffix(name, ".key")
		keyPath := filepath.Join(absDir, name)

		certPath := resolveCertPath(absDir, base)
		if certPath == "" {
			continue
		}

		info, err := ValidatePair(certPath, keyPath)
		info.Name = base
		if err != nil && info.Error == "" {
			info.Error = err.Error()
		}
		out = append(out, info)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ValidatePair validates that certPath and keyPath are clean absolute paths,
// point to readable files, form a matching X.509 certificate/private-key pair,
// and parses the leaf certificate metadata. Expired or not-yet-valid certificates
// return nil error with Expired/NotYetValid and Status populated unless the
// files are unreadable, invalid, or mismatched.
func ValidatePair(certPath, keyPath string) (CertInfo, error) {
	info := CertInfo{
		Name:     certBaseName(certPath),
		CertPath: certPath,
		KeyPath:  keyPath,
		DNSNames: []string{},
		Status:   StatusUnreadable,
	}

	if err := validatePath(certPath, "certificate"); err != nil {
		info.Error = err.Error()
		return info, err
	}
	if err := validatePath(keyPath, "key"); err != nil {
		info.Error = err.Error()
		return info, err
	}
	if err := checkRegularFile(certPath, "certificate"); err != nil {
		info.Error = err.Error()
		return info, err
	}
	if err := checkRegularFile(keyPath, "key"); err != nil {
		info.Error = err.Error()
		return info, err
	}

	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			info.Status = StatusUnreadable
		} else {
			info.Status = StatusKeyMismatch
		}
		err = fmt.Errorf("invalid or mismatched certificate/key pair: %w", err)
		info.Error = err.Error()
		return info, err
	}
	if len(tlsCert.Certificate) == 0 {
		info.Status = StatusKeyMismatch
		err := errors.New("certificate file contains no certificates")
		info.Error = err.Error()
		return info, err
	}

	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		info.Status = StatusKeyMismatch
		err = fmt.Errorf("parse leaf certificate: %w", err)
		info.Error = err.Error()
		return info, err
	}

	now := time.Now().UTC()
	notBefore := leaf.NotBefore.UTC()
	notAfter := leaf.NotAfter.UTC()
	dnsNames := make([]string, len(leaf.DNSNames))
	copy(dnsNames, leaf.DNSNames)

	info.CommonName = leaf.Subject.CommonName
	info.DNSNames = dnsNames
	info.NotBefore = notBefore.Format(time.RFC3339)
	info.NotAfter = notAfter.Format(time.RFC3339)
	info.DaysLeft = int(math.Floor(float64(notAfter.Sub(now)) / float64(24*time.Hour)))
	info.Expired = now.After(notAfter)
	info.NotYetValid = now.Before(notBefore)
	info.ExpiringSoon = !info.Expired && !info.NotYetValid && info.DaysLeft <= expiringSoonWindowDays
	info.KeyMatch = true

	switch {
	case info.Expired:
		info.Status = StatusExpired
	case info.NotYetValid:
		info.Status = StatusNotYetValid
	case info.ExpiringSoon:
		info.Status = StatusExpiringSoon
	default:
		info.Status = StatusValid
	}

	return info, nil
}

// ValidatePairUsable validates a certificate/key pair with ValidatePair and
// additionally rejects expired or not-yet-valid certificates. Both "valid" and
// "expiring_soon" certificates are accepted.
func ValidatePairUsable(certPath, keyPath string) (CertInfo, error) {
	info, err := ValidatePair(certPath, keyPath)
	if err != nil {
		return info, err
	}
	if info.Expired {
		err := fmt.Errorf("certificate is expired (not_after=%s)", info.NotAfter)
		info.Error = err.Error()
		return info, err
	}
	if info.NotYetValid {
		err := fmt.Errorf("certificate is not yet valid (not_before=%s)", info.NotBefore)
		info.Error = err.Error()
		return info, err
	}
	if info.Status != StatusValid && info.Status != StatusExpiringSoon {
		err := fmt.Errorf("certificate is not usable (status=%s)", info.Status)
		info.Error = err.Error()
		return info, err
	}
	return info, nil
}

// CoversDomain reports whether the certificate covers domain using SAN DNSNames
// (when non-empty) or CommonName fallback (only when len(DNSNames) == 0).
// Matching is case-insensitive and supports RFC 6125 single-label wildcards.
func CoversDomain(info CertInfo, domain string) bool {
	target, ok := normalizeDomain(domain)
	if !ok {
		return false
	}

	if len(info.DNSNames) > 0 {
		for _, san := range info.DNSNames {
			if matchDomainPattern(san, target) {
				return true
			}
		}
		return false
	}

	if info.CommonName == "" {
		return false
	}
	return matchDomainPattern(info.CommonName, target)
}

// UncoveredDomains returns the subset of domains not covered by info, preserving order.
func UncoveredDomains(info CertInfo, domains []string) []string {
	uncovered := make([]string, 0)
	for _, d := range domains {
		if !CoversDomain(info, d) {
			uncovered = append(uncovered, d)
		}
	}
	return uncovered
}

func normalizeDomain(domain string) (string, bool) {
	if domain == "" {
		return "", false
	}
	for _, r := range domain {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	d := strings.Trim(domain, " ")
	if d == "" || strings.ContainsRune(d, ' ') {
		return "", false
	}
	d = strings.ToLower(d)
	d = strings.TrimSuffix(d, ".")
	if d == "" || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return "", false
	}
	return d, true
}

func matchDomainPattern(rawPattern, target string) bool {
	pattern, ok := normalizeDomain(rawPattern)
	if !ok {
		return false
	}
	if pattern == target {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	if strings.ContainsRune(target, '*') {
		return false
	}
	base := pattern[2:]
	if base == "" || strings.ContainsRune(base, '*') {
		return false
	}
	suffix := "." + base
	if !strings.HasSuffix(target, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(target, suffix)
	if prefix == "" || strings.ContainsRune(prefix, '.') {
		return false
	}
	return true
}

func resolveCertPath(dir, base string) string {
	candidates := []string{
		filepath.Join(dir, base+".fullchain.crt"),
		filepath.Join(dir, base+".crt"),
	}
	for _, cand := range candidates {
		st, err := os.Stat(cand)
		if err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func certBaseName(certPath string) string {
	base := filepath.Base(certPath)
	for _, suffix := range []string{".fullchain.crt", ".crt", ".pem"} {
		if strings.HasSuffix(base, suffix) && len(base) > len(suffix) {
			return strings.TrimSuffix(base, suffix)
		}
	}
	return strings.TrimSuffix(base, filepath.Ext(base))
}

func validatePath(p, label string) error {
	if p == "" {
		return fmt.Errorf("%s path is empty", label)
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("%s path contains invalid control characters", label)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s path must be absolute", label)
	}
	if filepath.Clean(p) != p {
		return fmt.Errorf("%s path must be clean", label)
	}
	return nil
}

func checkRegularFile(p, label string) error {
	st, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("%s not readable: %w", label, err)
	}
	if st.IsDir() {
		return fmt.Errorf("%s path is a directory", label)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s path is not a regular file", label)
	}
	if st.Size() > maxCertFileBytes {
		return fmt.Errorf("%s file exceeds maximum size (%d bytes)", label, maxCertFileBytes)
	}
	return nil
}
