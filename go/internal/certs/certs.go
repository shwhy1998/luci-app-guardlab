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

// CertInfo describes public X.509 metadata for an ACME certificate/key pair.
// Private key material is never stored in or returned from this struct.
type CertInfo struct {
	Name       string   `json:"name"`
	CertPath   string   `json:"cert_path"`
	KeyPath    string   `json:"key_path"`
	CommonName string   `json:"common_name"`
	DNSNames   []string `json:"dns_names"`
	NotAfter   string   `json:"not_after"`
	DaysLeft   int      `json:"days_left"`
	Expired    bool     `json:"expired"`
	KeyMatch   bool     `json:"key_match"`
	Error      string   `json:"error,omitempty"`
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
// and parses the leaf certificate metadata. Expired certificates return Expired=true
// with nil error unless the files are unreadable, invalid, or mismatched.
func ValidatePair(certPath, keyPath string) (CertInfo, error) {
	info := CertInfo{
		Name:     certBaseName(certPath),
		CertPath: certPath,
		KeyPath:  keyPath,
		DNSNames: []string{},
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
		err = fmt.Errorf("invalid or mismatched certificate/key pair: %w", err)
		info.Error = err.Error()
		return info, err
	}
	if len(tlsCert.Certificate) == 0 {
		err := errors.New("certificate file contains no certificates")
		info.Error = err.Error()
		return info, err
	}

	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		err = fmt.Errorf("parse leaf certificate: %w", err)
		info.Error = err.Error()
		return info, err
	}

	now := time.Now().UTC()
	notAfter := leaf.NotAfter.UTC()
	dnsNames := make([]string, len(leaf.DNSNames))
	copy(dnsNames, leaf.DNSNames)

	info.CommonName = leaf.Subject.CommonName
	info.DNSNames = dnsNames
	info.NotAfter = notAfter.Format(time.RFC3339)
	info.DaysLeft = int(math.Floor(notAfter.Sub(now).Hours() / 24))
	info.Expired = now.After(notAfter)
	info.KeyMatch = true

	return info, nil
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
	return nil
}
