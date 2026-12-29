package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestCertAndKey(t *testing.T, cn string, dnsNames []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestScanDirValidAndPreferredFullchain(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	certPEM, keyPEM := generateTestCertAndKey(
		t,
		"example.com",
		[]string{"example.com", "*.example.com"},
		now.Add(-1*time.Hour),
		now.Add(30*24*time.Hour),
	)

	// Also generate a different cert for .crt to prove .fullchain.crt is preferred.
	otherCertPEM, _ := generateTestCertAndKey(
		t,
		"fallback.example.com",
		[]string{"fallback.example.com"},
		now.Add(-1*time.Hour),
		now.Add(10*24*time.Hour),
	)

	fullchainPath := filepath.Join(dir, "example.com.fullchain.crt")
	crtPath := filepath.Join(dir, "example.com.crt")
	keyPath := filepath.Join(dir, "example.com.key")

	writeTestFile(t, fullchainPath, certPEM)
	writeTestFile(t, crtPath, otherCertPEM)
	writeTestFile(t, keyPath, keyPEM)

	certs, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir error: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(certs))
	}

	got := certs[0]
	if got.Name != "example.com" {
		t.Errorf("Name = %q, want %q", got.Name, "example.com")
	}
	if got.CertPath != fullchainPath {
		t.Errorf("CertPath = %q, want %q", got.CertPath, fullchainPath)
	}
	if got.KeyPath != keyPath {
		t.Errorf("KeyPath = %q, want %q", got.KeyPath, keyPath)
	}
	if got.CommonName != "example.com" {
		t.Errorf("CommonName = %q, want %q", got.CommonName, "example.com")
	}
	if len(got.DNSNames) != 2 || got.DNSNames[0] != "example.com" || got.DNSNames[1] != "*.example.com" {
		t.Errorf("DNSNames = %v, want [example.com *.example.com]", got.DNSNames)
	}
	if !got.KeyMatch {
		t.Errorf("KeyMatch = false, want true")
	}
	if got.Expired {
		t.Errorf("Expired = true, want false")
	}
	if got.DaysLeft < 29 {
		t.Errorf("DaysLeft = %d, want >= 29", got.DaysLeft)
	}
	if got.Error != "" {
		t.Errorf("Error = %q, want empty", got.Error)
	}

	rawJSON, err := json.Marshal(certs)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(rawJSON), "PRIVATE KEY") {
		t.Fatalf("JSON output leaked PRIVATE KEY")
	}
}

func TestValidatePairMismatch(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	certA, _ := generateTestCertAndKey(t, "a.example.com", []string{"a.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	_, keyB := generateTestCertAndKey(t, "b.example.com", []string{"b.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))

	certPath := filepath.Join(dir, "a.example.com.crt")
	keyPath := filepath.Join(dir, "b.example.com.key")
	writeTestFile(t, certPath, certA)
	writeTestFile(t, keyPath, keyB)

	info, err := ValidatePair(certPath, keyPath)
	if err == nil {
		t.Fatalf("expected error for mismatched cert/key pair, got nil (info=%+v)", info)
	}
	if info.KeyMatch {
		t.Errorf("KeyMatch = true, want false")
	}
}

func TestValidatePairExpired(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	certPEM, keyPEM := generateTestCertAndKey(
		t,
		"expired.example.com",
		[]string{"expired.example.com"},
		now.Add(-48*time.Hour),
		now.Add(-1*time.Hour),
	)

	certPath := filepath.Join(dir, "expired.example.com.crt")
	keyPath := filepath.Join(dir, "expired.example.com.key")
	writeTestFile(t, certPath, certPEM)
	writeTestFile(t, keyPath, keyPEM)

	info, err := ValidatePair(certPath, keyPath)
	if err != nil {
		t.Fatalf("expected nil error for readable matched expired cert, got %v", err)
	}
	if !info.KeyMatch {
		t.Errorf("KeyMatch = false, want true")
	}
	if !info.Expired {
		t.Errorf("Expired = false, want true")
	}
	if info.DaysLeft >= 0 {
		t.Errorf("DaysLeft = %d, want < 0", info.DaysLeft)
	}
}

func TestScanDirMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent-acme-dir")
	certs, err := ScanDir(missing)
	if err != nil {
		t.Fatalf("expected nil error for missing dir, got %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected empty slice, got %d items", len(certs))
	}
}

func TestScanDirFallbackCrtAndSorting(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	certB, keyB := generateTestCertAndKey(t, "b.example.com", []string{"b.example.com"}, now.Add(-time.Hour), now.Add(5*24*time.Hour))
	certA, keyA := generateTestCertAndKey(t, "a.example.com", []string{"a.example.com"}, now.Add(-time.Hour), now.Add(5*24*time.Hour))
	_, orphanKey := generateTestCertAndKey(t, "orphan.example.com", nil, now.Add(-time.Hour), now.Add(5*24*time.Hour))

	writeTestFile(t, filepath.Join(dir, "b.example.com.crt"), certB)
	writeTestFile(t, filepath.Join(dir, "b.example.com.key"), keyB)
	writeTestFile(t, filepath.Join(dir, "a.example.com.fullchain.crt"), certA)
	writeTestFile(t, filepath.Join(dir, "a.example.com.key"), keyA)
	writeTestFile(t, filepath.Join(dir, "orphan.key"), orphanKey)

	certs, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir error: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("expected 2 certs (skipping orphan key), got %d", len(certs))
	}
	if certs[0].Name != "a.example.com" || certs[1].Name != "b.example.com" {
		t.Errorf("unexpected order: %q, %q", certs[0].Name, certs[1].Name)
	}
	if certs[1].CertPath != filepath.Join(dir, "b.example.com.crt") {
		t.Errorf("fallback .crt path = %q", certs[1].CertPath)
	}
}

func TestValidatePairPathValidation(t *testing.T) {
	dir := t.TempDir()
	validCert := filepath.Join(dir, "valid.crt")
	validKey := filepath.Join(dir, "valid.key")

	sep := string(filepath.Separator)
	uncleanCert := dir + sep + ".." + sep + filepath.Base(dir) + sep + "valid.crt"

	cases := []struct {
		name     string
		certPath string
		keyPath  string
	}{
		{"empty cert", "", validKey},
		{"empty key", validCert, ""},
		{"relative cert", "relative.crt", validKey},
		{"relative key", validCert, "relative.key"},
		{"unclean cert", uncleanCert, validKey},
		{"unclean key", validCert, validKey + sep + "."},
		{"newline cert", validCert + "\nssl_protocols TLSv1;", validKey},
		{"cr key", validCert, validKey + "\r"},
		{"nul key", validCert, validKey + "\x00.bak"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidatePair(tc.certPath, tc.keyPath); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidatePairUnreadableAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	missingCert := filepath.Join(dir, "missing.crt")
	missingKey := filepath.Join(dir, "missing.key")

	if _, err := ValidatePair(missingCert, missingKey); err == nil {
		t.Fatal("expected error for missing files, got nil")
	}

	badCert := filepath.Join(dir, "bad.crt")
	badKey := filepath.Join(dir, "bad.key")
	writeTestFile(t, badCert, []byte("not-a-cert"))
	writeTestFile(t, badKey, []byte("not-a-key"))

	info, err := ValidatePair(badCert, badKey)
	if err == nil {
		t.Fatal("expected error for corrupt PEM, got nil")
	}
	if info.KeyMatch {
		t.Errorf("KeyMatch = true, want false")
	}
	if info.Error == "" {
		t.Errorf("expected Error field to be populated")
	}
}

func TestScanDirMixedValidAndBroken(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	goodCert, goodKey := generateTestCertAndKey(t, "good.example.com", []string{"good.example.com"}, now.Add(-time.Hour), now.Add(10*24*time.Hour))
	badCert, _ := generateTestCertAndKey(t, "bad.example.com", []string{"bad.example.com"}, now.Add(-time.Hour), now.Add(10*24*time.Hour))
	_, wrongKey := generateTestCertAndKey(t, "other.example.com", []string{"other.example.com"}, now.Add(-time.Hour), now.Add(10*24*time.Hour))

	writeTestFile(t, filepath.Join(dir, "good.example.com.fullchain.crt"), goodCert)
	writeTestFile(t, filepath.Join(dir, "good.example.com.key"), goodKey)
	writeTestFile(t, filepath.Join(dir, "bad.example.com.crt"), badCert)
	writeTestFile(t, filepath.Join(dir, "bad.example.com.key"), wrongKey)

	certs, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir error: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(certs))
	}
	if certs[0].Name != "bad.example.com" || certs[0].KeyMatch || certs[0].Error == "" {
		t.Errorf("unexpected broken entry: %+v", certs[0])
	}
	if certs[1].Name != "good.example.com" || !certs[1].KeyMatch || certs[1].Error != "" {
		t.Errorf("unexpected valid entry: %+v", certs[1])
	}

	rawJSON, err := json.Marshal(certs)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(rawJSON), "PRIVATE KEY") {
		t.Fatalf("JSON output leaked PRIVATE KEY")
	}
}
