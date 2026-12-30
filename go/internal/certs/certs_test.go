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
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardlab/internal/testutil"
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

func assertNoPrivateKeyMaterial(t *testing.T, info CertInfo, err error) {
	t.Helper()
	rawJSON, marshalErr := json.Marshal(info)
	if marshalErr != nil {
		t.Fatalf("json.Marshal(CertInfo): %v", marshalErr)
	}
	if strings.Contains(string(rawJSON), "PRIVATE KEY") {
		t.Fatalf("JSON output leaked PRIVATE KEY: %s", string(rawJSON))
	}
	if err != nil && strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Fatalf("error string leaked PRIVATE KEY: %v", err)
	}
}

func TestValidatePairStatusesAndMetadata(t *testing.T) {
	now := time.Now().UTC()

	t.Run("valid (>14d)", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"valid.example.test",
			[]string{"valid.example.test", "*.valid.example.test"},
			now.Add(-2*time.Hour),
			now.Add(30*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePair(certPath, keyPath)
		if err != nil {
			t.Fatalf("ValidatePair error: %v", err)
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusValid {
			t.Errorf("Status = %q, want %q", info.Status, StatusValid)
		}
		if info.NotBefore == "" || info.NotAfter == "" {
			t.Errorf("expected NotBefore and NotAfter to be populated")
		}
		if _, parseErr := time.Parse(time.RFC3339, info.NotBefore); parseErr != nil {
			t.Errorf("NotBefore %q is not valid RFC3339: %v", info.NotBefore, parseErr)
		}
		if info.NotYetValid || info.Expired || info.ExpiringSoon || !info.KeyMatch {
			t.Errorf("unexpected flags: %+v", info)
		}
		if info.DaysLeft < 29 {
			t.Errorf("DaysLeft = %d, want >= 29", info.DaysLeft)
		}
	})

	t.Run("expiring_soon (<=14d)", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"soon.example.test",
			[]string{"soon.example.test"},
			now.Add(-2*time.Hour),
			now.Add(14*24*time.Hour+time.Minute),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePair(certPath, keyPath)
		if err != nil {
			t.Fatalf("ValidatePair error: %v", err)
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusExpiringSoon {
			t.Errorf("Status = %q, want %q", info.Status, StatusExpiringSoon)
		}
		if !info.ExpiringSoon || info.Expired || info.NotYetValid || !info.KeyMatch {
			t.Errorf("unexpected flags: %+v", info)
		}
		if info.DaysLeft != 14 {
			t.Errorf("DaysLeft = %d, want 14", info.DaysLeft)
		}
	})

	t.Run("valid boundary (>14d at 15d)", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"boundary.example.test",
			[]string{"boundary.example.test"},
			now.Add(-2*time.Hour),
			now.Add(15*24*time.Hour+time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePair(certPath, keyPath)
		if err != nil {
			t.Fatalf("ValidatePair error: %v", err)
		}
		if info.Status != StatusValid || info.ExpiringSoon || info.DaysLeft != 15 {
			t.Errorf("unexpected info at 15d boundary: %+v", info)
		}
	})

	t.Run("expired", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"expired.example.test",
			[]string{"expired.example.test"},
			now.Add(-48*time.Hour),
			now.Add(-2*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePair(certPath, keyPath)
		if err != nil {
			t.Fatalf("ValidatePair error: %v", err)
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusExpired {
			t.Errorf("Status = %q, want %q", info.Status, StatusExpired)
		}
		if !info.Expired || info.ExpiringSoon || info.NotYetValid || !info.KeyMatch {
			t.Errorf("unexpected flags: %+v", info)
		}
		if info.DaysLeft >= 0 {
			t.Errorf("DaysLeft = %d, want < 0", info.DaysLeft)
		}
	})

	t.Run("not_yet_valid", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"future.example.test",
			[]string{"future.example.test"},
			now.Add(24*time.Hour),
			now.Add(5*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePair(certPath, keyPath)
		if err != nil {
			t.Fatalf("ValidatePair error: %v", err)
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusNotYetValid {
			t.Errorf("Status = %q, want %q", info.Status, StatusNotYetValid)
		}
		if !info.NotYetValid || info.Expired || info.ExpiringSoon || !info.KeyMatch {
			t.Errorf("unexpected flags: %+v", info)
		}
	})

	t.Run("key_mismatch", func(t *testing.T) {
		certPath, _, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"a.example.test",
			[]string{"a.example.test"},
			now.Add(-time.Hour),
			now.Add(30*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert A: %v", err)
		}
		_, wrongKeyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"b.example.test",
			[]string{"b.example.test"},
			now.Add(-time.Hour),
			now.Add(30*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert B: %v", err)
		}
		info, err := ValidatePair(certPath, wrongKeyPath)
		if err == nil {
			t.Fatal("expected error for key mismatch")
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusKeyMismatch {
			t.Errorf("Status = %q, want %q", info.Status, StatusKeyMismatch)
		}
		if info.KeyMatch {
			t.Errorf("KeyMatch = true, want false")
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		dir := t.TempDir()
		info, err := ValidatePair(filepath.Join(dir, "missing.crt"), filepath.Join(dir, "missing.key"))
		if err == nil {
			t.Fatal("expected error for missing files")
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusUnreadable {
			t.Errorf("Status = %q, want %q", info.Status, StatusUnreadable)
		}

		infoBadPath, errBadPath := ValidatePair("relative.crt", "relative.key")
		if errBadPath == nil {
			t.Fatal("expected error for relative path")
		}
		assertNoPrivateKeyMaterial(t, infoBadPath, errBadPath)
		if infoBadPath.Status != StatusUnreadable {
			t.Errorf("Status = %q, want %q", infoBadPath.Status, StatusUnreadable)
		}
	})
}

func TestCoversDomain(t *testing.T) {
	now := time.Now().UTC()

	wildcardCert, wildcardKey, err := testutil.GenerateSelfSignedCert(
		t.TempDir(),
		"ignored-cn.other.test",
		[]string{"*.example.test", "Exact.Example.Test"},
		now.Add(-time.Hour),
		now.Add(30*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert wildcard: %v", err)
	}
	wildcardInfo, err := ValidatePair(wildcardCert, wildcardKey)
	if err != nil {
		t.Fatalf("ValidatePair wildcard: %v", err)
	}

	cnOnlyCert, cnOnlyKey, err := testutil.GenerateSelfSignedCert(
		t.TempDir(),
		"cn-fallback.example.test",
		nil,
		now.Add(-time.Hour),
		now.Add(30*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert CN-only: %v", err)
	}
	cnOnlyInfo, err := ValidatePair(cnOnlyCert, cnOnlyKey)
	if err != nil {
		t.Fatalf("ValidatePair CN-only: %v", err)
	}

	cases := []struct {
		name   string
		info   CertInfo
		domain string
		want   bool
	}{
		{"exact match", wildcardInfo, "exact.example.test", true},
		{"exact normalized case/dot/space", wildcardInfo, "  EXACT.Example.Test.  ", true},
		{"wildcard single label", wildcardInfo, "app.example.test", true},
		{"wildcard single label normalized", wildcardInfo, "  APP.Example.Test. ", true},
		{"wildcard matches self", wildcardInfo, "*.example.test", true},
		{"wildcard does not match apex", wildcardInfo, "example.test", false},
		{"wildcard does not match multi-label", wildcardInfo, "a.b.example.test", false},
		{"wildcard rejects partial star target", wildcardInfo, "a*.example.test", false},
		{"wildcard rejects double star target", wildcardInfo, "**.example.test", false},
		{"CN ignored when SANs non-empty", wildcardInfo, "ignored-cn.other.test", false},
		{"CN fallback when SANs empty", cnOnlyInfo, "CN-Fallback.Example.Test.", true},
		{"CN fallback rejects other", cnOnlyInfo, "other.example.test", false},
		{"CN wildcard fallback", CertInfo{CommonName: "*.wild.example.test"}, "api.wild.example.test", true},
		{"CN wildcard fallback multi-label reject", CertInfo{CommonName: "*.wild.example.test"}, "a.b.wild.example.test", false},
		{"reject empty", wildcardInfo, "", false},
		{"reject spaces only", wildcardInfo, "   ", false},
		{"reject root dot", wildcardInfo, ".", false},
		{"reject double dot", wildcardInfo, "app..example.test", false},
		{"reject trailing double dot", wildcardInfo, "app.example.test..", false},
		{"reject internal space", wildcardInfo, "app example.test", false},
		{"reject newline", wildcardInfo, "app.example.test\n", false},
		{"reject cr", wildcardInfo, "app.example.test\r", false},
		{"reject tab", wildcardInfo, "app.example.test\t", false},
		{"reject nul", wildcardInfo, "app.example.test\x00", false},
		{"empty cert info", CertInfo{}, "app.example.test", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CoversDomain(tc.info, tc.domain); got != tc.want {
				t.Errorf("CoversDomain(%+v, %q) = %v, want %v", tc.info, tc.domain, got, tc.want)
			}
		})
	}
}

func TestUncoveredDomains(t *testing.T) {
	info := CertInfo{
		CommonName: "ignored.other.test",
		DNSNames:   []string{"*.example.test", "portal.example.org"},
	}

	input := []string{
		"app.example.test",
		"example.test",
		"PORTAL.EXAMPLE.ORG.",
		"a.b.example.test",
		"ignored.other.test",
		"bad domain.test",
	}
	want := []string{
		"example.test",
		"a.b.example.test",
		"ignored.other.test",
		"bad domain.test",
	}

	got := UncoveredDomains(info, input)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("UncoveredDomains = %v, want %v", got, want)
	}

	if allCovered := UncoveredDomains(info, []string{"api.example.test", "portal.example.org"}); len(allCovered) != 0 {
		t.Errorf("expected empty slice when all domains covered, got %v", allCovered)
	}
}

func TestValidatePairUsable(t *testing.T) {
	now := time.Now().UTC()

	t.Run("accepts valid", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"usable-valid.example.test",
			[]string{"usable-valid.example.test"},
			now.Add(-time.Hour),
			now.Add(30*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePairUsable(certPath, keyPath)
		if err != nil {
			t.Fatalf("ValidatePairUsable unexpected error: %v", err)
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusValid {
			t.Errorf("Status = %q, want %q", info.Status, StatusValid)
		}
	})

	t.Run("accepts expiring_soon", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"usable-soon.example.test",
			[]string{"usable-soon.example.test"},
			now.Add(-time.Hour),
			now.Add(5*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePairUsable(certPath, keyPath)
		if err != nil {
			t.Fatalf("ValidatePairUsable unexpected error: %v", err)
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusExpiringSoon {
			t.Errorf("Status = %q, want %q", info.Status, StatusExpiringSoon)
		}
	})

	t.Run("rejects expired", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"unusable-expired.example.test",
			[]string{"unusable-expired.example.test"},
			now.Add(-48*time.Hour),
			now.Add(-time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePairUsable(certPath, keyPath)
		if err == nil {
			t.Fatal("expected error for expired certificate")
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusExpired || info.Error == "" {
			t.Errorf("unexpected info: %+v", info)
		}
	})

	t.Run("rejects not_yet_valid", func(t *testing.T) {
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"unusable-future.example.test",
			[]string{"unusable-future.example.test"},
			now.Add(24*time.Hour),
			now.Add(30*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		info, err := ValidatePairUsable(certPath, keyPath)
		if err == nil {
			t.Fatal("expected error for not-yet-valid certificate")
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusNotYetValid || info.Error == "" {
			t.Errorf("unexpected info: %+v", info)
		}
	})

	t.Run("rejects mismatched and missing", func(t *testing.T) {
		certPath, _, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"mismatch-a.example.test",
			[]string{"mismatch-a.example.test"},
			now.Add(-time.Hour),
			now.Add(30*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert A: %v", err)
		}
		_, keyPath, err := testutil.GenerateSelfSignedCert(
			t.TempDir(),
			"mismatch-b.example.test",
			[]string{"mismatch-b.example.test"},
			now.Add(-time.Hour),
			now.Add(30*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert B: %v", err)
		}
		info, err := ValidatePairUsable(certPath, keyPath)
		if err == nil {
			t.Fatal("expected error for mismatched key")
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if info.Status != StatusKeyMismatch {
			t.Errorf("Status = %q, want %q", info.Status, StatusKeyMismatch)
		}

		dir := t.TempDir()
		missingInfo, missingErr := ValidatePairUsable(filepath.Join(dir, "missing.crt"), filepath.Join(dir, "missing.key"))
		if missingErr == nil {
			t.Fatal("expected error for missing certificate")
		}
		assertNoPrivateKeyMaterial(t, missingInfo, missingErr)
		if missingInfo.Status != StatusUnreadable {
			t.Errorf("Status = %q, want %q", missingInfo.Status, StatusUnreadable)
		}
	})
}

func TestValidatePairFileGuards(t *testing.T) {
	now := time.Now().UTC()

	t.Run("oversized cert and key rejected", func(t *testing.T) {
		dir := t.TempDir()
		big := make([]byte, maxCertFileBytes+1)
		bigCert := filepath.Join(dir, "big.crt")
		bigKey := filepath.Join(dir, "big.key")
		writeTestFile(t, bigCert, big)
		writeTestFile(t, bigKey, []byte("small"))

		info, err := ValidatePair(bigCert, bigKey)
		if err == nil {
			t.Fatal("expected error for oversized certificate file")
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Errorf("unexpected error: %v", err)
		}

		smallCert := filepath.Join(dir, "small.crt")
		writeTestFile(t, smallCert, []byte("small"))
		writeTestFile(t, bigKey, big)
		info, err = ValidatePair(smallCert, bigKey)
		if err == nil {
			t.Fatal("expected error for oversized key file")
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("symlink to valid pair allowed", func(t *testing.T) {
		dir := t.TempDir()
		certPath, keyPath, err := testutil.GenerateSelfSignedCert(
			dir,
			"symlink.example.test",
			[]string{"symlink.example.test"},
			now.Add(-time.Hour),
			now.Add(30*24*time.Hour),
		)
		if err != nil {
			t.Fatalf("GenerateSelfSignedCert: %v", err)
		}
		linkCert := filepath.Join(dir, "link.crt")
		linkKey := filepath.Join(dir, "link.key")
		if err := os.Symlink(certPath, linkCert); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation not permitted on Windows: %v", err)
			}
			t.Fatalf("os.Symlink cert: %v", err)
		}
		if err := os.Symlink(keyPath, linkKey); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation not permitted on Windows: %v", err)
			}
			t.Fatalf("os.Symlink key: %v", err)
		}
		info, err := ValidatePair(linkCert, linkKey)
		if err != nil {
			t.Fatalf("ValidatePair symlink failed: %v", err)
		}
		if !info.KeyMatch || info.Status != StatusValid {
			t.Errorf("unexpected symlink cert info: %+v", info)
		}
	})

	t.Run("non-regular device rejected on unix", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("unix device test")
		}
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "dummy.key")
		writeTestFile(t, keyPath, []byte("dummy"))
		info, err := ValidatePair("/dev/null", keyPath)
		if err == nil {
			t.Fatal("expected error for /dev/null")
		}
		assertNoPrivateKeyMaterial(t, info, err)
		if !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}
