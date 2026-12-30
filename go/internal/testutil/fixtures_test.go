package testutil

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardlab/internal/certs"
	"guardlab/internal/geoip"
)

func TestSyntheticPrefixes(t *testing.T) {
	v4Range := netip.MustParsePrefix("198.18.0.0/15")
	v6Range := netip.MustParsePrefix("2001:db8::/32")

	v4, v6 := SyntheticPrefixes(50000, 2000)
	if len(v4) != 50000 {
		t.Fatalf("len(v4) = %d, want 50000", len(v4))
	}
	if len(v6) != 2000 {
		t.Fatalf("len(v6) = %d, want 2000", len(v6))
	}

	// Deterministic check.
	v4b, v6b := SyntheticPrefixes(50000, 2000)
	for i := range v4 {
		if v4[i] != v4b[i] {
			t.Fatalf("non-deterministic v4 at %d: %v vs %v", i, v4[i], v4b[i])
		}
	}
	for i := range v6 {
		if v6[i] != v6b[i] {
			t.Fatalf("non-deterministic v6 at %d: %v vs %v", i, v6[i], v6b[i])
		}
	}

	// Valid, masked, inside expected ranges, non-overlapping, and non-adjacent.
	seenV4 := make(map[netip.Prefix]struct{}, len(v4))
	for i, p := range v4 {
		if !p.IsValid() || p != p.Masked() || p.Bits() != 32 || !v4Range.Contains(p.Addr()) {
			t.Fatalf("invalid v4 prefix at %d: %v", i, p)
		}
		if _, dup := seenV4[p]; dup {
			t.Fatalf("duplicate v4 prefix at %d: %v", i, p)
		}
		seenV4[p] = struct{}{}
		if i > 0 {
			if p.Overlaps(v4[i-1]) || v4[i-1].Addr().Next() == p.Addr() {
				t.Fatalf("adjacent or overlapping v4 at %d: %v and %v", i, v4[i-1], p)
			}
		}
	}

	seenV6 := make(map[netip.Prefix]struct{}, len(v6))
	for i, p := range v6 {
		if !p.IsValid() || p != p.Masked() || p.Bits() != 64 || !v6Range.Contains(p.Addr()) {
			t.Fatalf("invalid v6 prefix at %d: %v", i, p)
		}
		if _, dup := seenV6[p]; dup {
			t.Fatalf("duplicate v6 prefix at %d: %v", i, p)
		}
		seenV6[p] = struct{}{}
		if i > 0 {
			if p.Overlaps(v6[i-1]) {
				t.Fatalf("overlapping v6 at %d: %v and %v", i, v6[i-1], p)
			}
			// Check non-adjacency: previous /64 last address + 1 must be < current prefix start.
			prevBytes := v6[i-1].Addr().As16()
			currBytes := p.Addr().As16()
			if bytes.Equal(prevBytes[:4], currBytes[:4]) {
				prevSub := uint32(prevBytes[4])<<24 | uint32(prevBytes[5])<<16 | uint32(prevBytes[6])<<8 | uint32(prevBytes[7])
				currSub := uint32(currBytes[4])<<24 | uint32(currBytes[5])<<16 | uint32(currBytes[6])<<8 | uint32(currBytes[7])
				if prevSub+1 == currSub {
					t.Fatalf("adjacent v6 /64 at %d: %v and %v", i, v6[i-1], p)
				}
			}
		}
	}

	emptyV4, emptyV6 := SyntheticPrefixes(0, 0)
	if len(emptyV4) != 0 || len(emptyV6) != 0 {
		t.Fatalf("expected empty slices for zero counts, got %d/%d", len(emptyV4), len(emptyV6))
	}
}

func TestGenerateSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	notBefore := now.Add(-time.Hour)
	notAfter := now.Add(30 * 24 * time.Hour)

	certPath, keyPath, err := GenerateSelfSignedCert(
		dir,
		"*.edge.example.test",
		[]string{"edge.example.test", "*.edge.example.test", "203.0.113.10", "2001:db8::10"},
		notBefore,
		notAfter,
	)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert error: %v", err)
	}

	if !strings.HasSuffix(filepath.Base(certPath), ".fullchain.crt") {
		t.Fatalf("unexpected cert filename: %s", certPath)
	}
	if !strings.HasSuffix(filepath.Base(keyPath), ".key") {
		t.Fatalf("unexpected key filename: %s", keyPath)
	}
	if strings.Contains(filepath.Base(certPath), "*") {
		t.Fatalf("unsafe filename contains wildcard: %s", certPath)
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair error: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate error: %v", err)
	}
	if leaf.Subject.CommonName != "*.edge.example.test" {
		t.Fatalf("CommonName = %q, want *.edge.example.test", leaf.Subject.CommonName)
	}
	if len(leaf.DNSNames) != 2 || len(leaf.IPAddresses) != 2 {
		t.Fatalf("unexpected SAN counts: dns=%v ip=%v", leaf.DNSNames, leaf.IPAddresses)
	}

	info, err := certs.ValidatePair(certPath, keyPath)
	if err != nil {
		t.Fatalf("certs.ValidatePair error: %v", err)
	}
	if !info.KeyMatch || info.Expired {
		t.Fatalf("unexpected CertInfo: %+v", info)
	}

	if runtime.GOOS != "windows" {
		certStat, err := os.Stat(certPath)
		if err != nil || certStat.Mode().Perm() != 0o644 {
			t.Fatalf("cert mode = %v, err = %v, want 0644", certStat.Mode().Perm(), err)
		}
		keyStat, err := os.Stat(keyPath)
		if err != nil || keyStat.Mode().Perm() != 0o600 {
			t.Fatalf("key mode = %v, err = %v, want 0600", keyStat.Mode().Perm(), err)
		}
	}
}

func TestMinimalValidMMDB(t *testing.T) {
	b1 := MinimalValidMMDB()
	b2 := MinimalValidMMDB()
	if len(b1) == 0 {
		t.Fatal("MinimalValidMMDB returned empty slice")
	}
	if _, err := geoip.FromBytes(b1); err != nil {
		t.Fatalf("geoip.FromBytes error: %v", err)
	}

	// Verify returned slices are independent copies.
	b1[0] = 0xff
	if b2[0] != 0x00 {
		t.Fatal("MinimalValidMMDB shares backing slice across calls")
	}
}
