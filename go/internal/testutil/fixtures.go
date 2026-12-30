package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// 198.18.0.0/15 (RFC 2544 benchmarking range) holds 131,072 addresses.
	// Stepping by 2 yields 65,536 non-overlapping, non-adjacent /32 prefixes
	// so nftables interval sets do not auto-merge consecutive entries.
	maxSyntheticV4 = 65536
	// 2001:db8::/32 (RFC 3849 documentation range) holds 2^32 /64 subnets.
	// Stepping by 2 yields 2^31 non-overlapping, non-adjacent /64 prefixes.
	maxSyntheticV6 = 1 << 31
)

// minimalMMDBMetadata is a MaxMind DB v2.0 metadata trailer describing a 1-node,
// 24-bit-record, IPv4-only tree (treeSize=6 + 16-byte zero separator = 22 bytes).
const minimalMMDBMetadata = "\xab\xcd\xefMaxMind.com\xe3\x4anode_count\xc1\x01\x4brecord_size\xa1\x18\x4aip_version\xa1\x04"

// SyntheticPrefixes deterministically generates v4Count non-overlapping,
// non-adjacent IPv4 /32 prefixes within 198.18.0.0/15 (RFC 2544) and v6Count
// non-overlapping, non-adjacent IPv6 /64 prefixes within 2001:db8::/32 (RFC 3849).
// Stride-2 spacing prevents nftables interval sets from auto-merging entries.
func SyntheticPrefixes(v4Count, v6Count int) (v4 []netip.Prefix, v6 []netip.Prefix) {
	if v4Count > maxSyntheticV4 {
		panic(fmt.Sprintf("testutil.SyntheticPrefixes: v4Count %d exceeds max %d in 198.18.0.0/15", v4Count, maxSyntheticV4))
	}
	if v6Count > maxSyntheticV6 {
		panic(fmt.Sprintf("testutil.SyntheticPrefixes: v6Count %d exceeds max %d in 2001:db8::/32", v6Count, maxSyntheticV6))
	}

	if v4Count > 0 {
		v4 = make([]netip.Prefix, v4Count)
		const baseV4 = uint32(198)<<24 | uint32(18)<<16
		var b [4]byte
		for i := 0; i < v4Count; i++ {
			binary.BigEndian.PutUint32(b[:], baseV4+uint32(i)*2)
			v4[i] = netip.PrefixFrom(netip.AddrFrom4(b), 32)
		}
	}

	if v6Count > 0 {
		v6 = make([]netip.Prefix, v6Count)
		var b [16]byte
		b[0] = 0x20
		b[1] = 0x01
		b[2] = 0x0d
		b[3] = 0xb8
		for i := 0; i < v6Count; i++ {
			binary.BigEndian.PutUint32(b[4:8], uint32(i)*2)
			v6[i] = netip.PrefixFrom(netip.AddrFrom16(b), 64)
		}
	}

	return v4, v6
}

// GenerateSelfSignedCert creates an ECDSA P-256 self-signed certificate and
// private key under dir, writing <cn-safe>.fullchain.crt (0644) and
// <cn-safe>.key (0600).
func GenerateSelfSignedCert(dir, cn string, sans []string, notBefore, notAfter time.Time) (certPath, keyPath string, err error) {
	if strings.TrimSpace(dir) == "" {
		return "", "", errors.New("dir must not be empty")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", "", fmt.Errorf("resolve dir: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		return "", "", fmt.Errorf("create cert dir: %w", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate P-256 key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", fmt.Errorf("generate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, s := range sans {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if addr, parseErr := netip.ParseAddr(s); parseErr == nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(addr.AsSlice()))
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	safeCN := sanitizeCN(cn)
	certPath = filepath.Join(absDir, safeCN+".fullchain.crt")
	keyPath = filepath.Join(absDir, safeCN+".key")

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return "", "", fmt.Errorf("write certificate: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write private key: %w", err)
	}
	return certPath, keyPath, nil
}

// MinimalValidMMDB returns a fresh copy of a minimal valid MaxMind DB v2.0
// binary buffer accepted by geoip.FromBytes.
func MinimalValidMMDB() []byte {
	buf := make([]byte, 22, 22+len(minimalMMDBMetadata))
	return append(buf, minimalMMDBMetadata...)
}

func sanitizeCN(cn string) string {
	trimmed := strings.TrimSpace(cn)
	mapped := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			return r
		default:
			return '_'
		}
	}, trimmed)
	for strings.Contains(mapped, "..") {
		mapped = strings.ReplaceAll(mapped, "..", "_")
	}
	mapped = strings.Trim(mapped, ".")
	if mapped == "" {
		return "cert"
	}
	return mapped
}
