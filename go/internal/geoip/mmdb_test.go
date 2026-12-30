package geoip

import (
	"bytes"
	"testing"
)

func mmdbString(s string) []byte {
	b := []byte{byte((2 << 5) | len(s))}
	return append(b, s...)
}

func mmdbUint(typeNum int, val uint64) []byte {
	if val == 0 {
		return []byte{byte(typeNum << 5)}
	}
	var tmp [8]byte
	n := 0
	for i := 7; i >= 0; i-- {
		tmp[i] = byte(val)
		val >>= 8
		n++
		if val == 0 {
			break
		}
	}
	b := []byte{byte((typeNum << 5) | n)}
	return append(b, tmp[8-n:]...)
}

func mmdbSize31Header(typeNum int, size int) []byte {
	enc := size - 65821
	return []byte{
		byte((typeNum << 5) | 31),
		byte(enc >> 16),
		byte(enc >> 8),
		byte(enc),
	}
}

func buildTestMetadata(nodeCount uint64, recordSize uint64, ipVersion uint64) []byte {
	var buf bytes.Buffer
	buf.Write(metadataMarker)
	buf.WriteByte(byte((7 << 5) | 3))
	buf.Write(mmdbString("node_count"))
	buf.Write(mmdbUint(6, nodeCount))
	buf.Write(mmdbString("record_size"))
	buf.Write(mmdbUint(5, recordSize))
	buf.Write(mmdbString("ip_version"))
	buf.Write(mmdbUint(5, ipVersion))
	return buf.Bytes()
}

func TestFromBytesNodeCountOverflow(t *testing.T) {
	// 0x20000000 * 8 overflows uint32 to 0, which previously bypassed truncation checks.
	raw := buildTestMetadata(0x20000000, 32, 6)
	if _, err := FromBytes(raw); err == nil {
		t.Fatal("expected error for overflowing node_count, got nil")
	}
}

func TestFromBytesHugeContainerSize(t *testing.T) {
	t.Run("map", func(t *testing.T) {
		var raw []byte
		raw = append(raw, metadataMarker...)
		raw = append(raw, mmdbSize31Header(7, 16_000_000)...)
		if _, err := FromBytes(raw); err == nil {
			t.Fatal("expected error for huge metadata map size, got nil")
		}
	})

	t.Run("array", func(t *testing.T) {
		var raw []byte
		raw = append(raw, metadataMarker...)
		raw = append(raw, byte((7<<5)|1))
		raw = append(raw, mmdbString("arr")...)
		raw = append(raw, mmdbSize31Header(11, 16_000_000)...)
		if _, err := FromBytes(raw); err == nil {
			t.Fatal("expected error for huge metadata array size, got nil")
		}
	})
}

func TestFromBytesValidMinimalMMDB(t *testing.T) {
	var raw bytes.Buffer
	// Node 0 (24-bit records): left and right both point to first data record (nodeCount + 16 = 17).
	raw.Write([]byte{0x00, 0x00, 0x11, 0x00, 0x00, 0x11})
	// 16-byte data section separator.
	raw.Write(make([]byte, 16))
	// Data record at offset 22: {"country": {"iso_code": "CN"}}
	raw.WriteByte(byte((7 << 5) | 1))
	raw.Write(mmdbString("country"))
	raw.WriteByte(byte((7 << 5) | 1))
	raw.Write(mmdbString("iso_code"))
	raw.Write(mmdbString("CN"))
	// Metadata
	raw.Write(buildTestMetadata(1, 24, 6))

	db, err := FromBytes(raw.Bytes())
	if err != nil {
		t.Fatalf("FromBytes failed: %v", err)
	}
	if got := db.LookupCountryCode("1.2.3.4"); got != "CN" {
		t.Fatalf("LookupCountryCode = %q, want CN", got)
	}
	if got := db.LookupLabel("1.2.3.4"); got != "中国" {
		t.Fatalf("LookupLabel = %q, want 中国", got)
	}
}

func TestFormatCountryAndPrivate(t *testing.T) {
	if got := FormatCountry("US"); got != "美国" {
		t.Fatalf("expected 美国, got %q", got)
	}
	if got := FormatCountry("HK"); got != "香港" {
		t.Fatalf("expected 香港, got %q", got)
	}
	if got := FormatCountry("ZZ"); got != "ZZ" {
		t.Fatalf("expected ZZ, got %q", got)
	}
	if got := FormatCountry(""); got != "未知" {
		t.Fatalf("expected 未知, got %q", got)
	}
	var nilDB *DB
	if got := nilDB.LookupLabel("192.168.18.1"); got != "内网" {
		t.Fatalf("expected 内网 for RFC1918, got %q", got)
	}
	if got := nilDB.LookupLabel("8.8.8.8"); got != "未知" {
		t.Fatalf("expected 未知 when db is nil, got %q", got)
	}
}
