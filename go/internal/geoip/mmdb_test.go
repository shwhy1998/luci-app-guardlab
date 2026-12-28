package geoip

import "testing"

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
