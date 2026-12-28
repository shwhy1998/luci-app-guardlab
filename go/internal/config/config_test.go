package config

import (
	"strings"
	"testing"
)

func TestParseUCI(t *testing.T) {
	raw := `
config guardlab 'main'
	option enabled '1'
	option geoip_mode 'allow'
	option antiscan_enabled '1'
	option antiscan_threshold '20'
	option antiscan_window '15'
	option antiscan_ban_timeout '7200'
	option log_enabled '1'
	option log_rate '10/minute'
	list wan_ifaces 'pppoe-wan'
	list feeds 'firehol_level1'
	list feeds 'spamhaus_drop'
	list geoip_countries 'cn'
	list exempt_ports 'udp/500'
	list exempt_ports 'udp/4500'
	list exempt_ports 'both/51798'
	list allowlist '1.1.1.1'
	list blocklist '203.0.113.0/24'
`
	cfg, err := ParseUCI(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseUCI failed: %v", err)
	}
	if !cfg.Enabled || cfg.GeoIPMode != "allow" || cfg.AntiScanThreshold != 20 || cfg.AntiScanBanSec != 7200 {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if len(cfg.Feeds) != 2 || cfg.Feeds[0] != "firehol_level1" {
		t.Fatalf("unexpected feeds: %v", cfg.Feeds)
	}
	if len(cfg.GeoIPCountries) != 1 || cfg.GeoIPCountries[0] != "CN" {
		t.Fatalf("unexpected countries: %v", cfg.GeoIPCountries)
	}
	tcp, udp := ParseExemptPorts(cfg.ExemptPorts)
	if len(tcp) != 1 || tcp[0] != "51798" || len(udp) != 3 {
		t.Fatalf("unexpected exempt ports: tcp=%v udp=%v", tcp, udp)
	}
}

func TestParseUCIEmptyFeeds(t *testing.T) {
	raw := `
config guardlab 'main'
	option enabled '1'
	option geoip_mode 'off'
`
	cfg, err := ParseUCI(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseUCI failed: %v", err)
	}
	if len(cfg.Feeds) != 0 {
		t.Fatalf("expected empty feeds when none configured in main section, got %v", cfg.Feeds)
	}
	if len(cfg.GeoIPCountries) != 0 {
		t.Fatalf("expected empty geoip_countries when none configured in main section, got %v", cfg.GeoIPCountries)
	}
}
