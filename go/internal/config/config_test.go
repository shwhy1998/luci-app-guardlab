package config

import (
	"os"
	"path/filepath"
	"reflect"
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

func TestParseUCISectionBoundaries(t *testing.T) {
	for _, header := range []string{"config\tguardlab\t'main'", "config guardlab 'main'"} {
		t.Run(header, func(t *testing.T) {
			raw := header + "\noption enabled '1'\nlist feeds 'littlejake_all'\n" +
				"config\tguardlab 'other'\noption enabled '0'\nlist feeds 'spamhaus_dropv6'\n"
			cfg, err := ParseUCI(strings.NewReader(raw))
			if err != nil || !cfg.Enabled || len(cfg.Feeds) != 1 || cfg.Feeds[0] != "littlejake_all" {
				t.Fatalf("expected only main settings, got %+v, err=%v", cfg, err)
			}
		})
	}
}

func TestParseUCIMissingMain(t *testing.T) {
	for _, raw := range []string{"", "config guardlab 'other'", "config other 'main'"} {
		if _, err := ParseUCI(strings.NewReader(raw)); err == nil || !strings.Contains(err.Error(), "main") {
			t.Errorf("expected missing main error for %q, got %v", raw, err)
		}
	}
}

func TestParseUCIGeoIPCountries(t *testing.T) {
	for _, mode := range []string{"allow", "block", "off"} {
		for _, cc := range []string{"USA", "a1", "ſg", "é", "x", "A-"} {
			raw := "config guardlab 'main'\nlist geoip_countries ' cn '\nlist geoip_countries '" + cc +
				"'\noption geoip_mode '" + mode + "'\n"
			cfg, err := ParseUCI(strings.NewReader(raw))
			if mode == "off" {
				if err != nil || len(cfg.GeoIPCountries) != 1 || cfg.GeoIPCountries[0] != "CN" {
					t.Errorf("off should tolerate %q and keep CN: %+v, %v", cc, cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "geoip_countries") {
				t.Errorf("%s should reject %q, got %v", mode, cc, err)
			}
		}
	}
	raw := "config guardlab 'main'\noption geoip_mode 'allow'\nlist geoip_countries ' zZ '\nlist geoip_countries '  '\n"
	cfg, err := ParseUCI(strings.NewReader(raw))
	if err != nil || len(cfg.GeoIPCountries) != 1 || cfg.GeoIPCountries[0] != "ZZ" {
		t.Fatalf("expected trimmed two-letter code, got %+v, err=%v", cfg, err)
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

func TestParseUCIV1BackwardCompat(t *testing.T) {
	raw := `
config guardlab 'main'
	option enabled '1'
	option geoip_mode 'off'
	option antiscan_enabled '1'
	option antiscan_threshold '15'
	option antiscan_window '10'
	option antiscan_ban_timeout '3600'
	list feeds 'littlejake_all'
`
	cfg, err := ParseUCI(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseUCI failed: %v", err)
	}
	if !cfg.AutoExemptNginx {
		t.Errorf("expected AutoExemptNginx=true by default for V1 UCI")
	}
	if !cfg.Linkage.Enabled || !cfg.Linkage.ProbeEnabled || !cfg.Linkage.BurstEnabled {
		t.Errorf("expected default Linkage enabled flags true, got %+v", cfg.Linkage)
	}
	if cfg.Linkage.ProbeThreshold != 2 || cfg.Linkage.ProbeWindow != 60 || cfg.Linkage.ProbeBanSec != 3600 {
		t.Errorf("unexpected default probe settings: %+v", cfg.Linkage)
	}
	wantStatuses := []int{401, 403, 429, 444}
	if !reflect.DeepEqual(cfg.Linkage.BurstStatuses, wantStatuses) {
		t.Errorf("expected default BurstStatuses=%v, got %v", wantStatuses, cfg.Linkage.BurstStatuses)
	}
	if cfg.Linkage.BurstThreshold != 20 || cfg.Linkage.BurstWindow != 60 || cfg.Linkage.BurstBanSec != 3600 {
		t.Errorf("unexpected default burst settings: %+v", cfg.Linkage)
	}
	if len(cfg.Sites) != 0 {
		t.Errorf("expected 0 sites, got %d", len(cfg.Sites))
	}

	rawNoExempt := `
config guardlab 'main'
	option enabled '1'
	option auto_exempt_nginx '0'

config site 'nas'
	option enabled '1'
	option listen_port '8443'
	option access_scope 'public'
`
	cfg2, err := ParseUCI(strings.NewReader(rawNoExempt))
	if err != nil {
		t.Fatalf("ParseUCI failed: %v", err)
	}
	if cfg2.AutoExemptNginx {
		t.Errorf("expected AutoExemptNginx=false when set to 0")
	}
	if ports := cfg2.AutoExemptTCPPorts(); len(ports) != 0 {
		t.Errorf("expected no auto-exempt ports when AutoExemptNginx=false, got %v", ports)
	}
}

func TestParseUCISitesAndDefaults(t *testing.T) {
	raw := `
config guardlab 'main'
	option enabled '1'

config site 'nas'
	option name 'FNOS'
	option enabled '1'
	list domains 'nas.example.com'
	option listen_port '8443'
	option upstream 'http://192.168.18.3:5666'
	option access_scope 'public'

config site
	option name 'LAN Only App'
	option enabled '1'
	list domains 'lan.example.com'
	option listen_port '9000'
	option upstream 'http://192.168.18.3:9000'
	option access_scope 'lan_only'

config site 'lan_override'
	option probe_block '1'
	option access_scope 'lan_only'
	option listen_port '9001'

config site 'admin'
	option enabled '1'
	option access_scope 'allowlist_only'
	list allow_cidrs '203.0.113.10/32'
	option listen_port '9443'

config site 'disabled_site'
	option enabled '0'
	option access_scope 'public'
	option listen_port '10443'

config site 'nas_dup_port'
	option enabled '1'
	option access_scope 'public'
	option listen_port '8443'
`
	cfg, err := ParseUCI(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseUCI failed: %v", err)
	}
	if len(cfg.Sites) != 6 {
		t.Fatalf("expected 6 sites, got %d", len(cfg.Sites))
	}

	nas := cfg.Sites[0]
	if nas.ID != "nas" || nas.Name != "FNOS" || !nas.Enabled || nas.ListenPort != 8443 {
		t.Fatalf("unexpected nas site: %+v", nas)
	}
	if !nas.ProbeBlock || !nas.SNIFallback || nas.LimitMode != "relaxed" {
		t.Errorf("expected public defaults (ProbeBlock=true, SNIFallback=true, LimitMode=relaxed), got %+v", nas)
	}
	if nas.LimitRate != 20 || nas.LimitBurst != 60 || nas.LimitConn != 30 || nas.MaxBodySize != "64m" || nas.ReadTimeout != 120 || !nas.SecurityHeaders || nas.XFrameOptions != "SAMEORIGIN" {
		t.Errorf("unexpected site defaults: %+v", nas)
	}

	anon := cfg.Sites[1]
	if !strings.HasPrefix(anon.ID, "site_") {
		t.Errorf("expected synthetic site_<index> ID for anonymous site, got %q", anon.ID)
	}
	if anon.ProbeBlock || anon.SNIFallback || anon.LimitMode != "off" {
		t.Errorf("expected lan_only defaults (ProbeBlock=false, SNIFallback=false, LimitMode=off), got %+v", anon)
	}

	lanOverride := cfg.Sites[2]
	if !lanOverride.ProbeBlock || lanOverride.SNIFallback || lanOverride.LimitMode != "off" {
		t.Errorf("expected explicit probe_block=1 preserved under lan_only, got %+v", lanOverride)
	}

	admin := cfg.Sites[3]
	if admin.AccessScope != "allowlist_only" || !admin.ProbeBlock || !admin.SNIFallback || admin.LimitMode != "relaxed" {
		t.Errorf("expected allowlist_only defaults, got %+v", admin)
	}

	wantPorts := []string{"8443", "9443"}
	if got := cfg.AutoExemptTCPPorts(); !reflect.DeepEqual(got, wantPorts) {
		t.Errorf("expected AutoExemptTCPPorts=%v, got %v", wantPorts, got)
	}
}

func TestParseUCILinkageCustom(t *testing.T) {
	raw := `
config guardlab 'main'
	option enabled '1'

config linkage 'linkage'
	option enabled '1'
	option probe_enabled '1'
	option probe_threshold '5'
	option probe_window '120'
	option probe_ban_timeout '7200'
	list extra_probe_paths '/secret'
	option burst_enabled '1'
	list burst_statuses '401'
	list burst_statuses '404'
	list burst_statuses '500'
	list burst_statuses '429'
	option burst_threshold '50'
	option burst_window '300'
	option burst_ban_timeout '86400'
`
	cfg, err := ParseUCI(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseUCI failed: %v", err)
	}
	l := cfg.Linkage
	if l.ProbeThreshold != 5 || l.ProbeWindow != 120 || l.ProbeBanSec != 7200 {
		t.Errorf("unexpected probe config: %+v", l)
	}
	if !reflect.DeepEqual(l.ExtraProbePaths, []string{"/secret"}) {
		t.Errorf("unexpected ExtraProbePaths: %v", l.ExtraProbePaths)
	}
	if !reflect.DeepEqual(l.BurstStatuses, []int{401, 404, 429}) {
		t.Errorf("expected BurstStatuses [401 404 429] with 500 ignored, got %v", l.BurstStatuses)
	}
	if l.BurstThreshold != 50 || l.BurstWindow != 300 || l.BurstBanSec != 86400 {
		t.Errorf("unexpected burst config: %+v", l)
	}

	rawOutOfRange := `
config guardlab 'main'
	option enabled '1'

config linkage 'linkage'
	option probe_threshold '21'
	option probe_window '9'
	option probe_ban_timeout '59'
	option burst_threshold '4'
	option burst_window '601'
	option burst_ban_timeout '604801'

config site 'bad_nums'
	option listen_port '70000'
	option read_timeout '5'
	option limit_rate '1001'
	option limit_burst '5001'
	option limit_conn '0'
`
	cfg2, err := ParseUCI(strings.NewReader(rawOutOfRange))
	if err != nil {
		t.Fatalf("ParseUCI failed: %v", err)
	}
	l2 := cfg2.Linkage
	if l2.ProbeThreshold != 2 || l2.ProbeWindow != 60 || l2.ProbeBanSec != 3600 {
		t.Errorf("expected out-of-range probe values to fall back to defaults, got %+v", l2)
	}
	if l2.BurstThreshold != 20 || l2.BurstWindow != 60 || l2.BurstBanSec != 3600 {
		t.Errorf("expected out-of-range burst values to fall back to defaults, got %+v", l2)
	}
	if len(cfg2.Sites) != 1 {
		t.Fatalf("expected 1 site, got %d", len(cfg2.Sites))
	}
	s2 := cfg2.Sites[0]
	if s2.ListenPort != 8443 || s2.ReadTimeout != 120 || s2.LimitRate != 20 || s2.LimitBurst != 60 || s2.LimitConn != 30 {
		t.Errorf("expected out-of-range site numbers to fall back to defaults, got %+v", s2)
	}

	rawOnlyInvalidStatuses := `
config guardlab 'main'
	option enabled '1'

config linkage 'linkage'
	option enabled '0'
	option probe_enabled '0'
	option burst_enabled '0'
	list burst_statuses '500'
	list burst_statuses 'abc'
`
	cfg3, err := ParseUCI(strings.NewReader(rawOnlyInvalidStatuses))
	if err != nil {
		t.Fatalf("ParseUCI failed: %v", err)
	}
	if cfg3.Linkage.Enabled || cfg3.Linkage.ProbeEnabled || cfg3.Linkage.BurstEnabled {
		t.Errorf("expected linkage bool flags false, got %+v", cfg3.Linkage)
	}
	if !reflect.DeepEqual(cfg3.Linkage.BurstStatuses, []int{401, 403, 429, 444}) {
		t.Errorf("expected default BurstStatuses when all provided statuses are invalid, got %v", cfg3.Linkage.BurstStatuses)
	}
}

func TestParseNginxUCI(t *testing.T) {
	t.Run("http_only_lan", func(t *testing.T) {
		raw := `
config main 'global'
	option uci_enable 'true'

config server '_lan'
	list listen '192.168.18.1:80 default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
`
		e, err := ParseNginxUCI(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		if e.ListenIP != "192.168.18.1" || !e.HTTPEnabled || e.HTTPPort != 80 || e.HTTPSEnabled || e.RedirectHTTPS || !e.LanOnly || e.IPv6 {
			t.Fatalf("unexpected LuciEntryConfig: %+v", e)
		}
		if err := ValidateLuciEntry(e); err != nil {
			t.Errorf("expected valid LuciEntryConfig, got %v", err)
		}
	})

	t.Run("https_ipv6_redirect2ssl", func(t *testing.T) {
		raw := `
config server '_lan'
	list listen '443 ssl default_server'
	list listen '[::]:443 ssl default_server'
	option server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
	option ssl_certificate '/etc/ssl/acme/router.crt'
	option ssl_certificate_key '/etc/ssl/acme/router.key'

config server '_redirect2ssl'
	list listen '80'
	list listen '[::]:80'
	option server_name '_redirect2ssl'
	option return '302 https://$host$request_uri'
`
		e, err := ParseNginxUCI(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		if e.ListenIP != "" || !e.IPv6 || !e.HTTPEnabled || e.HTTPPort != 80 || !e.HTTPSEnabled || e.HTTPSPort != 443 || !e.RedirectHTTPS || !e.LanOnly {
			t.Fatalf("unexpected LuciEntryConfig: %+v", e)
		}
		if e.CertPath != "/etc/ssl/acme/router.crt" || e.KeyPath != "/etc/ssl/acme/router.key" {
			t.Errorf("unexpected cert/key paths: %q / %q", e.CertPath, e.KeyPath)
		}
		if err := ValidateLuciEntry(e); err != nil {
			t.Errorf("expected valid LuciEntryConfig, got %v", err)
		}
	})

	t.Run("dual_no_redirect_public_and_load_file", func(t *testing.T) {
		raw := `
config server '_lan'
	list listen '192.168.18.1:8080 default_server'
	list listen '192.168.18.1:8443 ssl default_server'
	option server_name '_lan'
	list include 'conf.d/*.locations'
	option ssl_certificate '/etc/ssl/acme/lan.crt'
	option ssl_certificate_key '/etc/ssl/acme/lan.key'
`
		p := filepath.Join(t.TempDir(), "nginx")
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatalf("write temp nginx config: %v", err)
		}
		e, err := LoadNginxFile(p)
		if err != nil {
			t.Fatalf("LoadNginxFile failed: %v", err)
		}
		if e.ListenIP != "192.168.18.1" || !e.HTTPEnabled || e.HTTPPort != 8080 || !e.HTTPSEnabled || e.HTTPSPort != 8443 || e.RedirectHTTPS || e.LanOnly || e.IPv6 {
			t.Fatalf("unexpected LuciEntryConfig: %+v", e)
		}
		if err := ValidateLuciEntry(e); err != nil {
			t.Errorf("expected valid LuciEntryConfig, got %v", err)
		}
	})

	t.Run("missing_lan_section", func(t *testing.T) {
		if _, err := ParseNginxUCI(strings.NewReader("config main 'global'\n")); err == nil {
			t.Errorf("expected error when _lan section is missing")
		}
	})

	t.Run("validate_errors", func(t *testing.T) {
		cases := []struct {
			name string
			e    LuciEntryConfig
		}{
			{"both_disabled", LuciEntryConfig{HTTPPort: 80, HTTPSPort: 443}},
			{"invalid_http_port_zero", LuciEntryConfig{HTTPEnabled: true, HTTPPort: 0}},
			{"invalid_http_port_high", LuciEntryConfig{HTTPEnabled: true, HTTPPort: 65536}},
			{"invalid_https_port_zero", LuciEntryConfig{HTTPSEnabled: true, HTTPSPort: 0}},
			{"same_http_https_port", LuciEntryConfig{HTTPEnabled: true, HTTPPort: 8443, HTTPSEnabled: true, HTTPSPort: 8443}},
			{"redirect_without_https", LuciEntryConfig{HTTPEnabled: true, HTTPPort: 80, RedirectHTTPS: true}},
			{"redirect_without_http", LuciEntryConfig{HTTPSEnabled: true, HTTPSPort: 443, RedirectHTTPS: true}},
			{"invalid_listen_ip", LuciEntryConfig{ListenIP: "not-an-ip", HTTPEnabled: true, HTTPPort: 80}},
		}
		for _, tc := range cases {
			if err := ValidateLuciEntry(tc.e); err == nil {
				t.Errorf("%s: expected validation error, got nil", tc.name)
			}
		}
	})
}

func TestParseNginxUCISpecificIPv6RoundTrip(t *testing.T) {
	t.Run("specific_ipv6_http", func(t *testing.T) {
		raw := `
config server '_lan'
	list listen '[fd00::1]:80 default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
`
		e, err := ParseNginxUCI(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		if e.ListenIP != "fd00::1" || e.IPv6 || !e.HTTPEnabled || e.HTTPPort != 80 || e.HTTPSEnabled || !e.LanOnly {
			t.Fatalf("unexpected LuciEntryConfig: %+v", e)
		}
		if err := ValidateLuciEntry(e); err != nil {
			t.Errorf("expected valid LuciEntryConfig, got %v", err)
		}
	})

	t.Run("specific_ipv6_https_and_redirect_canonicalized", func(t *testing.T) {
		raw := `
config server '_lan'
	list listen '[FD00:0000::1]:8443 ssl default_server'
	list server_name '_lan'
	list include 'conf.d/*.locations'
	option ssl_certificate '/etc/ssl/acme/router.crt'
	option ssl_certificate_key '/etc/ssl/acme/router.key'

config server '_redirect2ssl'
	list listen '[fd00::1]:8080'
	option server_name '_redirect2ssl'
	option return '302 https://$host:8443$request_uri'
`
		e, err := ParseNginxUCI(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		if e.ListenIP != "fd00::1" || e.IPv6 || !e.HTTPEnabled || e.HTTPPort != 8080 || !e.HTTPSEnabled || e.HTTPSPort != 8443 || !e.RedirectHTTPS || e.LanOnly {
			t.Fatalf("unexpected LuciEntryConfig: %+v", e)
		}
	})

	t.Run("wildcard_ipv6_https", func(t *testing.T) {
		raw := `
config server '_lan'
	list listen '[::]:443 ssl default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
	option ssl_certificate '/etc/ssl/acme/router.crt'
	option ssl_certificate_key '/etc/ssl/acme/router.key'
`
		e, err := ParseNginxUCI(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		if e.ListenIP != "" || !e.IPv6 || e.HTTPEnabled || !e.HTTPSEnabled || e.HTTPSPort != 443 || !e.LanOnly {
			t.Fatalf("unexpected LuciEntryConfig: %+v", e)
		}
	})

	t.Run("unspecified_ipv6_expanded_and_invalid_bracketed", func(t *testing.T) {
		ip, port, isIPv6, isSSL, ok := parseNginxListen("[0:0:0:0:0:0:0:0]:80 default_server")
		if !ok || ip != "" || port != 80 || !isIPv6 || isSSL {
			t.Errorf("expanded unspecified IPv6 got (%q, %d, %v, %v, %v)", ip, port, isIPv6, isSSL, ok)
		}
		ip, port, isIPv6, isSSL, ok = parseNginxListen("[]:80")
		if !ok || ip != "" || port != 80 || !isIPv6 || isSSL {
			t.Errorf("empty bracket IPv6 got (%q, %d, %v, %v, %v)", ip, port, isIPv6, isSSL, ok)
		}
		for _, bad := range []string{"[not-ip]:80", "[fe80::1%eth0]:80", "[192.168.1.1]:80"} {
			if _, _, _, _, ok := parseNginxListen(bad); ok {
				t.Errorf("expected parseNginxListen(%q) to reject invalid host", bad)
			}
		}
	})

	t.Run("specific_ipv6_default_port", func(t *testing.T) {
		ip, port, isIPv6, isSSL, ok := parseNginxListen("[fd00::1] ssl")
		if !ok || ip != "fd00::1" || port != 443 || isIPv6 || !isSSL {
			t.Errorf("specific IPv6 default port got (%q, %d, %v, %v, %v)", ip, port, isIPv6, isSSL, ok)
		}
	})
}
