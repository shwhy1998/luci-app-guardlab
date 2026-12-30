package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func assertConfigError(t *testing.T, err error, wantCode, wantSection, wantField string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected ConfigError(%s), got nil", wantCode)
	}
	var ce *ConfigError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *ConfigError, got %T: %v", err, err)
	}
	if ce.Code != wantCode {
		t.Errorf("ConfigError.Code = %q, want %q (err=%v)", ce.Code, wantCode, err)
	}
	if wantSection != "" && ce.Section != wantSection {
		t.Errorf("ConfigError.Section = %q, want %q (err=%v)", ce.Section, wantSection, err)
	}
	if wantField != "" && ce.Field != wantField {
		t.Errorf("ConfigError.Field = %q, want %q (err=%v)", ce.Field, wantField, err)
	}
}

func TestDefaultAndRootfsConfig(t *testing.T) {
	def := Default()
	if def.Enabled {
		t.Errorf("expected Default().Enabled=false")
	}
	if !reflect.DeepEqual(def.Feeds, []string{"littlejake_all", "spamhaus_dropv6"}) {
		t.Errorf("unexpected Default().Feeds: %v", def.Feeds)
	}
	if def.GeoIPMode != "off" || len(def.GeoIPCountries) != 0 {
		t.Errorf("expected GeoIP off with empty countries, got mode=%q countries=%v", def.GeoIPMode, def.GeoIPCountries)
	}
	if !def.AntiScanEnabled || def.AntiScanThreshold != 15 || def.AntiScanWindow != 10 || def.AntiScanBanSec != 3600 {
		t.Errorf("unexpected Default() antiscan: %+v", def)
	}
	if !def.LogEnabled || def.LogRate != "5/minute" || !def.AutoUpdate || def.UpdateHour != 4 || !def.AutoExemptNginx {
		t.Errorf("unexpected Default() misc: %+v", def)
	}
	if def.Linkage.Mode != "active" || !def.Linkage.ProbeEnabled || !def.Linkage.BurstEnabled {
		t.Errorf("unexpected Default().Linkage: %+v", def.Linkage)
	}

	rootfsPath := filepath.Join("..", "..", "..", "rootfs", "etc", "config", "guardlab")
	cfg, err := LoadFile(rootfsPath)
	if err != nil {
		t.Fatalf("LoadFile(%s) failed: %v", rootfsPath, err)
	}
	if cfg.Enabled {
		t.Errorf("expected rootfs guardlab enabled=false")
	}
	if !cfg.AutoExemptNginx || cfg.GeoIPMode != "off" || len(cfg.GeoIPCountries) != 0 {
		t.Errorf("unexpected rootfs main config: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.Feeds, []string{"littlejake_all", "spamhaus_dropv6"}) {
		t.Errorf("unexpected rootfs feeds: %v", cfg.Feeds)
	}
	if len(cfg.ExemptPorts) != 0 || len(cfg.Sites) != 0 {
		t.Errorf("expected zero exempt_ports and zero sites in rootfs config, got ports=%v sites=%d", cfg.ExemptPorts, len(cfg.Sites))
	}
	if cfg.Linkage.Mode != "active" || !cfg.Linkage.ProbeEnabled || cfg.Linkage.ProbeThreshold != 2 ||
		cfg.Linkage.ProbeWindow != 60 || cfg.Linkage.ProbeBanSec != 3600 ||
		!cfg.Linkage.BurstEnabled || !reflect.DeepEqual(cfg.Linkage.BurstStatuses, []int{401, 403, 429, 444}) ||
		cfg.Linkage.BurstThreshold != 20 || cfg.Linkage.BurstWindow != 60 || cfg.Linkage.BurstBanSec != 3600 {
		t.Errorf("unexpected rootfs linkage config: %+v", cfg.Linkage)
	}
}

func TestDefaultSiteScopeDefaultsAndSpec(t *testing.T) {
	s := DefaultSite("web_app")
	if s.ID != "web_app" || s.Enabled || s.ListenPort != 0 || s.AccessScope != "lan_only" {
		t.Fatalf("unexpected DefaultSite core fields: %+v", s)
	}
	if !s.TLS || !s.ForceHTTPS || !s.WebSocket || s.HSTS || s.MaxBodySize != "64m" || s.ReadTimeout != 120 ||
		!s.SecurityHeaders || s.XFrameOptions != "SAMEORIGIN" || s.UpstreamInsecure ||
		s.LimitRate != 20 || s.LimitBurst != 60 || s.LimitConn != 30 {
		t.Errorf("unexpected DefaultSite transport/security fields: %+v", s)
	}
	if s.SNIFallback || s.ProbeBlock || s.LimitMode != "off" || s.LinkageMode != "off" {
		t.Errorf("expected lan_only scope defaults on DefaultSite, got %+v", s)
	}

	sni, probe, limit, linkage := SiteScopeDefaults("lan_only")
	if sni || probe || limit != "off" || linkage != "off" {
		t.Errorf("SiteScopeDefaults(lan_only) = (%v, %v, %q, %q)", sni, probe, limit, linkage)
	}
	for _, sc := range []string{"allowlist_only", "public"} {
		sni, probe, limit, linkage = SiteScopeDefaults(sc)
		if !sni || !probe || limit != "relaxed" || linkage != "inherit" {
			t.Errorf("SiteScopeDefaults(%s) = (%v, %v, %q, %q)", sc, sni, probe, limit, linkage)
		}
	}

	spec := SiteDefaultsSpec()
	if spec["enabled"] != false || spec["access_scope"] != "lan_only" || spec["listen_port"] != 0 {
		t.Errorf("unexpected top-level SiteDefaultsSpec: %+v", spec)
	}
	if spec["tls"] != true || spec["force_https"] != true || spec["websocket"] != true || spec["hsts"] != false ||
		spec["max_body_size"] != "64m" || spec["read_timeout"] != 120 ||
		spec["security_headers"] != true || spec["x_frame_options"] != "SAMEORIGIN" ||
		spec["upstream_insecure"] != false {
		t.Errorf("unexpected transport/security SiteDefaultsSpec: %+v", spec)
	}
	scopes, ok := spec["scopes"].(map[string]any)
	if !ok || len(scopes) != 3 {
		t.Fatalf("expected 3 scope entries in SiteDefaultsSpec, got %T %+v", spec["scopes"], spec["scopes"])
	}
	lanSpec := scopes["lan_only"].(map[string]any)
	if lanSpec["sni_fallback"] != false || lanSpec["probe_block"] != false ||
		lanSpec["limit_mode"] != "off" || lanSpec["linkage_mode"] != "off" {
		t.Errorf("unexpected lan_only spec: %+v", lanSpec)
	}
	pubSpec := scopes["public"].(map[string]any)
	if pubSpec["sni_fallback"] != true || pubSpec["probe_block"] != true ||
		pubSpec["limit_mode"] != "relaxed" || pubSpec["linkage_mode"] != "inherit" {
		t.Errorf("unexpected public spec: %+v", pubSpec)
	}
}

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
	list allowlist '198.51.100.1'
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

func TestParseUCIMissingMainAndUnexpectedSections(t *testing.T) {
	if _, err := ParseUCI(strings.NewReader("")); err == nil {
		t.Fatalf("expected error for empty config")
	} else {
		assertConfigError(t, err, ErrMissingMain, "main", "")
	}

	for _, raw := range []string{
		"config guardlab 'other'\n",
		"config other 'main'\n",
		"config guardlab 'main'\nconfig linkage 'custom'\n",
		"config guardlab 'main'\nconfig legacy_section 'foo'\n",
	} {
		_, err := ParseUCI(strings.NewReader(raw))
		assertConfigError(t, err, ErrUnsupportedLegacyConfig, "", "")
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

func TestParseUCIGeoRequiredFields(t *testing.T) {
	const main = "config guardlab 'main'\n"
	for _, tc := range []struct{ body, section, field string }{
		{"option geoip_mode 'allow'\n", "main", "geoip_countries"},
		{"option geoip_mode 'block'\nconfig geo_rule 'web'\nlist ports 'tcp/443'\nlist countries 'US'\n", "main", "geoip_countries"},
		{"config geo_rule 'vpn'\nlist countries 'CN'\n", "vpn", "ports"},
		{"config geo_rule 'web'\noption enabled '1'\noption mode 'block'\nlist ports 'tcp/443'\nconfig site 'app'\n", "web", "countries"},
	} {
		_, err := ParseUCI(strings.NewReader(main + tc.body))
		assertConfigError(t, err, ErrMissingRequired, tc.section, tc.field)
	}
}

func TestParseUCIGeoRuleCountries(t *testing.T) {
	const body = `
	list geoip_countries 'us'
	list geoip_countries 'US'
	list geoip_countries 'jp'
config geo_rule 'vpn'
	option enabled '1'
	list ports 'UDP/500'
	list countries 'cn'
	list countries 'CN'
	list countries 'jP'
config geo_rule 'web'
	option mode 'block'
	list ports 'tcp/443'
	list countries 'JP'
	list countries 'hk'
config geo_rule 'unused'
	list countries 'DE'
	option enabled '0'
config geo_rule 'draft'
	option enabled '0'
`
	for _, mode := range []string{"off", "allow", "block"} {
		cfg, err := ParseUCI(strings.NewReader("config guardlab 'main'\noption geoip_mode '" + mode + "'\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.GeoRules) != 4 || !cfg.GeoRules[0].Enabled || cfg.GeoRules[0].Mode != "allow" ||
			!reflect.DeepEqual(cfg.GeoRules[0].Ports, []string{"udp/500"}) || cfg.GeoRules[3].Enabled {
			t.Fatalf("unexpected rules: %+v", cfg.GeoRules)
		}
		if !reflect.DeepEqual(cfg.GeoIPCountries, []string{"US", "JP"}) ||
			!reflect.DeepEqual(cfg.GeoRules[0].Countries, []string{"CN", "JP"}) ||
			!reflect.DeepEqual(cfg.GeoRules[1].Countries, []string{"JP", "HK"}) {
			t.Fatalf("unexpected country lists: %v %+v", cfg.GeoIPCountries, cfg.GeoRules)
		}
		want := []string{"US", "JP", "CN", "HK"}
		if mode == "off" {
			want = []string{"CN", "JP", "HK"}
		}
		if got := cfg.AllGeoCountries(); !reflect.DeepEqual(got, want) {
			t.Errorf("mode=%s: AllGeoCountries()=%v, want %v", mode, got, want)
		}
	}
}

func TestParseUCICustomFeedURLs(t *testing.T) {
	const main = "config guardlab 'main'\n"
	for _, raw := range []string{
		"https://user:pass@feeds.example.test:8443/block?token=abc%2B123&mode=1#fragment",
		"http://[2001:db8::1]:8080/list",
	} {
		cfg, err := ParseUCI(strings.NewReader(main + "list custom_feeds '" + raw + "'\n"))
		if err != nil || !reflect.DeepEqual(cfg.CustomFeeds, []string{raw}) {
			t.Errorf("valid feed URL not preserved, err=%v", err)
		}
	}
	const suffix = "://User:PaSs@Feeds.example.test:8443/Path%2fCase?Sig=Ab%2BC%2b&key=VALUE#Frag"
	for _, scheme := range []string{"HTTP", "HTTPS", "hTtPs"} {
		cfg, err := ParseUCI(strings.NewReader(main + "list custom_feeds '" + scheme + suffix + "'\n"))
		if err != nil || !reflect.DeepEqual(cfg.CustomFeeds, []string{strings.ToLower(scheme) + suffix}) {
			t.Errorf("expected only the %s scheme to be lowercased, err=%v", scheme, err)
		}
	}
	for _, raw := range []string{
		"", "file:///tmp/secret", "ftp://private:secret@feeds.example.test/?token=secret",
		"//feeds.example.test", "https:///secret", "https://:8443/secret", "http:secret",
		"https://feeds.example.test:0", "https://feeds.example.test:65536",
		"https://private:secret@feeds.example.test:bad/secret?token=secret",
		"https://feeds.example.test/a b", "https://feeds.example.test/%zz", "https://feeds.example.test/?token=secret%zz",
	} {
		_, err := ParseUCI(strings.NewReader(main + "list custom_feeds '" + raw + "'\n"))
		assertConfigError(t, err, ErrInvalidValue, "main", "custom_feeds")
		for _, sensitive := range []string{"secret", "private", "feeds.example.test", "token=", "://", "%zz"} {
			if strings.Contains(err.Error(), sensitive) {
				t.Fatal("custom feed validation leaked part of a URL")
			}
		}
	}
}

func TestParseUCIForceHTTPS(t *testing.T) {
	cfg, err := ParseUCI(strings.NewReader("config guardlab 'main'\nconfig site 'default'\nconfig site 'plain'\noption force_https '0'\n"))
	if err != nil || len(cfg.Sites) != 2 || !cfg.Sites[0].ForceHTTPS || cfg.Sites[1].ForceHTTPS {
		t.Fatalf("expected force_https on by default and explicitly disabled, err=%v", err)
	}
}

func TestParseUCISitesScopeInheritanceAndExplicitOverrides(t *testing.T) {
	raw := `
config guardlab 'main'
	option enabled '1'

config site 'nas'
	option name 'FNOS'
	option enabled '1'
	list domains 'nas.example.test'
	option listen_port '8443'
	option upstream 'http://198.51.100.3:5666'
	option access_scope 'public'

config site 'lan_default'
	option name 'LAN Only App'
	option enabled '1'
	list domains 'lan.example.test'
	option listen_port '9000'
	option upstream 'http://198.51.100.3:9000'
	option access_scope 'lan_only'

config site 'lan_override'
	option probe_block '1'
	option linkage_mode 'monitor'
	option access_scope 'lan_only'
	option listen_port '9001'

config site 'admin'
	option enabled '1'
	option access_scope 'allowlist_only'
	list allow_cidrs '203.0.113.10/32'
	option listen_port '9443'
	option sni_fallback '0'
	option limit_mode 'strict'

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
	if !nas.ProbeBlock || !nas.SNIFallback || nas.LimitMode != "relaxed" || nas.LinkageMode != "inherit" {
		t.Errorf("expected public scope defaults, got %+v", nas)
	}
	if nas.ExplicitProbeBlock || nas.ExplicitSNIFallback || nas.ExplicitLimitMode || nas.ExplicitLinkageMode {
		t.Errorf("expected Explicit* flags false when not explicitly configured, got %+v", nas)
	}

	lanDef := cfg.Sites[1]
	if lanDef.ProbeBlock || lanDef.SNIFallback || lanDef.LimitMode != "off" || lanDef.LinkageMode != "off" {
		t.Errorf("expected lan_only scope defaults, got %+v", lanDef)
	}

	lanOverride := cfg.Sites[2]
	if !lanOverride.ProbeBlock || !lanOverride.ExplicitProbeBlock {
		t.Errorf("expected explicit probe_block=1 preserved under lan_only, got %+v", lanOverride)
	}
	if lanOverride.LinkageMode != "monitor" || !lanOverride.ExplicitLinkageMode {
		t.Errorf("expected explicit linkage_mode=monitor preserved under lan_only, got %+v", lanOverride)
	}
	if lanOverride.SNIFallback || lanOverride.ExplicitSNIFallback || lanOverride.LimitMode != "off" || lanOverride.ExplicitLimitMode {
		t.Errorf("expected non-explicit fields to inherit lan_only defaults, got %+v", lanOverride)
	}

	admin := cfg.Sites[3]
	if admin.AccessScope != "allowlist_only" || admin.SNIFallback || !admin.ExplicitSNIFallback ||
		!admin.ProbeBlock || admin.ExplicitProbeBlock ||
		admin.LimitMode != "strict" || !admin.ExplicitLimitMode ||
		admin.LinkageMode != "inherit" || admin.ExplicitLinkageMode {
		t.Errorf("unexpected allowlist_only override result: %+v", admin)
	}

	wantPorts := []string{"8443", "9443"}
	if got := cfg.AutoExemptTCPPorts(); !reflect.DeepEqual(got, wantPorts) {
		t.Errorf("expected AutoExemptTCPPorts=%v, got %v", wantPorts, got)
	}
}

func TestParseUCILinkageV2(t *testing.T) {
	raw := `
config guardlab 'main'
	option enabled '1'

config linkage 'linkage'
	option mode 'monitor'
	option probe_enabled '1'
	option probe_threshold '5'
	option probe_window '120'
	option probe_ban_timeout '7200'
	list extra_probe_paths '/secret'
	option burst_enabled '0'
	list burst_statuses '401'
	list burst_statuses '404'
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
	if l.Mode != "monitor" || !l.ProbeEnabled || l.BurstEnabled {
		t.Errorf("unexpected linkage flags: %+v", l)
	}
	if l.ProbeThreshold != 5 || l.ProbeWindow != 120 || l.ProbeBanSec != 7200 {
		t.Errorf("unexpected probe config: %+v", l)
	}
	if !reflect.DeepEqual(l.ExtraProbePaths, []string{"/secret"}) {
		t.Errorf("unexpected ExtraProbePaths: %v", l.ExtraProbePaths)
	}
	if !reflect.DeepEqual(l.BurstStatuses, []int{401, 404, 429}) {
		t.Errorf("unexpected BurstStatuses: %v", l.BurstStatuses)
	}
	if l.BurstThreshold != 50 || l.BurstWindow != 300 || l.BurstBanSec != 86400 {
		t.Errorf("unexpected burst config: %+v", l)
	}
}

func TestParseUCIStrictRejections(t *testing.T) {
	t.Run("legacy_linkage_enabled", func(t *testing.T) {
		raw := "config guardlab 'main'\nconfig linkage 'linkage'\n\toption enabled '1'\n"
		_, err := ParseUCI(strings.NewReader(raw))
		assertConfigError(t, err, ErrUnsupportedLegacyConfig, "linkage", "enabled")
	})

	t.Run("anonymous_site", func(t *testing.T) {
		raw := "config guardlab 'main'\nconfig site\n\toption name 'anon'\n"
		_, err := ParseUCI(strings.NewReader(raw))
		assertConfigError(t, err, ErrAnonymousSite, "site", "")
	})

	t.Run("invalid_site_id", func(t *testing.T) {
		for _, id := range []string{"bad-id", "bad.id", "123456789012345678901234567890123"} {
			raw := "config guardlab 'main'\nconfig site '" + id + "'\n"
			_, err := ParseUCI(strings.NewReader(raw))
			assertConfigError(t, err, ErrInvalidSiteID, id, "id")
		}
	})

	t.Run("duplicate_site_id", func(t *testing.T) {
		raw := "config guardlab 'main'\nconfig site 'app1'\nconfig site 'app1'\n"
		_, err := ParseUCI(strings.NewReader(raw))
		assertConfigError(t, err, ErrInvalidSiteID, "app1", "id")
	})

	t.Run("unknown_options", func(t *testing.T) {
		cases := []struct {
			raw, sec, field string
		}{
			{"config guardlab 'main'\n\toption foo '1'\n", "main", "foo"},
			{"config guardlab 'main'\n\tlist foo '1'\n", "main", "foo"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\toption foo '1'\n", "linkage", "foo"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\tlist foo '1'\n", "linkage", "foo"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption foo '1'\n", "s1", "foo"},
			{"config guardlab 'main'\nconfig site 's1'\n\tlist foo '1'\n", "s1", "foo"},
		}
		for _, tc := range cases {
			_, err := ParseUCI(strings.NewReader(tc.raw))
			assertConfigError(t, err, ErrUnknownOption, tc.sec, tc.field)
		}
	})

	t.Run("out_of_range_ints", func(t *testing.T) {
		cases := []struct {
			raw, sec, field string
		}{
			{"config guardlab 'main'\n\toption antiscan_threshold '2'\n", "main", "antiscan_threshold"},
			{"config guardlab 'main'\n\toption antiscan_window '301'\n", "main", "antiscan_window"},
			{"config guardlab 'main'\n\toption antiscan_ban_timeout '59'\n", "main", "antiscan_ban_timeout"},
			{"config guardlab 'main'\n\toption update_hour '24'\n", "main", "update_hour"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\toption probe_threshold '21'\n", "linkage", "probe_threshold"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\toption probe_window '9'\n", "linkage", "probe_window"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\toption probe_ban_timeout '604801'\n", "linkage", "probe_ban_timeout"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\toption burst_threshold '4'\n", "linkage", "burst_threshold"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\toption burst_window '601'\n", "linkage", "burst_window"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\toption burst_ban_timeout '59'\n", "linkage", "burst_ban_timeout"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption listen_port '70000'\n", "s1", "listen_port"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption read_timeout '5'\n", "s1", "read_timeout"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption limit_rate '1001'\n", "s1", "limit_rate"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption limit_burst '5001'\n", "s1", "limit_burst"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption limit_conn '0'\n", "s1", "limit_conn"},
		}
		for _, tc := range cases {
			_, err := ParseUCI(strings.NewReader(tc.raw))
			assertConfigError(t, err, ErrOutOfRange, tc.sec, tc.field)
		}
	})

	t.Run("invalid_enum_and_status_values", func(t *testing.T) {
		cases := []struct {
			raw, sec, field string
		}{
			{"config guardlab 'main'\n\toption geoip_mode 'country'\n", "main", "geoip_mode"},
			{"config guardlab 'main'\n\toption log_rate '5/day'\n", "main", "log_rate"},
			{"config guardlab 'main'\n\tlist feeds '../evil'\n", "main", "feeds"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\toption mode 'passive'\n", "linkage", "mode"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\tlist burst_statuses '500'\n", "linkage", "burst_statuses"},
			{"config guardlab 'main'\nconfig linkage 'linkage'\n\tlist burst_statuses ''\n", "linkage", "burst_statuses"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption access_scope 'private'\n", "s1", "access_scope"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption limit_mode 'turbo'\n", "s1", "limit_mode"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption linkage_mode 'active'\n", "s1", "linkage_mode"},
			{"config guardlab 'main'\nconfig site 's1'\n\toption x_frame_options 'ALLOW-FROM'\n", "s1", "x_frame_options"},
		}
		for _, tc := range cases {
			_, err := ParseUCI(strings.NewReader(tc.raw))
			assertConfigError(t, err, ErrInvalidValue, tc.sec, tc.field)
		}
	})

	t.Run("invalid_booleans", func(t *testing.T) {
		for _, bad := range []string{"yes", "no", "on", "off", "2", ""} {
			raw := "config guardlab 'main'\n\toption enabled '" + bad + "'\n"
			_, err := ParseUCI(strings.NewReader(raw))
			assertConfigError(t, err, ErrInvalidValue, "main", "enabled")
		}
	})

	t.Run("invalid_exempt_ports", func(t *testing.T) {
		for _, bad := range []string{"500", "tcpudp/500", "all/80", "icmp/80", "tcp/0", "tcp/70000", "udp/500-400", "tcp/+80", ""} {
			raw := "config guardlab 'main'\n\tlist exempt_ports '" + bad + "'\n"
			_, err := ParseUCI(strings.NewReader(raw))
			assertConfigError(t, err, ErrInvalidValue, "main", "exempt_ports")
		}
	})

	t.Run("invalid_geoip_countries_even_when_off", func(t *testing.T) {
		for _, mode := range []string{"off", "allow", "block"} {
			for _, cc := range []string{"USA", "a1", "ſg", "é", "x", "A-", ""} {
				raw := "config guardlab 'main'\n\toption geoip_mode '" + mode + "'\n\tlist geoip_countries '" + cc + "'\n"
				_, err := ParseUCI(strings.NewReader(raw))
				assertConfigError(t, err, ErrInvalidValue, "main", "geoip_countries")
			}
		}
	})
}

func TestParseNginxUCI(t *testing.T) {
	t.Run("http_only_lan", func(t *testing.T) {
		raw := `
config main 'global'
	option uci_enable 'true'

config server '_lan'
	list listen '198.51.100.1:80 default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
`
		e, err := ParseNginxUCI(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		if e.ListenIP != "198.51.100.1" || !e.HTTPEnabled || e.HTTPPort != 80 || e.HTTPSEnabled || e.RedirectHTTPS || !e.LanOnly || e.IPv6 {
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
	list listen '198.51.100.1:8080 default_server'
	list listen '198.51.100.1:8443 ssl default_server'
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
		if e.ListenIP != "198.51.100.1" || !e.HTTPEnabled || e.HTTPPort != 8080 || !e.HTTPSEnabled || e.HTTPSPort != 8443 || e.RedirectHTTPS || e.LanOnly || e.IPv6 {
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
	list listen '[2001:db8::1]:80 default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
`
		e, err := ParseNginxUCI(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		if e.ListenIP != "2001:db8::1" || e.IPv6 || !e.HTTPEnabled || e.HTTPPort != 80 || e.HTTPSEnabled || !e.LanOnly {
			t.Fatalf("unexpected LuciEntryConfig: %+v", e)
		}
		if err := ValidateLuciEntry(e); err != nil {
			t.Errorf("expected valid LuciEntryConfig, got %v", err)
		}
	})

	t.Run("specific_ipv6_https_and_redirect_canonicalized", func(t *testing.T) {
		raw := `
config server '_lan'
	list listen '[2001:0DB8::1]:8443 ssl default_server'
	list server_name '_lan'
	list include 'conf.d/*.locations'
	option ssl_certificate '/etc/ssl/acme/router.crt'
	option ssl_certificate_key '/etc/ssl/acme/router.key'

config server '_redirect2ssl'
	list listen '[2001:db8::1]:8080'
	option server_name '_redirect2ssl'
	option return '302 https://$host:8443$request_uri'
`
		e, err := ParseNginxUCI(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		if e.ListenIP != "2001:db8::1" || e.IPv6 || !e.HTTPEnabled || e.HTTPPort != 8080 || !e.HTTPSEnabled || e.HTTPSPort != 8443 || !e.RedirectHTTPS || e.LanOnly {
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
		for _, bad := range []string{"[not-ip]:80", "[fe80::1%eth0]:80", "[198.51.100.1]:80"} {
			if _, _, _, _, ok := parseNginxListen(bad); ok {
				t.Errorf("expected parseNginxListen(%q) to reject invalid host", bad)
			}
		}
	})

	t.Run("specific_ipv6_default_port", func(t *testing.T) {
		ip, port, isIPv6, isSSL, ok := parseNginxListen("[2001:db8::1] ssl")
		if !ok || ip != "2001:db8::1" || port != 443 || isIPv6 || !isSSL {
			t.Errorf("specific IPv6 default port got (%q, %d, %v, %v, %v)", ip, port, isIPv6, isSSL, ok)
		}
	})
}
