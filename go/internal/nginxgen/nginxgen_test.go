package nginxgen

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"guardlab/internal/config"
)

func validBaseConfig() config.Config {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.Linkage = config.DefaultLinkage()
	return cfg
}

func validBaseSite(id string) config.SiteConfig {
	s := config.DefaultSite(id)
	s.Enabled = true
	s.Domains = []string{"nas.example.test"}
	s.ListenPort = 8443
	s.TLS = true
	s.CertPath = "/etc/ssl/acme/example.test.fullchain.crt"
	s.KeyPath = "/etc/ssl/acme/example.test.key"
	s.Upstream = "http://198.51.100.3:5666"
	s.AccessScope = "public"
	s.SNIFallback = true
	s.ProbeBlock = true
	s.LimitMode = "relaxed"
	s.LinkageMode = "inherit"
	return s
}

func validBaseLuci() config.LuciEntryConfig {
	return config.LuciEntryConfig{
		ListenIP:    "192.0.2.1",
		HTTPEnabled: true,
		HTTPPort:    80,
		LanOnly:     true,
	}
}

func noopValidateCert(string, string) error { return nil }

func assertValidationCode(t *testing.T, err error, wantCode string) *ValidationError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected ValidationError(%s), got nil", wantCode)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError(%s), got %T: %v", wantCode, err, err)
	}
	if ve.Code != wantCode {
		t.Fatalf("expected ValidationError code %q, got %q (err=%v)", wantCode, ve.Code, err)
	}
	return ve
}

func extractServerBlocks(conf string) []string {
	var blocks []string
	search := conf
	for {
		idx := strings.Index(search, "\nserver {")
		if idx < 0 {
			break
		}
		start := idx + 1
		rest := search[start:]
		end := strings.Index(rest, "\n}\n")
		if end < 0 {
			blocks = append(blocks, rest)
			break
		}
		blocks = append(blocks, rest[:end+2])
		search = rest[end+2:]
	}
	return blocks
}

func extractHTTPScope(conf string) string {
	idx := strings.Index(conf, "\nserver {")
	if idx < 0 {
		return conf
	}
	return conf[:idx]
}

func TestValidateRejectsDirectiveInjectionAndReportsCodes(t *testing.T) {
	cases := []struct {
		name      string
		wantCode  string
		wantField string
		mutate    func(*config.Config, *config.SiteConfig, *string)
	}{
		{"site_id_hyphen", CodeInvalidSiteID, "id", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.ID = "bad-id"
		}},
		{"linkage_mode_legacy_empty", CodeInvalidLinkageMode, "linkage.mode", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.Mode = ""
		}},
		{"site_linkage_mode_invalid", CodeInvalidLinkageMode, "linkage_mode", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LinkageMode = "active"
		}},
		{"domain_semicolon_include", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.example.test; include /etc/shadow"}
		}},
		{"domain_newline", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.example.test\nb.example.test"}
		}},
		{"domain_open_brace", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.example.test{"}
		}},
		{"domain_close_brace", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.example.test}"}
		}},
		{"domain_quote", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{`a.example.test"b`}
		}},
		{"domain_space", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.example.test b.example.test"}
		}},
		{"domain_wildcard_tld", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"*.test"}
		}},
		{"domain_underscore_lan", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"_lan"}
		}},
		{"domain_single_label", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"localhost"}
		}},
		{"domain_empty", CodeInvalidDomain, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = nil
		}},
		{"domain_duplicate_in_site", CodeDomainConflict, "domains", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"Dup.Example.test", "dup.example.test"}
		}},
		{"upstream_quote", CodeInvalidUpstream, "upstream", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = `http://198.51.100.3:5666"`
		}},
		{"upstream_space", CodeInvalidUpstream, "upstream", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://198.51.100.3:5666 evil"
		}},
		{"upstream_semicolon", CodeInvalidUpstream, "upstream", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://198.51.100.3:5666;"
		}},
		{"upstream_non_http_scheme", CodeInvalidUpstream, "upstream", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "ftp://198.51.100.3:21"
		}},
		{"upstream_query", CodeInvalidUpstream, "upstream", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://198.51.100.3:5666/api?x=1"
		}},
		{"upstream_newline", CodeInvalidUpstream, "upstream", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://198.51.100.3:5666\n"
		}},
		{"upstream_bad_port", CodeInvalidUpstream, "upstream", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://198.51.100.3:99999"
		}},
		{"upstream_userinfo", CodeInvalidUpstream, "upstream", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://admin:pass@198.51.100.3:5666"
		}},
		{"extra_probe_missing_slash", CodeInvalidPath, "extra_probe_paths", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"secret"}
		}},
		{"extra_probe_regex_dot_star", CodeInvalidPath, "extra_probe_paths", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"/admin.*"}
		}},
		{"extra_probe_semicolon", CodeInvalidPath, "extra_probe_paths", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"/secret;"}
		}},
		{"extra_probe_root_only", CodeInvalidPath, "extra_probe_paths", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"/"}
		}},
		{"extra_probe_traversal", CodeInvalidPath, "extra_probe_paths", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"/a/../b"}
		}},
		{"max_body_size_semicolon", CodeInvalidBodySize, "max_body_size", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.MaxBodySize = "10mb;"
		}},
		{"max_body_size_mb", CodeInvalidBodySize, "max_body_size", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.MaxBodySize = "10mb"
		}},
		{"max_body_size_negative", CodeInvalidBodySize, "max_body_size", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.MaxBodySize = "-1m"
		}},
		{"max_body_size_space", CodeInvalidBodySize, "max_body_size", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.MaxBodySize = "10 m"
		}},
		{"cert_path_newline", CodeInvalidPath, "cert_path", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.CertPath = "/etc/ssl/acme/a.crt\n"
		}},
		{"cert_path_relative", CodeInvalidPath, "cert_path", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.CertPath = "acme/a.crt"
		}},
		{"cert_path_traversal", CodeInvalidPath, "cert_path", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.CertPath = "/etc/ssl/acme/../shadow"
		}},
		{"key_path_semicolon", CodeInvalidPath, "key_path", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.KeyPath = "/etc/ssl/acme/a.key;"
		}},
		{"cidr_injection", CodeInvalidCIDR, "allow_cidrs", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AllowCIDRs = []string{"203.0.113.4; deny all;"}
		}},
		{"cidr_newline", CodeInvalidCIDR, "deny_cidrs", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.DenyCIDRs = []string{"203.0.113.4\n"}
		}},
		{"cidr_invalid_prefix", CodeInvalidCIDR, "deny_cidrs", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.DenyCIDRs = []string{"203.0.113.4/99"}
		}},
		{"cidr_zone_id", CodeInvalidCIDR, "allow_cidrs", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AllowCIDRs = []string{"2001:db8::1%eth0"}
		}},
		{"listen_ip_invalid", CodeInvalidListenIP, "listen_ip", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.ListenIP = "not-an-ip"
		}},
		{"listen_ip_zone", CodeInvalidListenIP, "listen_ip", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.ListenIP = "2001:db8::1%eth0"
		}},
		{"listen_port_zero", CodeInvalidPort, "listen_port", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.ListenPort = 0
		}},
		{"limit_mode_invalid", CodeInvalidLimit, "limit_mode", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LimitMode = "turbo"
		}},
		{"limit_mode_empty", CodeInvalidLimit, "limit_mode", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LimitMode = ""
		}},
		{"custom_limit_rate_zero", CodeInvalidLimit, "limit_rate", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LimitMode = "custom"
			s.LimitRate = 0
		}},
		{"custom_limit_burst_zero", CodeInvalidLimit, "limit_burst", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LimitMode = "custom"
			s.LimitRate = 5
			s.LimitBurst = 0
		}},
		{"custom_limit_conn_zero", CodeInvalidLimit, "limit_conn", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LimitMode = "custom"
			s.LimitRate = 5
			s.LimitBurst = 10
			s.LimitConn = 0
		}},
		{"access_scope_invalid", CodeInvalidAccessScope, "access_scope", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AccessScope = "open"
		}},
		{"access_scope_empty", CodeInvalidAccessScope, "access_scope", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AccessScope = ""
		}},
		{"x_frame_options_invalid", CodeInvalidHeader, "x_frame_options", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.XFrameOptions = "ALLOWALL"
		}},
		{"x_frame_options_empty", CodeInvalidHeader, "x_frame_options", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.XFrameOptions = ""
		}},
		{"sock_path_injection", CodeInvalidPath, "sock_path", func(_ *config.Config, _ *config.SiteConfig, sock *string) {
			*sock = "/var/run/guardlab/nginx.sock;"
		}},
		{"sock_path_relative", CodeInvalidPath, "sock_path", func(_ *config.Config, _ *config.SiteConfig, sock *string) {
			*sock = "nginx.sock"
		}},
		{"read_timeout_low", CodeInvalidTimeout, "read_timeout", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.ReadTimeout = 5
		}},
		{"allowlist_only_empty", CodeMissingAllowlist, "allow_cidrs", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AccessScope = "allowlist_only"
			s.AllowCIDRs = nil
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig()
			s := validBaseSite("nas")
			sock := "/var/run/guardlab/nginx.sock"
			tc.mutate(&cfg, &s, &sock)
			cfg.Sites = []config.SiteConfig{s}
			_, err := ValidateAndRender(cfg, validBaseLuci(), sock, noopValidateCert)
			ve := assertValidationCode(t, err, tc.wantCode)
			if ve.Field != tc.wantField {
				t.Errorf("%s: expected field %q, got %q", tc.name, tc.wantField, ve.Field)
			}
		})
	}

	t.Run("default_cert_validator_uses_usable_pair_check", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.Sites = []config.SiteConfig{validBaseSite("nas")}
		_, err := ValidateAndRender(cfg, validBaseLuci(), "", nil)
		ve := assertValidationCode(t, err, CodeInvalidCert)
		if ve.SiteID != "nas" || ve.Field != "cert_path" {
			t.Errorf("unexpected ValidationError metadata: %+v", ve)
		}
	})

	t.Run("expired_cert_rejected_with_invalid_cert_code", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.Sites = []config.SiteConfig{validBaseSite("nas")}
		_, err := ValidateAndRender(cfg, validBaseLuci(), "", func(string, string) error {
			return errors.New("certificate is expired")
		})
		ve := assertValidationCode(t, err, CodeInvalidCert)
		if ve.SiteID != "nas" {
			t.Errorf("expected site_id=nas, got %q", ve.SiteID)
		}
	})
}

func TestPortIsolationAndSiteConflicts(t *testing.T) {
	luci := config.LuciEntryConfig{
		ListenIP:     "192.0.2.1",
		HTTPEnabled:  true,
		HTTPPort:     80,
		HTTPSEnabled: true,
		HTTPSPort:    443,
		CertPath:     "/etc/ssl/acme/lan.crt",
		KeyPath:      "/etc/ssl/acme/lan.key",
		LanOnly:      true,
	}

	t.Run("site_hits_luci_http_different_ip", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("s1")
		s.ListenIP = "203.0.113.1"
		s.ListenPort = 80
		s.TLS = false
		cfg.Sites = []config.SiteConfig{s}
		_, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		ve := assertValidationCode(t, err, CodePortConflictLuci)
		if ve.SiteID != "s1" || ve.Field != "listen_port" {
			t.Errorf("unexpected error metadata: %+v", ve)
		}
	})

	t.Run("site_hits_luci_https_different_ip", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("s1")
		s.ListenIP = ""
		s.ListenPort = 443
		cfg.Sites = []config.SiteConfig{s}
		_, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		assertValidationCode(t, err, CodePortConflictLuci)
	})

	t.Run("duplicate_ip_port_domain", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.ListenIP = "198.51.100.1"
		s1.Domains = []string{"Nas.Example.test"}
		s2 := validBaseSite("s2")
		s2.ListenIP = "198.51.100.1"
		s2.Domains = []string{"nas.example.test"}
		cfg.Sites = []config.SiteConfig{s1, s2}
		_, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		assertValidationCode(t, err, CodeDomainConflict)
	})

	t.Run("wildcard_overlaps_specific_ipv4", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.ListenIP = ""
		s2 := validBaseSite("s2")
		s2.ListenIP = "198.51.100.1"
		cfg.Sites = []config.SiteConfig{s1, s2}
		_, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		assertValidationCode(t, err, CodeDomainConflict)
	})

	t.Run("zero_ipv4_overlaps_specific_ipv4", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.ListenIP = "0.0.0.0"
		s2 := validBaseSite("s2")
		s2.ListenIP = "198.51.100.1"
		cfg.Sites = []config.SiteConfig{s1, s2}
		_, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		assertValidationCode(t, err, CodeDomainConflict)
	})

	t.Run("wildcard_ipv6_overlaps_specific_ipv6", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.ListenIP = ""
		s1.IPv6 = true
		s2 := validBaseSite("s2")
		s2.ListenIP = "2001:db8::1"
		cfg.Sites = []config.SiteConfig{s1, s2}
		_, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		assertValidationCode(t, err, CodeDomainConflict)
	})

	t.Run("tls_mismatch_same_port", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.test"}
		s1.TLS = true
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.test"}
		s2.TLS = false
		cfg.Sites = []config.SiteConfig{s1, s2}
		_, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		assertValidationCode(t, err, CodeTLSMismatch)
	})

	t.Run("shared_port_different_domains_single_fallback_and_groups", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.test"}
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.test"}
		s2.IPv6 = true
		disabled := validBaseSite("disabled")
		disabled.Enabled = false
		disabled.ListenPort = 80
		cfg.Sites = []config.SiteConfig{s1, s2, disabled}

		res, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.EnabledSites != 2 || res.TotalSites != 3 {
			t.Errorf("unexpected site counts: enabled=%d total=%d", res.EnabledSites, res.TotalSites)
		}
		wantGroups := []ListenerGroup{
			{Bind: "", Port: 8443, TLS: true, SNIFallback: true},
			{Bind: "::", Port: 8443, TLS: true, SNIFallback: true},
		}
		if !reflect.DeepEqual(res.ListenerGroups, wantGroups) {
			t.Errorf("unexpected listener groups: got %+v want %+v", res.ListenerGroups, wantGroups)
		}
		if !reflect.DeepEqual(res.AutoExemptPorts, []string{"8443"}) {
			t.Errorf("unexpected auto exempt ports: %+v", res.AutoExemptPorts)
		}
		if got := strings.Count(res.Conf, "default_server;"); got != 2 {
			t.Errorf("expected 2 default_server lines (IPv4+IPv6), got %d:\n%s", got, res.Conf)
		}
		if got := strings.Count(res.Conf, "listen 8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv4 fallback listen line, got %d", got)
		}
		if got := strings.Count(res.Conf, "listen [::]:8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv6 fallback listen line, got %d", got)
		}
		if got := strings.Count(res.Conf, "ssl_reject_handshake on;"); got != 2 {
			t.Errorf("expected 2 ssl_reject_handshake blocks, got %d", got)
		}
		if got := strings.Count(res.Conf, "error_page 400 497 = @gl_drop;"); got != 2 {
			t.Errorf("expected 2 TLS default_server 400/497 drop directives, got %d:\n%s", got, res.Conf)
		}
		if got := strings.Count(res.Conf, "location @gl_drop {\n        return 444;\n    }"); got != 2 {
			t.Errorf("expected 2 @gl_drop return 444 locations, got %d:\n%s", got, res.Conf)
		}
	})

	t.Run("shared_http_fallback_emits_site_id_and_probe_zero", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.test"}
		s1.ListenPort = 8080
		s1.TLS = false
		s1.SNIFallback = false
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.test"}
		s2.ListenPort = 8080
		s2.TLS = false
		s2.SNIFallback = true
		cfg.Sites = []config.SiteConfig{s1, s2}

		res, err := ValidateAndRender(cfg, luci, "/var/run/guardlab/nginx.sock", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		blocks := extractServerBlocks(res.Conf)
		if len(blocks) != 3 {
			t.Fatalf("expected 3 server blocks (1 fallback + 2 sites), got %d:\n%s", len(blocks), res.Conf)
		}
		fb := blocks[0]
		for _, want := range []string{
			"listen 8080 default_server;",
			"server_tokens off;",
			`set $gl_site_id "__fallback__";`,
			"set $gl_site_probe 0;",
			"access_log syslog:server=unix:/var/run/guardlab/nginx.sock,tag=guardlab_sec,nohostname guardlab_sec if=$gl_sec_log;",
			"return 444;",
		} {
			if !strings.Contains(fb, want) {
				t.Errorf("HTTP fallback block missing %q:\n%s", want, fb)
			}
		}

		// When linkage mode is off, HTTP fallback must emit access_log off;
		cfg.Linkage.Mode = "off"
		resOff, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		fbOff := extractServerBlocks(resOff.Conf)[0]
		if !strings.Contains(fbOff, "access_log off;") || strings.Contains(fbOff, "syslog:") {
			t.Errorf("expected access_log off in HTTP fallback when linkage off:\n%s", fbOff)
		}
	})

	t.Run("fallback_dedups_wildcard_ipv6_and_explicit_colon_colon", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.test"}
		s1.ListenIP = ""
		s1.IPv6 = true
		s1.SNIFallback = true
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.test"}
		s2.ListenIP = "::"
		s2.SNIFallback = true
		cfg.Sites = []config.SiteConfig{s1, s2}

		res, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := strings.Count(res.Conf, "listen 8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv4 fallback listen line, got %d:\n%s", got, res.Conf)
		}
		if got := strings.Count(res.Conf, "listen [::]:8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv6 fallback listen line, got %d:\n%s", got, res.Conf)
		}
	})

	t.Run("fallback_does_not_leak_to_ipv6_when_sni_fallback_false", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.test"}
		s1.ListenIP = ""
		s1.IPv6 = false
		s1.SNIFallback = true
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.test"}
		s2.ListenIP = ""
		s2.IPv6 = true
		s2.SNIFallback = false
		cfg.Sites = []config.SiteConfig{s1, s2}

		res, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := strings.Count(res.Conf, "listen 8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv4 fallback listen line, got %d:\n%s", got, res.Conf)
		}
		if strings.Contains(res.Conf, "listen [::]:8443 ssl default_server;") {
			t.Errorf("must not emit IPv6 fallback when only IPv4 site enabled SNIFallback:\n%s", res.Conf)
		}
	})
}

func TestRenderAccessScopeThreeStates(t *testing.T) {
	t.Run("public", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("pub")
		s.AccessScope = "public"
		s.AllowCIDRs = []string{"203.0.113.10"}
		s.DenyCIDRs = []string{"203.0.113.0/24"}
		cfg.Sites = []config.SiteConfig{s}

		res, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		allowIdx := strings.Index(res.Conf, "allow 203.0.113.10;")
		denyIdx := strings.Index(res.Conf, "deny 203.0.113.0/24;")
		if allowIdx < 0 || denyIdx < 0 || allowIdx >= denyIdx {
			t.Errorf("expected allow before deny in public scope:\n%s", res.Conf)
		}
		if strings.Contains(res.Conf, "deny all;") || strings.Contains(res.Conf, "restrict_locally") {
			t.Errorf("public scope must not emit deny all or restrict_locally:\n%s", res.Conf)
		}
	})

	t.Run("lan_only", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("lan")
		s.AccessScope = "lan_only"
		s.AllowCIDRs = []string{"198.51.100.5"}
		s.DenyCIDRs = []string{"198.51.100.99"}
		cfg.Sites = []config.SiteConfig{s}

		res, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		denyIdx := strings.Index(res.Conf, "deny 198.51.100.99;")
		restrictIdx := strings.Index(res.Conf, "include restrict_locally;")
		if denyIdx < 0 || restrictIdx < 0 || denyIdx >= restrictIdx {
			t.Errorf("expected deny_cidrs before include restrict_locally:\n%s", res.Conf)
		}
		if strings.Contains(res.Conf, "allow 198.51.100.5;") {
			t.Errorf("lan_only must ignore allow_cidrs:\n%s", res.Conf)
		}
		if len(res.AutoExemptPorts) != 0 {
			t.Errorf("lan_only site must not be auto-exempted, got %+v", res.AutoExemptPorts)
		}
	})

	t.Run("allowlist_only", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("wl")
		s.AccessScope = "allowlist_only"
		s.DenyCIDRs = []string{"203.0.113.50"}
		s.AllowCIDRs = []string{"203.0.113.10/32", "2001:db8::/32"}
		cfg.Sites = []config.SiteConfig{s}

		res, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		denyIdx := strings.Index(res.Conf, "deny 203.0.113.50;")
		allowIdx := strings.Index(res.Conf, "allow 203.0.113.10/32;")
		denyAllIdx := strings.Index(res.Conf, "deny all;")
		if denyIdx < 0 || allowIdx < 0 || denyAllIdx < 0 || denyIdx >= allowIdx || allowIdx >= denyAllIdx {
			t.Errorf("expected deny -> allow -> deny all order:\n%s", res.Conf)
		}
		if strings.Contains(res.Conf, "restrict_locally") {
			t.Errorf("allowlist_only must not include restrict_locally:\n%s", res.Conf)
		}
	})
}

func TestForceHTTPSRedirect(t *testing.T) {
	cfg := validBaseConfig()
	site := validBaseSite("redirect")
	site.Domains = []string{"nas.example.test", "files.example.test", "*.home.example.test"}
	site.SNIFallback = false
	site.ForceHTTPS = true
	render := func() string {
		t.Helper()
		cfg.Sites = []config.SiteConfig{site}
		res, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatal(err)
		}
		return res.Conf
	}
	conf := render()
	for _, want := range []string{
		"error_page 497 = @gl_https;",
		"location @gl_https {\n        if ($request_uri !~ ^/) { return 444; }",
		"        return 444;\n    }",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q", want)
		}
	}
	rules := regexp.MustCompile(`if \(\$http_host ~\* "([^"]+)"\) \{\s+return 307 https://\$1:8443\$request_uri;`).FindAllStringSubmatch(conf, -1)
	if len(rules) != len(site.Domains) || strings.Count(conf, "return 307 ") != len(rules) {
		t.Fatalf("expected one guarded redirect per domain:\n%s", conf)
	}
	for host, want := range map[string]string{
		"nas.example.test:9999":      "nas.example.test",
		"FILES.example.test.":        "FILES.example.test",
		"a.b.home.example.test:8443": "a.b.home.example.test",
		"home.example.test":          "", "nas.example.test.other": "", "nasXexample.test": "",
		"bad@x.home.example.test": "", "-bad.home.example.test": "", "nas.example.test:99@other": "",
		"": "", "unknown.example.test": "",
	} {
		got := ""
		for _, rule := range rules {
			if m := regexp.MustCompile("(?i)" + rule[1]).FindStringSubmatch(host); m != nil {
				got = m[1]
				break
			}
		}
		if got != want {
			t.Errorf("redirect host for %q = %q, want %q", host, got, want)
		}
	}
	site.ListenPort = 443
	site.SNIFallback = true
	if !strings.Contains(render(), "return 307 https://$1$request_uri;") {
		t.Error("expected default HTTPS port to be omitted")
	}
	site.ForceHTTPS = false
	confNoRedirect := render()
	if strings.Contains(confNoRedirect, "@gl_https") {
		t.Error("redirect present with force_https disabled")
	}
	if !strings.Contains(confNoRedirect, "error_page 497 = @gl_drop;") || !strings.Contains(confNoRedirect, "location @gl_drop {\n        return 444;\n    }") {
		t.Errorf("expected 497 -> @gl_drop (444) when force_https disabled:\n%s", confNoRedirect)
	}
}

func TestSingleFileContractIsolationAndHeaders(t *testing.T) {
	t.Run("zero_enabled_sites_placeholder", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("disabled")
		s.Enabled = false
		cfg.Sites = []config.SiteConfig{s}

		res, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := ManagedHeader + "\n# No enabled proxy sites.\n"
		if res.Conf != want {
			t.Errorf("unexpected empty render:\ngot:  %q\nwant: %q", res.Conf, want)
		}
		if res.EnabledSites != 0 || res.TotalSites != 1 {
			t.Errorf("unexpected counts: enabled=%d total=%d", res.EnabledSites, res.TotalSites)
		}
		if len(res.ListenerGroups) != 0 {
			t.Errorf("expected no listener groups, got %+v", res.ListenerGroups)
		}
	})

	t.Run("full_v2_contract", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.Linkage.ExtraProbePaths = []string{"/secret.bak", "/custom/admin/"}

		sOff := validBaseSite("site_off")
		sOff.Domains = []string{"off.example.test"}
		sOff.ListenPort = 8080
		sOff.TLS = false
		sOff.LimitMode = "off"
		sOff.SecurityHeaders = true
		sOff.XFrameOptions = "off"
		sOff.WebSocket = false
		sOff.ProbeBlock = false
		sOff.LinkageMode = "off"
		sOff.Upstream = "https://198.51.100.3:8443"
		sOff.UpstreamInsecure = true

		sRelaxed := validBaseSite("site_relaxed_0123456")
		sRelaxed.Domains = []string{"relaxed.example.test"}
		sRelaxed.ListenPort = 8443
		sRelaxed.HSTS = true
		sRelaxed.XFrameOptions = "DENY"
		sRelaxed.LimitMode = "relaxed"
		sRelaxed.Upstream = "https://198.51.100.4:443"
		sRelaxed.UpstreamInsecure = false

		sStrict := validBaseSite("site_relaxed_0123456_b")
		sStrict.Domains = []string{"strict.example.test"}
		sStrict.ListenPort = 9443
		sStrict.LimitMode = "strict"
		sStrict.ListenIP = "2001:db8::1"
		sStrict.LinkageMode = "monitor"

		sCustom := validBaseSite("custom_site")
		sCustom.Domains = []string{"*.custom.example.test"}
		sCustom.ListenPort = 10443
		sCustom.LimitMode = "custom"
		sCustom.LimitRate = 12
		sCustom.LimitBurst = 25
		sCustom.LimitConn = 8
		sCustom.MaxBodySize = "0"
		sCustom.ReadTimeout = 300
		sCustom.Upstream = "http://[::1]:8080/api"

		cfg.Sites = []config.SiteConfig{sOff, sRelaxed, sStrict, sCustom}
		res, err := ValidateAndRender(cfg, validBaseLuci(), "/var/run/guardlab/nginx.sock", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !strings.HasPrefix(res.Conf, ManagedHeader+"\n") {
			t.Fatalf("conf must start with ManagedHeader")
		}

		httpScope := extractHTTPScope(res.Conf)
		// Directives strictly forbidden at http scope (must only live inside server blocks).
		for _, line := range strings.Split(httpScope, "\n") {
			trimmed := strings.TrimSpace(line)
			for _, forbiddenDir := range []string{"server_tokens", "limit_req_status", "limit_conn_status"} {
				if strings.HasPrefix(trimmed, forbiddenDir+" ") || strings.HasPrefix(trimmed, forbiddenDir+"\t") {
					t.Errorf("http scope must NOT contain directive %q (line %q):\n%s", forbiddenDir, trimmed, httpScope)
				}
			}
		}
		if strings.Contains(httpScope, "zone=gl_conn:") {
			t.Errorf("http scope must NOT contain shared zone=gl_conn:\n%s", httpScope)
		}

		for _, wantHTTP := range []string{
			"map $status $gl_sec_log",
			"map $http_upgrade $gl_conn_upgrade",
			"map $uri $gl_probe_hit",
			"map $uri $gl_uri_cat",
			`"probe:env"`,
			`"probe:vcs"`,
			`"probe:wp"`,
			`"probe:dbadmin"`,
			`"probe:framework"`,
			`"probe:cgi"`,
			`"probe:custom"`,
			`"~*^/([A-Za-z0-9._-]{1,24})(?:$|/)" "seg:$1";`,
			`~*^/secret\.bak($|/) 1;`,
			`~*^/custom/admin/ 1;`,
			`~*^/secret\.bak($|/) "probe:custom";`,
			`~*^/custom/admin/ "probe:custom";`,
			"log_format guardlab_sec escape=json",
			`"site":"$gl_site_id"`,
			`"ip":"$remote_addr"`,
			`"host":"$host"`,
			`"port":"$server_port"`,
			`"status":$status`,
			`"method":"$request_method"`,
			`"uri_cat":"$gl_uri_cat"`,
			`"probe":$gl_site_probe`,
			`"limit":"$limit_req_status"`,
			`"time":"$time_iso8601"`,
			"rate=20r/s;",
			"rate=5r/s;",
			"rate=12r/s;",
		} {
			if !strings.Contains(httpScope, wantHTTP) {
				t.Errorf("http scope missing %q:\n%s", wantHTTP, httpScope)
			}
		}

		// Ensure per-site limit_req_zone and limit_conn_zone isolation (3 limit-enabled sites).
		if got := strings.Count(httpScope, "limit_req_zone "); got != 3 {
			t.Errorf("expected 3 limit_req_zone directives, got %d:\n%s", got, httpScope)
		}
		if got := strings.Count(httpScope, "limit_conn_zone "); got != 3 {
			t.Errorf("expected 3 limit_conn_zone directives, got %d:\n%s", got, httpScope)
		}
		relaxedReq, relaxedConn := siteZones(sRelaxed.ID)
		strictReq, strictConn := siteZones(sStrict.ID)
		if relaxedReq == strictReq || relaxedConn == strictConn {
			t.Fatalf("expected distinct zone names for sites sharing 16-char prefix")
		}
		if !strings.Contains(httpScope, "zone="+relaxedConn+":1m;") || !strings.Contains(httpScope, "zone="+strictConn+":1m;") {
			t.Errorf("missing per-site limit_conn_zone entries in http scope:\n%s", httpScope)
		}

		// Only the path check and the redirect may read the raw request URI.
		allowedURI := regexp.MustCompile(`(?m)^ +(if \(\$request_uri !~ \^/\) \{ return 444; \}|return 307 https://\$1(:[0-9]+)?\$request_uri;)$`)
		if strings.Contains(httpScope, "$request_uri") || strings.Contains(allowedURI.ReplaceAllString(res.Conf, ""), "$request_uri") {
			t.Error("raw request URI outside the redirect or in HTTP scope (including logs)")
		}
		for _, forbidden := range []string{
			"$args",
			"$http_authorization",
			"$http_cookie",
			"$proxy_add_x_forwarded_for",
			"set_real_ip_from",
			"real_ip_header",
			"auth_basic",
			"stream",
		} {
			if strings.Contains(res.Conf, forbidden) {
				t.Errorf("rendered guardlab.conf must not contain %q", forbidden)
			}
		}

		// Check mandatory direct-connection headers appear in all 4 site server blocks.
		for _, hdr := range []string{
			"proxy_set_header Host $http_host;",
			"proxy_set_header X-Real-IP $remote_addr;",
			"proxy_set_header X-Forwarded-For $remote_addr;",
			"proxy_set_header X-Forwarded-Host $http_host;",
			"proxy_set_header X-Forwarded-Proto $scheme;",
			"proxy_set_header X-Forwarded-Port $server_port;",
			`proxy_set_header Forwarded "";`,
		} {
			if got := strings.Count(res.Conf, hdr); got != 4 {
				t.Errorf("expected %q in all 4 site blocks, got %d", hdr, got)
			}
		}

		// WebSocket directives only in the 3 websocket-enabled sites.
		if got := strings.Count(res.Conf, "proxy_http_version 1.1;"); got != 3 {
			t.Errorf("expected 3 proxy_http_version directives, got %d", got)
		}
		if got := strings.Count(res.Conf, "proxy_set_header Upgrade $http_upgrade;"); got != 3 {
			t.Errorf("expected 3 Upgrade directives, got %d", got)
		}
		if got := strings.Count(res.Conf, "proxy_set_header Connection $gl_conn_upgrade;"); got != 3 {
			t.Errorf("expected 3 Connection directives, got %d", got)
		}

		// Verify per-server-block invariants.
		blocks := extractServerBlocks(res.Conf)
		for _, blk := range blocks {
			if !strings.Contains(blk, "server_tokens off;") {
				t.Errorf("every server block must contain server_tokens off:\n%s", blk)
			}
			if strings.Contains(blk, "server_name off.example.test;") {
				if !strings.Contains(blk, `set $gl_site_id "site_off";`) {
					t.Errorf("site_off missing gl_site_id:\n%s", blk)
				}
				if !strings.Contains(blk, "set $gl_site_probe 0;") || strings.Contains(blk, "if ($gl_probe_hit)") {
					t.Errorf("site_off with probe_block=false must force gl_site_probe 0 and omit probe block:\n%s", blk)
				}
				if !strings.Contains(blk, "access_log off;") || strings.Contains(blk, "syslog:") {
					t.Errorf("site_off with linkage_mode=off must emit access_log off:\n%s", blk)
				}
				if strings.Contains(blk, "limit_req_status") || strings.Contains(blk, "limit_conn_status") {
					t.Errorf("site_off with limit_mode=off should omit limit statuses:\n%s", blk)
				}
			}
			if strings.Contains(blk, "server_name relaxed.example.test;") {
				if !strings.Contains(blk, "limit_req_status 429;") || !strings.Contains(blk, "limit_conn_status 429;") {
					t.Errorf("relaxed site missing per-server 429 limit statuses:\n%s", blk)
				}
				if !strings.Contains(blk, "limit_conn "+relaxedConn+" 30;") {
					t.Errorf("relaxed site missing isolated limit_conn zone:\n%s", blk)
				}
				idIdx := strings.Index(blk, `set $gl_site_id "site_relaxed_0123456";`)
				probeIdx := strings.Index(blk, "set $gl_site_probe $gl_probe_hit;")
				ifProbeIdx := strings.Index(blk, "if ($gl_probe_hit)")
				if idIdx < 0 || probeIdx < 0 || ifProbeIdx < 0 || idIdx >= ifProbeIdx || probeIdx >= ifProbeIdx {
					t.Errorf("gl_site_id and gl_site_probe must be set before if ($gl_probe_hit):\n%s", blk)
				}
			}
		}

		// Check IPv6 bind, TLS, upstream verify, body size, timeout.
		for _, want := range []string{
			"listen [2001:db8::1]:9443 ssl;",
			"http2 on;",
			"ssl_protocols TLSv1.2 TLSv1.3;",
			"ssl_session_tickets off;",
			`add_header Strict-Transport-Security "max-age=31536000" always;`,
			`add_header X-Frame-Options "DENY" always;`,
			`add_header X-Frame-Options "SAMEORIGIN" always;`,
			"proxy_ssl_verify off;",
			"proxy_ssl_verify on;",
			"proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;",
			"proxy_ssl_server_name on;",
			"client_max_body_size 0;",
			"proxy_read_timeout 300s;",
		} {
			if !strings.Contains(res.Conf, want) {
				t.Errorf("rendered guardlab.conf missing %q:\n%s", want, res.Conf)
			}
		}

		// Linkage off globally forces access_log off on all sites even when site linkage_mode=inherit/monitor.
		cfg.Linkage.Mode = "off"
		resOff, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error with linkage mode off: %v", err)
		}
		if strings.Contains(resOff.Conf, "syslog:") {
			t.Errorf("expected zero syslog directives when linkage mode off:\n%s", resOff.Conf)
		}
		if got := strings.Count(resOff.Conf, "access_log off;"); got < 4 {
			t.Errorf("expected access_log off in every server block when linkage mode off, got %d", got)
		}
	})
}

func TestDetectExternalRealIP(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	uciPath := filepath.Join(dir, "nginx")

	// GuardLab files and commented directives must NOT trigger.
	if err := os.WriteFile(filepath.Join(confDir, ManagedConfName), []byte("set_real_ip_from 198.51.100.0/24;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "custom.conf"), []byte("# set_real_ip_from 198.51.100.0/24;\nlisten 80; # real_ip_header X-Forwarded-For;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(uciPath, []byte("# option real_ip_header 'X-Forwarded-For'\nconfig server '_lan'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if DetectExternalRealIP(confDir, uciPath) {
		t.Errorf("expected false when only GuardLab files and comments mention real_ip")
	}

	// Third-party .conf with active set_real_ip_from triggers true.
	customPath := filepath.Join(confDir, "thirdparty.conf")
	origThirdParty := "server {\n    set_real_ip_from 198.51.100.0/24;\n}\n"
	if err := os.WriteFile(customPath, []byte(origThirdParty), 0o644); err != nil {
		t.Fatal(err)
	}
	if !DetectExternalRealIP(confDir, uciPath) {
		t.Errorf("expected true when thirdparty.conf has set_real_ip_from")
	}
	gotThirdParty, _ := os.ReadFile(customPath)
	if string(gotThirdParty) != origThirdParty {
		t.Errorf("DetectExternalRealIP must never modify third-party files")
	}

	// Remove thirdparty.conf and test real_ip_header inside uciConfPath.
	if err := os.Remove(customPath); err != nil {
		t.Fatal(err)
	}
	if DetectExternalRealIP(confDir, uciPath) {
		t.Errorf("expected false after removing thirdparty.conf")
	}
	if err := os.WriteFile(uciPath, []byte("config main 'global'\n\toption real_ip_header 'X-Forwarded-For'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !DetectExternalRealIP(confDir, uciPath) {
		t.Errorf("expected true when uciConfPath has real_ip_header")
	}
}

func TestOwnershipAndLegacyGuard(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Sites = []config.SiteConfig{validBaseSite("nas")}
	luci := validBaseLuci()

	t.Run("unmanaged_guardlab_conf_rejected", func(t *testing.T) {
		dir := t.TempDir()
		confDir := filepath.Join(dir, "conf.d")
		bakDir := filepath.Join(dir, "bak")
		if err := os.MkdirAll(confDir, 0o755); err != nil {
			t.Fatal(err)
		}
		orig := "# Manual nginx config\nserver { listen 9999; }\n"
		dst := filepath.Join(confDir, ManagedConfName)
		if err := os.WriteFile(dst, []byte(orig), 0o644); err != nil {
			t.Fatal(err)
		}
		err := ApplySites(cfg, luci, ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ValidateCert: noopValidateCert,
			RunTest:      func(string) error { t.Fatal("RunTest must not run"); return nil },
		})
		assertValidationCode(t, err, CodeUnmanagedFile)
		got, _ := os.ReadFile(dst)
		if string(got) != orig {
			t.Errorf("unmanaged guardlab.conf must remain untouched")
		}
	})

	t.Run("legacy_files_rejected", func(t *testing.T) {
		for _, legacy := range []string{"guardlab-http.conf", "guardlab-sites.conf"} {
			t.Run(legacy, func(t *testing.T) {
				dir := t.TempDir()
				confDir := filepath.Join(dir, "conf.d")
				bakDir := filepath.Join(dir, "bak")
				if err := os.MkdirAll(confDir, 0o755); err != nil {
					t.Fatal(err)
				}
				legacyPath := filepath.Join(confDir, legacy)
				if err := os.WriteFile(legacyPath, []byte("# legacy\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				err := ApplySites(cfg, luci, ApplyOptions{
					ConfDir:      confDir,
					BackupDir:    bakDir,
					ValidateCert: noopValidateCert,
					RunTest:      func(string) error { t.Fatal("RunTest must not run"); return nil },
				})
				assertValidationCode(t, err, CodeLegacyFilesPresent)
				if _, statErr := os.Stat(filepath.Join(confDir, ManagedConfName)); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("guardlab.conf must not be created when legacy files exist")
				}
			})
		}
	})
}

func TestApplySitesAtomicPublishVerifyAndRollback(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	bakDir := filepath.Join(dir, "bak")
	errPath := filepath.Join(dir, "nginx_last_error.json")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}

	origConf := ManagedHeader + "\n# previous managed config\n"
	dstPath := filepath.Join(confDir, ManagedConfName)
	candPath := filepath.Join(confDir, candidateConfName)
	bakPath := filepath.Join(bakDir, backupConfName)
	if err := os.WriteFile(dstPath, []byte(origConf), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := validBaseConfig()
	cfg.Sites = []config.SiteConfig{validBaseSite("nas")}
	luci := validBaseLuci()

	t.Run("test_failure_rolls_back_retests_and_reloads", func(t *testing.T) {
		testCalls := 0
		reloadCalls := 0
		verifyCalled := false
		err := ApplySites(cfg, luci, ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest: func(string) error {
				testCalls++
				if testCalls == 1 {
					return errors.New("nginx: invalid directive")
				}
				return nil
			},
			RunReload: func() error {
				reloadCalls++
				return nil
			},
			VerifyApplied: func(RenderResult) error {
				verifyCalled = true
				return nil
			},
		})
		assertValidationCode(t, err, CodeTestFailed)
		if testCalls != 2 || reloadCalls != 1 || verifyCalled {
			t.Errorf("expected test=2 reload=1 verify=false, got test=%d reload=%d verify=%v", testCalls, reloadCalls, verifyCalled)
		}
		got, _ := os.ReadFile(dstPath)
		if string(got) != origConf {
			t.Errorf("expected byte-for-byte rollback, got %q", got)
		}
		if _, statErr := os.Stat(candPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("candidate file must be removed on exit")
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "test" || !strings.Contains(le.Message, "invalid directive") {
			t.Errorf("unexpected LastError: %+v", le)
		}
		// Backup filename must not end with .conf.
		entries, _ := os.ReadDir(bakDir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".conf") {
				t.Errorf("backup file must not end with .conf: %s", e.Name())
			}
		}
	})

	t.Run("reload_failure_rolls_back_retests_and_reloads", func(t *testing.T) {
		testCalls := 0
		reloadCalls := 0
		err := ApplySites(cfg, luci, ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest: func(string) error {
				testCalls++
				return nil
			},
			RunReload: func() error {
				reloadCalls++
				if reloadCalls == 1 {
					return errors.New("reload failed")
				}
				return nil
			},
		})
		assertValidationCode(t, err, CodeReloadFailed)
		if testCalls != 2 || reloadCalls != 2 {
			t.Errorf("expected test=2 reload=2, got test=%d reload=%d", testCalls, reloadCalls)
		}
		got, _ := os.ReadFile(dstPath)
		if string(got) != origConf {
			t.Errorf("expected byte-for-byte rollback on reload failure")
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "reload" || !strings.Contains(le.Message, "reload failed") {
			t.Errorf("unexpected LastError: %+v", le)
		}
	})

	t.Run("verify_failure_rolls_back_retests_and_reloads", func(t *testing.T) {
		testCalls := 0
		reloadCalls := 0
		var seenResult RenderResult
		err := ApplySites(cfg, luci, ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest: func(string) error {
				testCalls++
				return nil
			},
			RunReload: func() error {
				reloadCalls++
				return nil
			},
			VerifyApplied: func(res RenderResult) error {
				seenResult = res
				return errors.New("worker PID did not rotate")
			},
		})
		assertValidationCode(t, err, CodeVerifyFailed)
		if seenResult.EnabledSites != 1 || len(seenResult.ListenerGroups) != 1 {
			t.Errorf("VerifyApplied did not receive expected RenderResult: %+v", seenResult)
		}
		if testCalls != 2 || reloadCalls != 2 {
			t.Errorf("expected test=2 reload=2 after verify failure, got test=%d reload=%d", testCalls, reloadCalls)
		}
		got, _ := os.ReadFile(dstPath)
		if string(got) != origConf {
			t.Errorf("expected byte-for-byte rollback on verify failure")
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "verify" || !strings.Contains(le.Message, "worker PID did not rotate") {
			t.Errorf("unexpected LastError: %+v", le)
		}
	})

	t.Run("restore_test_failure_returns_restore_failed_and_preserves_backup", func(t *testing.T) {
		err := ApplySites(cfg, luci, ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest: func(string) error {
				return errors.New("broken nginx test")
			},
			RunReload: func() error {
				t.Fatal("RunReload must not run when restore nginx -t fails")
				return nil
			},
		})
		assertValidationCode(t, err, CodeRestoreFailed)
		bakBytes, readErr := os.ReadFile(bakPath)
		if readErr != nil {
			t.Fatalf("backup file must be preserved on RESTORE_FAILED: %v", readErr)
		}
		if string(bakBytes) != origConf {
			t.Errorf("preserved backup content mismatch: %q", bakBytes)
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "restore" || !strings.Contains(le.Message, CodeRestoreFailed) {
			t.Errorf("unexpected LastError on RESTORE_FAILED: %+v", le)
		}
	})

	t.Run("boot_safe_returns_nil_and_records_error", func(t *testing.T) {
		err := ApplySites(cfg, luci, ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			BootSafe:     true,
			ValidateCert: noopValidateCert,
			RunTest: func(string) error {
				return errors.New("boot test failure")
			},
		})
		if err != nil {
			t.Fatalf("BootSafe must return nil, got %v", err)
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "restore" {
			t.Errorf("expected recorded LastError under BootSafe, got %+v", le)
		}
	})

	t.Run("boot_safe_validation_error_returns_nil", func(t *testing.T) {
		badCfg := validBaseConfig()
		badSite := validBaseSite("bad")
		badSite.Domains = []string{"bad;domain"}
		badCfg.Sites = []config.SiteConfig{badSite}

		err := ApplySites(badCfg, luci, ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			BootSafe:     true,
			ValidateCert: noopValidateCert,
		})
		if err != nil {
			t.Fatalf("BootSafe must return nil on validation error, got %v", err)
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "validate" {
			t.Errorf("expected validate LastError, got %+v", le)
		}
	})

	t.Run("success_publishes_verifies_clears_error_and_removes_cand", func(t *testing.T) {
		reloadCalled := false
		verifyCalled := false
		err := ApplySites(cfg, luci, ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest:      func(string) error { return nil },
			RunReload: func() error {
				reloadCalled = true
				return nil
			},
			VerifyApplied: func(res RenderResult) error {
				verifyCalled = true
				if res.EnabledSites != 1 {
					t.Errorf("expected 1 enabled site in VerifyApplied, got %d", res.EnabledSites)
				}
				return nil
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !reloadCalled || !verifyCalled {
			t.Errorf("expected reload and verify called, got reload=%v verify=%v", reloadCalled, verifyCalled)
		}
		if le := ReadLastError(errPath); le != nil {
			t.Errorf("expected ErrorPath cleared on success, got %+v", le)
		}
		if _, statErr := os.Stat(candPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("candidate file must be removed after publish")
		}
		got, _ := os.ReadFile(dstPath)
		if !strings.HasPrefix(string(got), ManagedHeader+"\n") || !strings.Contains(string(got), "nas.example.test") {
			t.Errorf("unexpected published guardlab.conf:\n%s", got)
		}
	})

	t.Run("rollback_removes_newly_created_file", func(t *testing.T) {
		emptyDir := filepath.Join(dir, "empty-conf.d")
		if err := os.MkdirAll(emptyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		testCalls := 0
		err := ApplySites(cfg, luci, ApplyOptions{
			ConfDir:      emptyDir,
			BackupDir:    filepath.Join(dir, "empty-bak"),
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest: func(string) error {
				testCalls++
				if testCalls == 1 {
					return errors.New("boom")
				}
				return nil
			},
		})
		assertValidationCode(t, err, CodeTestFailed)
		if _, statErr := os.Stat(filepath.Join(emptyDir, ManagedConfName)); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("expected guardlab.conf removed on rollback, stat err=%v", statErr)
		}
	})
}
