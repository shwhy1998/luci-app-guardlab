package nginxgen

import (
	"errors"
	"os"
	"path/filepath"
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
	s.Domains = []string{"nas.example.com"}
	s.ListenPort = 8443
	s.TLS = true
	s.CertPath = "/etc/ssl/acme/example.com.fullchain.crt"
	s.KeyPath = "/etc/ssl/acme/example.com.key"
	s.Upstream = "http://192.168.18.3:5666"
	return s
}

func validBaseLuci() config.LuciEntryConfig {
	return config.LuciEntryConfig{
		ListenIP:    "192.168.18.1",
		HTTPEnabled: true,
		HTTPPort:    80,
		LanOnly:     true,
	}
}

func noopValidateCert(string, string) error { return nil }

func TestValidateRejectsDirectiveInjection(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.Config, *config.SiteConfig, *string)
	}{
		{"domain_semicolon_include", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.com; include /etc/shadow"}
		}},
		{"domain_newline", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.com\nb.com"}
		}},
		{"domain_open_brace", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.com{"}
		}},
		{"domain_close_brace", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.com}"}
		}},
		{"domain_quote", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{`a.com"b`}
		}},
		{"domain_space", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"a.com b.com"}
		}},
		{"domain_wildcard_tld", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"*.com"}
		}},
		{"domain_underscore_lan", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"_lan"}
		}},
		{"domain_single_label", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Domains = []string{"localhost"}
		}},
		{"upstream_quote", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = `http://192.168.18.3:5666"`
		}},
		{"upstream_space", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://192.168.18.3:5666 evil"
		}},
		{"upstream_semicolon", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://192.168.18.3:5666;"
		}},
		{"upstream_non_http_scheme", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "ftp://192.168.18.3:21"
		}},
		{"upstream_query", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://192.168.18.3:5666/api?x=1"
		}},
		{"upstream_newline", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://192.168.18.3:5666\n"
		}},
		{"upstream_bad_port", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://192.168.18.3:99999"
		}},
		{"upstream_userinfo", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.Upstream = "http://admin:pass@192.168.18.3:5666"
		}},
		{"extra_probe_missing_slash", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"secret"}
		}},
		{"extra_probe_regex_dot_star", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"/admin.*"}
		}},
		{"extra_probe_semicolon", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"/secret;"}
		}},
		{"extra_probe_root_only", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"/"}
		}},
		{"extra_probe_traversal", func(c *config.Config, _ *config.SiteConfig, _ *string) {
			c.Linkage.ExtraProbePaths = []string{"/a/../b"}
		}},
		{"max_body_size_semicolon", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.MaxBodySize = "10mb;"
		}},
		{"max_body_size_mb", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.MaxBodySize = "10mb"
		}},
		{"max_body_size_negative", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.MaxBodySize = "-1m"
		}},
		{"max_body_size_space", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.MaxBodySize = "10 m"
		}},
		{"cert_path_newline", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.CertPath = "/etc/ssl/acme/a.crt\n"
		}},
		{"cert_path_relative", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.CertPath = "acme/a.crt"
		}},
		{"cert_path_traversal", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.CertPath = "/etc/ssl/acme/../shadow"
		}},
		{"key_path_semicolon", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.KeyPath = "/etc/ssl/acme/a.key;"
		}},
		{"cidr_injection", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AllowCIDRs = []string{"1.2.3.4; deny all;"}
		}},
		{"cidr_newline", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.DenyCIDRs = []string{"1.2.3.4\n"}
		}},
		{"cidr_invalid_prefix", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.DenyCIDRs = []string{"1.2.3.4/99"}
		}},
		{"cidr_zone_id", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AllowCIDRs = []string{"fe80::1%eth0"}
		}},
		{"limit_mode_invalid", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LimitMode = "turbo"
		}},
		{"limit_mode_empty", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LimitMode = ""
		}},
		{"access_scope_invalid", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AccessScope = "open"
		}},
		{"access_scope_empty", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.AccessScope = ""
		}},
		{"x_frame_options_invalid", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.XFrameOptions = "ALLOWALL"
		}},
		{"x_frame_options_empty", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.XFrameOptions = ""
		}},
		{"sock_path_injection", func(_ *config.Config, _ *config.SiteConfig, sock *string) {
			*sock = "/var/run/guardlab/nginx.sock;"
		}},
		{"sock_path_relative", func(_ *config.Config, _ *config.SiteConfig, sock *string) {
			*sock = "nginx.sock"
		}},
		{"read_timeout_low", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.ReadTimeout = 5
		}},
		{"custom_limit_rate_zero", func(_ *config.Config, s *config.SiteConfig, _ *string) {
			s.LimitMode = "custom"
			s.LimitRate = 0
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig()
			s := validBaseSite("nas")
			sock := "/var/run/guardlab/nginx.sock"
			tc.mutate(&cfg, &s, &sock)
			cfg.Sites = []config.SiteConfig{s}
			if _, err := ValidateAndRender(cfg, validBaseLuci(), sock, noopValidateCert); err == nil {
				t.Errorf("%s: expected validation error, got nil", tc.name)
			}
		})
	}
}

func TestPortIsolationAndSiteConflicts(t *testing.T) {
	luci := config.LuciEntryConfig{
		ListenIP:     "192.168.18.1",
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
		if _, err := ValidateAndRender(cfg, luci, "", noopValidateCert); err == nil {
			t.Errorf("expected error when site uses LuCI HTTP port")
		}
	})

	t.Run("site_hits_luci_https_different_ip", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("s1")
		s.ListenIP = ""
		s.ListenPort = 443
		cfg.Sites = []config.SiteConfig{s}
		if _, err := ValidateAndRender(cfg, luci, "", noopValidateCert); err == nil {
			t.Errorf("expected error when site uses LuCI HTTPS port")
		}
	})

	t.Run("duplicate_ip_port_domain", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.ListenIP = "192.168.18.1"
		s1.Domains = []string{"Nas.Example.com"}
		s2 := validBaseSite("s2")
		s2.ListenIP = "192.168.18.1"
		s2.Domains = []string{"nas.example.com"}
		cfg.Sites = []config.SiteConfig{s1, s2}
		if _, err := ValidateAndRender(cfg, luci, "", noopValidateCert); err == nil {
			t.Errorf("expected error on duplicate (listen_ip, port, domain)")
		}
	})

	t.Run("wildcard_overlaps_specific_ipv4", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.ListenIP = ""
		s2 := validBaseSite("s2")
		s2.ListenIP = "192.168.18.1"
		cfg.Sites = []config.SiteConfig{s1, s2}
		if _, err := ValidateAndRender(cfg, luci, "", noopValidateCert); err == nil {
			t.Errorf("expected error on wildcard/specific IPv4 overlap")
		}
	})

	t.Run("zero_ipv4_overlaps_specific_ipv4", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.ListenIP = "0.0.0.0"
		s2 := validBaseSite("s2")
		s2.ListenIP = "192.168.18.1"
		cfg.Sites = []config.SiteConfig{s1, s2}
		if _, err := ValidateAndRender(cfg, luci, "", noopValidateCert); err == nil {
			t.Errorf("expected error on 0.0.0.0/specific IPv4 overlap")
		}
	})

	t.Run("wildcard_ipv6_overlaps_specific_ipv6", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.ListenIP = ""
		s1.IPv6 = true
		s2 := validBaseSite("s2")
		s2.ListenIP = "fd00::1"
		cfg.Sites = []config.SiteConfig{s1, s2}
		if _, err := ValidateAndRender(cfg, luci, "", noopValidateCert); err == nil {
			t.Errorf("expected error on wildcard IPv6/specific IPv6 overlap")
		}
	})

	t.Run("tls_mismatch_same_port", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.com"}
		s1.TLS = true
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.com"}
		s2.TLS = false
		cfg.Sites = []config.SiteConfig{s1, s2}
		if _, err := ValidateAndRender(cfg, luci, "", noopValidateCert); err == nil {
			t.Errorf("expected error on TLS mismatch on same listening socket")
		}
	})

	t.Run("shared_port_different_domains_single_fallback", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.com"}
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.com"}
		s2.IPv6 = true
		disabled := validBaseSite("disabled")
		disabled.Enabled = false
		disabled.ListenPort = 80 // must be ignored
		cfg.Sites = []config.SiteConfig{s1, s2, disabled}

		files, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := strings.Count(files.SitesConf, "default_server;"); got != 2 {
			t.Errorf("expected 2 default_server listen lines (IPv4+IPv6), got %d:\n%s", got, files.SitesConf)
		}
		if got := strings.Count(files.SitesConf, "listen 8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv4 fallback listen line, got %d:\n%s", got, files.SitesConf)
		}
		if got := strings.Count(files.SitesConf, "listen [::]:8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv6 fallback listen line, got %d:\n%s", got, files.SitesConf)
		}
		if got := strings.Count(files.SitesConf, "ssl_reject_handshake on;"); got != 2 {
			t.Errorf("expected 2 ssl_reject_handshake blocks (IPv4+IPv6), got %d", got)
		}
	})

	t.Run("fallback_dedups_wildcard_ipv6_and_explicit_colon_colon", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.com"}
		s1.ListenIP = ""
		s1.IPv6 = true
		s1.SNIFallback = true
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.com"}
		s2.ListenIP = "::"
		s2.SNIFallback = true
		cfg.Sites = []config.SiteConfig{s1, s2}

		files, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := strings.Count(files.SitesConf, "listen 8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv4 fallback listen line, got %d:\n%s", got, files.SitesConf)
		}
		if got := strings.Count(files.SitesConf, "listen [::]:8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv6 fallback listen line (no duplicate), got %d:\n%s", got, files.SitesConf)
		}
	})

	t.Run("fallback_does_not_leak_to_ipv6_when_sni_fallback_false", func(t *testing.T) {
		cfg := validBaseConfig()
		s1 := validBaseSite("s1")
		s1.Domains = []string{"a.example.com"}
		s1.ListenIP = ""
		s1.IPv6 = false
		s1.SNIFallback = true
		s2 := validBaseSite("s2")
		s2.Domains = []string{"b.example.com"}
		s2.ListenIP = ""
		s2.IPv6 = true
		s2.SNIFallback = false
		cfg.Sites = []config.SiteConfig{s1, s2}

		files, err := ValidateAndRender(cfg, luci, "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := strings.Count(files.SitesConf, "listen 8443 ssl default_server;"); got != 1 {
			t.Errorf("expected 1 IPv4 fallback listen line, got %d:\n%s", got, files.SitesConf)
		}
		if strings.Contains(files.SitesConf, "listen [::]:8443 ssl default_server;") {
			t.Errorf("must not emit IPv6 fallback when only IPv4 site enabled SNIFallback:\n%s", files.SitesConf)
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

		files, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		allowIdx := strings.Index(files.SitesConf, "allow 203.0.113.10;")
		denyIdx := strings.Index(files.SitesConf, "deny 203.0.113.0/24;")
		if allowIdx < 0 || denyIdx < 0 || allowIdx >= denyIdx {
			t.Errorf("expected allow before deny in public scope:\n%s", files.SitesConf)
		}
		if strings.Contains(files.SitesConf, "deny all;") || strings.Contains(files.SitesConf, "restrict_locally") {
			t.Errorf("public scope must not emit deny all or restrict_locally:\n%s", files.SitesConf)
		}
	})

	t.Run("lan_only", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("lan")
		s.AccessScope = "lan_only"
		s.AllowCIDRs = []string{"198.51.100.5"}
		s.DenyCIDRs = []string{"192.168.18.99"}
		cfg.Sites = []config.SiteConfig{s}

		files, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		denyIdx := strings.Index(files.SitesConf, "deny 192.168.18.99;")
		restrictIdx := strings.Index(files.SitesConf, "include restrict_locally;")
		if denyIdx < 0 || restrictIdx < 0 || denyIdx >= restrictIdx {
			t.Errorf("expected deny_cidrs before include restrict_locally:\n%s", files.SitesConf)
		}
		if strings.Contains(files.SitesConf, "allow 198.51.100.5;") {
			t.Errorf("lan_only must ignore allow_cidrs:\n%s", files.SitesConf)
		}
	})

	t.Run("allowlist_only_empty_errors", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("wl")
		s.AccessScope = "allowlist_only"
		s.AllowCIDRs = nil
		cfg.Sites = []config.SiteConfig{s}

		if _, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert); err == nil {
			t.Errorf("expected error when allowlist_only has empty allow_cidrs")
		}
	})

	t.Run("allowlist_only", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("wl")
		s.AccessScope = "allowlist_only"
		s.AllowCIDRs = []string{"203.0.113.10/32", "2001:db8::/32"}
		cfg.Sites = []config.SiteConfig{s}

		files, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		allowIdx := strings.Index(files.SitesConf, "allow 203.0.113.10/32;")
		denyAllIdx := strings.Index(files.SitesConf, "deny all;")
		if allowIdx < 0 || denyAllIdx < 0 || allowIdx >= denyAllIdx {
			t.Errorf("expected allow before deny all:\n%s", files.SitesConf)
		}
		if strings.Contains(files.SitesConf, "restrict_locally") {
			t.Errorf("allowlist_only must not include restrict_locally:\n%s", files.SitesConf)
		}
	})
}

func TestRenderHTTPAndSitesContract(t *testing.T) {
	t.Run("zero_enabled_sites_placeholder", func(t *testing.T) {
		cfg := validBaseConfig()
		s := validBaseSite("disabled")
		s.Enabled = false
		cfg.Sites = []config.SiteConfig{s}

		files, err := ValidateAndRender(cfg, validBaseLuci(), "", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(files.HTTPConf, "#") || !strings.HasPrefix(files.SitesConf, "#") {
			t.Errorf("expected comment-only placeholders, got:\nHTTP:\n%s\nSITES:\n%s", files.HTTPConf, files.SitesConf)
		}
		if strings.Contains(files.HTTPConf, "map ") || strings.Contains(files.SitesConf, "server {") {
			t.Errorf("expected no directives in placeholders")
		}
	})

	t.Run("full_contract_and_limit_modes", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.Linkage.ExtraProbePaths = []string{"/secret.bak", "/custom/admin/"}

		sOff := validBaseSite("a-b")
		sOff.Domains = []string{"off.example.com"}
		sOff.ListenPort = 8080
		sOff.TLS = false
		sOff.LimitMode = "off"
		sOff.SecurityHeaders = true
		sOff.XFrameOptions = "off"
		sOff.WebSocket = false
		sOff.Upstream = "https://192.168.18.3:8443"
		sOff.UpstreamInsecure = true

		sRelaxed := validBaseSite("a_b")
		sRelaxed.Domains = []string{"relaxed.example.com"}
		sRelaxed.ListenPort = 8443
		sRelaxed.HSTS = true
		sRelaxed.XFrameOptions = "DENY"
		sRelaxed.LimitMode = "relaxed"
		sRelaxed.Upstream = "https://192.168.18.4:443"
		sRelaxed.UpstreamInsecure = false

		sStrict := validBaseSite("strict_site")
		sStrict.Domains = []string{"strict.example.com"}
		sStrict.ListenPort = 9443
		sStrict.LimitMode = "strict"
		sStrict.ListenIP = "fe80::1"

		sCustom := validBaseSite("custom_site")
		sCustom.Domains = []string{"*.custom.example.com"}
		sCustom.ListenPort = 10443
		sCustom.LimitMode = "custom"
		sCustom.LimitRate = 12
		sCustom.LimitBurst = 25
		sCustom.LimitConn = 8
		sCustom.MaxBodySize = "0"
		sCustom.ReadTimeout = 300
		sCustom.Upstream = "http://[::1]:8080/api"
		sCustom.ProbeBlock = false

		cfg.Sites = []config.SiteConfig{sOff, sRelaxed, sStrict, sCustom}
		files, err := ValidateAndRender(cfg, validBaseLuci(), "/var/run/guardlab/nginx.sock", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// HTTP conf assertions
		for _, want := range []string{
			"server_tokens off;",
			"map $status $gl_sec_log",
			"map $http_upgrade $gl_conn_upgrade",
			"map $uri $gl_probe_hit",
			`~*^/\.env($|[/.]) 1;`,
			`~*^/\.(git|svn|hg)(/|$) 1;`,
			`~*^/(wp-login\.php|wp-admin(/|$)|xmlrpc\.php) 1;`,
			`~*^/(phpmyadmin|pma|adminer\.php)(/|$) 1;`,
			`~*^/(actuator|vendor/phpunit)(/|$) 1;`,
			`~*^/cgi-bin/\.%2e 1;`,
			`~*^/secret\.bak($|/) 1;`,
			`~*^/custom/admin/ 1;`,
			"log_format guardlab_sec escape=json",
			`"$uri"`,
			"limit_conn_zone $binary_remote_addr zone=gl_conn:4m;",
			"limit_req_status 429;",
			"limit_conn_status 429;",
			"rate=20r/s;",
			"rate=5r/s;",
			"rate=12r/s;",
		} {
			if !strings.Contains(files.HTTPConf, want) {
				t.Errorf("HTTPConf missing %q:\n%s", want, files.HTTPConf)
			}
		}

		// Ensure zone names are distinct (3 limit-enabled sites -> 3 limit_req_zone lines).
		if got := strings.Count(files.HTTPConf, "limit_req_zone "); got != 3 {
			t.Errorf("expected 3 limit_req_zone directives, got %d:\n%s", got, files.HTTPConf)
		}

		// Privacy and excluded scope assertions on both files.
		combined := files.HTTPConf + "\n" + files.SitesConf
		for _, forbidden := range []string{
			"$request_uri",
			"$args",
			"$http_authorization",
			"$http_cookie",
			"set_real_ip_from",
			"auth_basic",
			"stream",
		} {
			if strings.Contains(combined, forbidden) {
				t.Errorf("rendered nginx config must not contain %q", forbidden)
			}
		}

		// Sites conf assertions
		for _, want := range []string{
			"ssl_reject_handshake on;",
			"return 444;",
			"listen [fe80::1]:9443 ssl;",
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
			"burst=60 nodelay;",
			"limit_conn gl_conn 30;",
			"burst=15 nodelay;",
			"limit_conn gl_conn 10;",
			"burst=25 nodelay;",
			"limit_conn gl_conn 8;",
			"client_max_body_size 0;",
			"proxy_read_timeout 300s;",
			"syslog:server=unix:/var/run/guardlab/nginx.sock,tag=guardlab_sec,nohostname guardlab_sec if=$gl_sec_log;",
		} {
			if !strings.Contains(files.SitesConf, want) {
				t.Errorf("SitesConf missing %q:\n%s", want, files.SitesConf)
			}
		}
		if got := strings.Count(files.SitesConf, "limit_req zone="); got != 3 {
			t.Errorf("expected 3 limit_req directives (off site omitted), got %d", got)
		}
		if got := strings.Count(files.SitesConf, "X-Frame-Options"); got != 3 {
			t.Errorf("expected 3 X-Frame-Options headers (DENY + 2x SAMEORIGIN, off omitted), got %d", got)
		}
	})

	t.Run("linkage_disabled_omits_syslog", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.Linkage.Enabled = false
		sHTTP := validBaseSite("h")
		sHTTP.ListenPort = 8080
		sHTTP.TLS = false
		cfg.Sites = []config.SiteConfig{sHTTP}

		files, err := ValidateAndRender(cfg, validBaseLuci(), "/var/run/guardlab/nginx.sock", noopValidateCert)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(files.HTTPConf, "syslog:") || strings.Contains(files.SitesConf, "syslog:") {
			t.Errorf("expected zero syslog lines when linkage disabled:\n%s", files.SitesConf)
		}
	})

	t.Run("render_nginx_uci_contract", func(t *testing.T) {
		orig := `config main 'global'
	option uci_enable 'true'

config server '_lan'
	list listen '443 ssl default_server'
	list listen '[::]:443 ssl default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
	option uci_manage_ssl 'self-signed'
	option ssl_certificate '/etc/nginx/conf.d/_lan.crt'
	option ssl_certificate_key '/etc/nginx/conf.d/_lan.key'
	option ssl_session_cache 'shared:SSL:32k'
	option ssl_session_timeout '64m'

config server '_redirect2ssl'
	list listen '80'
	option server_name '_redirect2ssl'
	option return '302 https://$host$request_uri'

config server 'custom_keep'
	list listen '127.0.0.1:9001'
	option server_name 'local'
`
		// Disable HTTPS -> strip uci_manage_ssl, ssl_certificate*, ssl_session_*, _redirect2ssl.
		// IPv6 ListenIP must be bracketed.
		httpOnly := config.LuciEntryConfig{
			ListenIP:    "fe80::1",
			HTTPEnabled: true,
			HTTPPort:    80,
			LanOnly:     true,
		}
		out, err := RenderNginxUCI(httpOnly, orig)
		if err != nil {
			t.Fatalf("RenderNginxUCI httpOnly failed: %v", err)
		}
		for _, want := range []string{
			"config main 'global'",
			"option uci_enable 'true'",
			"list listen '[fe80::1]:80 default_server'",
			"list server_name '_lan'",
			"list include 'restrict_locally'",
			"list include 'conf.d/*.locations'",
			"config server 'custom_keep'",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("httpOnly UCI missing %q:\n%s", want, out)
			}
		}
		for _, forbidden := range []string{
			"uci_manage_ssl",
			"ssl_certificate",
			"ssl_session_",
			"_redirect2ssl",
		} {
			if strings.Contains(out, forbidden) {
				t.Errorf("httpOnly UCI must not contain %q:\n%s", forbidden, out)
			}
		}

		// Enable HTTP+HTTPS+Redirect+IPv6 wildcard -> adds _redirect2ssl and [::] listens.
		dualRedirect := config.LuciEntryConfig{
			ListenIP:      "",
			IPv6:          true,
			HTTPEnabled:   true,
			HTTPPort:      80,
			HTTPSEnabled:  true,
			HTTPSPort:     8443,
			CertPath:      "/etc/ssl/acme/router.fullchain.crt",
			KeyPath:       "/etc/ssl/acme/router.key",
			RedirectHTTPS: true,
			LanOnly:       false,
		}
		out2, err := RenderNginxUCI(dualRedirect, orig)
		if err != nil {
			t.Fatalf("RenderNginxUCI dualRedirect failed: %v", err)
		}
		for _, want := range []string{
			"list listen '8443 ssl default_server'",
			"list listen '[::]:8443 ssl default_server'",
			"list server_name '_lan'",
			"list include 'conf.d/*.locations'",
			"option ssl_certificate '/etc/ssl/acme/router.fullchain.crt'",
			"option ssl_certificate_key '/etc/ssl/acme/router.key'",
			"config server '_redirect2ssl'",
			"list listen '80'",
			"list listen '[::]:80'",
			"302 https://$host:8443$request_uri",
		} {
			if !strings.Contains(out2, want) {
				t.Errorf("dualRedirect UCI missing %q:\n%s", want, out2)
			}
		}
		if strings.Contains(out2, "restrict_locally") || strings.Contains(out2, "uci_manage_ssl") {
			t.Errorf("dualRedirect UCI must omit restrict_locally and uci_manage_ssl:\n%s", out2)
		}
	})

	t.Run("specific_ipv6_round_trip", func(t *testing.T) {
		orig := `config main 'global'
	option uci_enable 'true'

config server '_lan'
	list listen '[fd00::1]:80 default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
`
		parsed, err := config.ParseNginxUCI(strings.NewReader(orig))
		if err != nil {
			t.Fatalf("ParseNginxUCI failed: %v", err)
		}
		rendered, err := RenderNginxUCI(parsed, orig)
		if err != nil {
			t.Fatalf("RenderNginxUCI failed: %v", err)
		}
		if !strings.Contains(rendered, "list listen '[fd00::1]:80 default_server'") {
			t.Errorf("expected specific IPv6 listen line preserved:\n%s", rendered)
		}
		if strings.Contains(rendered, "list listen '80 default_server'") || strings.Contains(rendered, "list listen '[::]:80 default_server'") {
			t.Errorf("specific IPv6 must not widen to wildcard listeners:\n%s", rendered)
		}
		reparsed, err := config.ParseNginxUCI(strings.NewReader(rendered))
		if err != nil {
			t.Fatalf("re-ParseNginxUCI failed: %v", err)
		}
		if reparsed != parsed {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", reparsed, parsed)
		}
	})
}

func TestApplySitesRollbackAndBootSafe(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	bakDir := filepath.Join(dir, "bak")
	errPath := filepath.Join(dir, "nginx_last_error.json")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}

	origHTTP := "# original http\n"
	origSites := "# original sites\n"
	httpPath := filepath.Join(confDir, "guardlab-http.conf")
	sitesPath := filepath.Join(confDir, "guardlab-sites.conf")
	if err := os.WriteFile(httpPath, []byte(origHTTP), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sitesPath, []byte(origSites), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := validBaseConfig()
	cfg.Sites = []config.SiteConfig{validBaseSite("nas")}
	luci := validBaseLuci()

	t.Run("test_failure_rolls_back_and_records_error", func(t *testing.T) {
		reloadCalled := false
		opts := ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest: func(string) error {
				return errors.New("nginx: invalid directive")
			},
			RunReload: func() error {
				reloadCalled = true
				return nil
			},
		}

		err := ApplySites(cfg, luci, opts)
		if err == nil {
			t.Fatalf("expected error on failing RunTest")
		}
		if reloadCalled {
			t.Errorf("RunReload must not be called on failed RunTest")
		}
		gotHTTP, _ := os.ReadFile(httpPath)
		gotSites, _ := os.ReadFile(sitesPath)
		if string(gotHTTP) != origHTTP || string(gotSites) != origSites {
			t.Errorf("expected byte-for-byte rollback, got HTTP=%q SITES=%q", gotHTTP, gotSites)
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "test" || !strings.Contains(le.Message, "invalid directive") {
			t.Errorf("unexpected LastError: %+v", le)
		}
	})

	t.Run("boot_safe_returns_nil_and_writes_error", func(t *testing.T) {
		reloadCalled := false
		opts := ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			BootSafe:     true,
			ValidateCert: noopValidateCert,
			RunTest: func(string) error {
				return errors.New("boot test failure")
			},
			RunReload: func() error {
				reloadCalled = true
				return nil
			},
		}

		if err := ApplySites(cfg, luci, opts); err != nil {
			t.Fatalf("BootSafe must return nil on RunTest failure, got %v", err)
		}
		if reloadCalled {
			t.Errorf("RunReload must not be called on failed BootSafe RunTest")
		}
		gotHTTP, _ := os.ReadFile(httpPath)
		gotSites, _ := os.ReadFile(sitesPath)
		if string(gotHTTP) != origHTTP || string(gotSites) != origSites {
			t.Errorf("expected byte-for-byte rollback in BootSafe mode")
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "test" || !strings.Contains(le.Message, "boot test failure") {
			t.Errorf("unexpected LastError in BootSafe mode: %+v", le)
		}
	})

	t.Run("boot_safe_validation_error_returns_nil", func(t *testing.T) {
		badCfg := validBaseConfig()
		badSite := validBaseSite("bad")
		badSite.Domains = []string{"bad;domain"}
		badCfg.Sites = []config.SiteConfig{badSite}

		opts := ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			BootSafe:     true,
			ValidateCert: noopValidateCert,
		}
		if err := ApplySites(badCfg, luci, opts); err != nil {
			t.Fatalf("BootSafe must return nil on validation error, got %v", err)
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "validate" {
			t.Errorf("expected validate LastError, got %+v", le)
		}
	})

	t.Run("reload_failure_rolls_back_and_records_error", func(t *testing.T) {
		opts := ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest:      func(string) error { return nil },
			RunReload:    func() error { return errors.New("reload failed") },
		}
		if err := ApplySites(cfg, luci, opts); err == nil {
			t.Fatalf("expected error on failing RunReload")
		}
		gotHTTP, _ := os.ReadFile(httpPath)
		gotSites, _ := os.ReadFile(sitesPath)
		if string(gotHTTP) != origHTTP || string(gotSites) != origSites {
			t.Errorf("expected byte-for-byte rollback on reload failure, got HTTP=%q SITES=%q", gotHTTP, gotSites)
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "reload" || !strings.Contains(le.Message, "reload failed") {
			t.Errorf("unexpected LastError on reload failure: %+v", le)
		}
	})

	t.Run("boot_safe_reload_failure_rolls_back_and_returns_nil", func(t *testing.T) {
		opts := ApplyOptions{
			ConfDir:      confDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			BootSafe:     true,
			ValidateCert: noopValidateCert,
			RunTest:      func(string) error { return nil },
			RunReload:    func() error { return errors.New("boot reload failed") },
		}
		if err := ApplySites(cfg, luci, opts); err != nil {
			t.Fatalf("BootSafe must return nil on reload failure, got %v", err)
		}
		gotHTTP, _ := os.ReadFile(httpPath)
		gotSites, _ := os.ReadFile(sitesPath)
		if string(gotHTTP) != origHTTP || string(gotSites) != origSites {
			t.Errorf("expected byte-for-byte rollback on BootSafe reload failure, got HTTP=%q SITES=%q", gotHTTP, gotSites)
		}
		le := ReadLastError(errPath)
		if le == nil || le.Stage != "reload" || !strings.Contains(le.Message, "boot reload failed") {
			t.Errorf("unexpected LastError on BootSafe reload failure: %+v", le)
		}
	})

	t.Run("success_clears_error_and_reloads", func(t *testing.T) {
		reloadCalled := false
		opts := ApplyOptions{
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
		}
		if err := ApplySites(cfg, luci, opts); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !reloadCalled {
			t.Errorf("expected RunReload to be called")
		}
		if le := ReadLastError(errPath); le != nil {
			t.Errorf("expected ErrorPath cleared on success, got %+v", le)
		}
		gotSites, _ := os.ReadFile(sitesPath)
		if !strings.Contains(string(gotSites), "nas.example.com") {
			t.Errorf("expected rendered site written to disk")
		}
	})

	t.Run("rollback_removes_newly_created_files", func(t *testing.T) {
		emptyDir := filepath.Join(dir, "empty-conf.d")
		if err := os.MkdirAll(emptyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		opts := ApplyOptions{
			ConfDir:      emptyDir,
			BackupDir:    bakDir,
			ErrorPath:    errPath,
			SockPath:     "/var/run/guardlab/nginx.sock",
			ValidateCert: noopValidateCert,
			RunTest:      func(string) error { return errors.New("boom") },
		}
		if err := ApplySites(cfg, luci, opts); err == nil {
			t.Fatalf("expected error on failing RunTest")
		}
		for _, name := range []string{"guardlab-http.conf", "guardlab-sites.conf"} {
			if _, err := os.Stat(filepath.Join(emptyDir, name)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("expected %s removed on rollback, stat err=%v", name, err)
			}
		}
	})
}

func TestApplyLuciEntryRollback(t *testing.T) {
	dir := t.TempDir()
	uciPath := filepath.Join(dir, "nginx")
	bakDir := filepath.Join(dir, "bak")
	origUCI := `config main 'global'
	option uci_enable 'true'

config server '_lan'
	list listen '192.168.18.1:80 default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
`
	if err := os.WriteFile(uciPath, []byte(origUCI), 0o600); err != nil {
		t.Fatal(err)
	}

	site := validBaseSite("nas")
	site.ListenPort = 8443

	t.Run("port_collision_rejected_before_disk", func(t *testing.T) {
		entry := config.LuciEntryConfig{
			ListenIP:     "192.168.18.1",
			HTTPEnabled:  true,
			HTTPPort:     80,
			HTTPSEnabled: true,
			HTTPSPort:    8443,
			CertPath:     "/etc/ssl/acme/lan.crt",
			KeyPath:      "/etc/ssl/acme/lan.key",
			LanOnly:      true,
		}
		touched := false
		opts := ApplyOptions{
			BackupDir:    bakDir,
			NginxUCIPath: uciPath,
			ValidateCert: noopValidateCert,
			RunInitLan:   func() error { touched = true; return nil },
			RunTest:      func(string) error { touched = true; return nil },
			RunReload:    func() error { touched = true; return nil },
		}
		if err := ApplyLuciEntry(entry, []config.SiteConfig{site}, opts); err == nil {
			t.Fatalf("expected port collision error")
		}
		if touched {
			t.Errorf("callbacks must not run on port collision")
		}
		got, _ := os.ReadFile(uciPath)
		if string(got) != origUCI {
			t.Errorf("UCI file must remain untouched on port collision")
		}
	})

	t.Run("test_failure_restores_uci_and_runs_init_lan", func(t *testing.T) {
		entry := config.LuciEntryConfig{
			ListenIP:    "192.168.18.1",
			HTTPEnabled: true,
			HTTPPort:    8080,
			LanOnly:     true,
		}
		initLanCalls := 0
		reloadCalls := 0
		var uciDuringTest string
		var uciOnRollback string

		opts := ApplyOptions{
			BackupDir:    bakDir,
			NginxUCIPath: uciPath,
			ValidateCert: noopValidateCert,
			RunInitLan: func() error {
				initLanCalls++
				if initLanCalls == 2 {
					b, _ := os.ReadFile(uciPath)
					uciOnRollback = string(b)
				}
				return nil
			},
			RunTest: func(string) error {
				b, _ := os.ReadFile(uciPath)
				uciDuringTest = string(b)
				return errors.New("bad uci")
			},
			RunReload: func() error {
				reloadCalls++
				return nil
			},
		}

		if err := ApplyLuciEntry(entry, []config.SiteConfig{site}, opts); err == nil {
			t.Fatalf("expected error on failing RunTest")
		}
		if !strings.Contains(uciDuringTest, "192.168.18.1:8080") {
			t.Errorf("expected new UCI written before RunTest, got:\n%s", uciDuringTest)
		}
		if initLanCalls != 2 {
			t.Errorf("expected RunInitLan called twice (apply + rollback), got %d", initLanCalls)
		}
		if uciOnRollback != origUCI {
			t.Errorf("expected UCI already restored before rollback RunInitLan")
		}
		if reloadCalls != 0 {
			t.Errorf("RunReload must not be called on failed RunTest")
		}
		got, _ := os.ReadFile(uciPath)
		if string(got) != origUCI {
			t.Errorf("expected byte-for-byte restore of /etc/config/nginx, got:\n%s", got)
		}
	})

	t.Run("success_updates_uci_and_reloads", func(t *testing.T) {
		entry := config.LuciEntryConfig{
			ListenIP:    "192.168.18.1",
			HTTPEnabled: true,
			HTTPPort:    8081,
			LanOnly:     true,
		}
		initLanCalls := 0
		reloadCalls := 0
		opts := ApplyOptions{
			BackupDir:    bakDir,
			NginxUCIPath: uciPath,
			ValidateCert: noopValidateCert,
			RunInitLan:   func() error { initLanCalls++; return nil },
			RunTest:      func(string) error { return nil },
			RunReload:    func() error { reloadCalls++; return nil },
		}
		if err := ApplyLuciEntry(entry, []config.SiteConfig{site}, opts); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if initLanCalls != 1 || reloadCalls != 1 {
			t.Errorf("expected initLan=1 reload=1, got %d/%d", initLanCalls, reloadCalls)
		}
		got, _ := os.ReadFile(uciPath)
		if !strings.Contains(string(got), "192.168.18.1:8081 default_server") {
			t.Errorf("expected updated UCI, got:\n%s", got)
		}
	})
}
