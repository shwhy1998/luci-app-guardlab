package nginxgen

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardlab/internal/certs"
	"guardlab/internal/config"
)

const (
	defaultSockPath      = "/var/run/guardlab/nginx.sock"
	defaultNginxConfPath = "/etc/nginx/uci.conf"
	httpConfName         = "guardlab-http.conf"
	sitesConfName        = "guardlab-sites.conf"
	httpPlaceholder      = "# Managed by GuardLab. No enabled proxy sites.\n"
	sitesPlaceholder     = "# Managed by GuardLab. No enabled proxy sites.\n"
	maxErrorMsgBytes     = 4096
)

var (
	domainRe      = regexp.MustCompile(`^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	hostLabelRe   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	upstreamRe    = regexp.MustCompile(`^https?://(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?(?:/[A-Za-z0-9._/-]*)?$`)
	probePathRe   = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	maxBodySizeRe = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,9}[kKmMgG]?)$`)
	safePathRe    = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)
)

// Files holds rendered nginx drop-in configuration contents.
type Files struct {
	HTTPConf  string
	SitesConf string
}

// ApplyOptions configures disk writes, validation hooks, and rollback behavior.
type ApplyOptions struct {
	ConfDir      string
	BackupDir    string
	NginxUCIPath string
	ErrorPath    string
	SockPath     string
	BootSafe     bool
	RunTest      func(confPath string) error
	RunReload    func() error
	RunInitLan   func() error
	ValidateCert func(certPath, keyPath string) error
}

// LastError records the most recent validation, test, or reload failure.
type LastError struct {
	Time    string `json:"time"`
	Stage   string `json:"stage"`
	Message string `json:"message"`
}

type validatedSite struct {
	cfg             config.SiteConfig
	bind            string
	isV6            bool
	isWildcardV4    bool
	bindsWildcardV6 bool
	maxBodySize     string
	readTimeout     int
	allowCIDRs      []string
	denyCIDRs       []string
	limitZone       string
	limitRate       int
	limitBurst      int
	limitConn       int
}

type fallbackKey struct {
	bind string
	port int
	tls  bool
}

type fallbackEntry struct {
	enabled bool
	ipv6    bool
}

type fileBackup struct {
	path    string
	bakPath string
	perm    os.FileMode
	existed bool
	data    []byte
}

func defaultValidateCert(certPath, keyPath string) error {
	_, err := certs.ValidatePair(certPath, keyPath)
	return err
}

func defaultRunTest(confPath string) error {
	cmd := exec.Command("nginx", "-t", "-c", confPath, "-g", "daemon off;")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// ValidateAndRender validates guardlab proxy sites, LuCI port isolation,
// and linkage paths, then renders guardlab-http.conf and guardlab-sites.conf.
func ValidateAndRender(cfg config.Config, luci config.LuciEntryConfig, sockPath string, validateCert func(string, string) error) (Files, error) {
	if validateCert == nil {
		validateCert = defaultValidateCert
	}
	if sockPath == "" {
		sockPath = defaultSockPath
	}
	if cfg.Linkage.Enabled {
		if err := validateSafePath(sockPath, "socket"); err != nil {
			return Files{}, err
		}
	}

	extraProbes, err := validateExtraProbePaths(cfg.Linkage.ExtraProbePaths)
	if err != nil {
		return Files{}, err
	}

	reserved := make(map[int]string)
	if luci.HTTPEnabled && luci.HTTPPort > 0 {
		reserved[luci.HTTPPort] = "HTTP"
	}
	if luci.HTTPSEnabled && luci.HTTPSPort > 0 {
		reserved[luci.HTTPSPort] = "HTTPS"
	}

	var enabled []validatedSite
	for _, s := range cfg.Sites {
		if !s.Enabled {
			continue
		}
		vs, err := validateSite(s, reserved, validateCert)
		if err != nil {
			return Files{}, fmt.Errorf("site %q: %w", s.ID, err)
		}
		enabled = append(enabled, vs)
	}

	if err := checkSiteConflicts(enabled); err != nil {
		return Files{}, err
	}

	if len(enabled) == 0 {
		return Files{
			HTTPConf:  httpPlaceholder,
			SitesConf: sitesPlaceholder,
		}, nil
	}

	return Files{
		HTTPConf:  renderHTTPConf(enabled, extraProbes),
		SitesConf: renderSitesConf(enabled, cfg.Linkage.Enabled, sockPath),
	}, nil
}

func validateSite(s config.SiteConfig, reserved map[int]string, validateCert func(string, string) error) (validatedSite, error) {
	vs := validatedSite{cfg: s}

	if s.ListenPort < 1 || s.ListenPort > 65535 {
		return vs, fmt.Errorf("invalid listen_port: %d", s.ListenPort)
	}
	if kind, clash := reserved[s.ListenPort]; clash {
		return vs, fmt.Errorf("listen_port %d conflicts with LuCI %s port", s.ListenPort, kind)
	}

	if s.ListenIP != "" {
		addr, err := netip.ParseAddr(s.ListenIP)
		if err != nil || addr.Zone() != "" {
			return vs, fmt.Errorf("invalid listen_ip: %q", s.ListenIP)
		}
	}
	vs.bind, vs.isV6, vs.isWildcardV4, vs.bindsWildcardV6 = canonicalListenBind(s.ListenIP, s.IPv6)

	if len(s.Domains) == 0 {
		return vs, errors.New("at least one domain is required")
	}
	seenDomains := make(map[string]bool, len(s.Domains))
	for _, d := range s.Domains {
		if err := validateDomain(d); err != nil {
			return vs, err
		}
		low := strings.ToLower(d)
		if seenDomains[low] {
			return vs, fmt.Errorf("duplicate domain in site: %q", d)
		}
		seenDomains[low] = true
	}

	if err := validateUpstream(s.Upstream); err != nil {
		return vs, err
	}

	maxBody := s.MaxBodySize
	if maxBody == "" {
		maxBody = "64m"
	}
	if !maxBodySizeRe.MatchString(maxBody) {
		return vs, fmt.Errorf("invalid max_body_size: %q", s.MaxBodySize)
	}
	vs.maxBodySize = maxBody

	readTimeout := s.ReadTimeout
	if readTimeout == 0 {
		readTimeout = 120
	}
	if readTimeout < 10 || readTimeout > 3600 {
		return vs, fmt.Errorf("invalid read_timeout: %d (must be 10..3600)", s.ReadTimeout)
	}
	vs.readTimeout = readTimeout

	switch s.AccessScope {
	case "public", "lan_only", "allowlist_only":
	default:
		return vs, fmt.Errorf("invalid access_scope: %q", s.AccessScope)
	}

	switch s.XFrameOptions {
	case "SAMEORIGIN", "DENY", "off":
	default:
		return vs, fmt.Errorf("invalid x_frame_options: %q", s.XFrameOptions)
	}

	switch s.LimitMode {
	case "off":
	case "relaxed":
		vs.limitZone = zoneName(s.ID)
		vs.limitRate = 20
		vs.limitBurst = 60
		vs.limitConn = 30
	case "strict":
		vs.limitZone = zoneName(s.ID)
		vs.limitRate = 5
		vs.limitBurst = 15
		vs.limitConn = 10
	case "custom":
		if s.LimitRate < 1 || s.LimitRate > 1000 {
			return vs, fmt.Errorf("invalid limit_rate: %d (must be 1..1000)", s.LimitRate)
		}
		if s.LimitBurst < 1 || s.LimitBurst > 5000 {
			return vs, fmt.Errorf("invalid limit_burst: %d (must be 1..5000)", s.LimitBurst)
		}
		if s.LimitConn < 1 || s.LimitConn > 1000 {
			return vs, fmt.Errorf("invalid limit_conn: %d (must be 1..1000)", s.LimitConn)
		}
		vs.limitZone = zoneName(s.ID)
		vs.limitRate = s.LimitRate
		vs.limitBurst = s.LimitBurst
		vs.limitConn = s.LimitConn
	default:
		return vs, fmt.Errorf("invalid limit_mode: %q", s.LimitMode)
	}

	for _, raw := range s.AllowCIDRs {
		c, err := validateCIDR(raw)
		if err != nil {
			return vs, fmt.Errorf("invalid allow_cidrs entry: %w", err)
		}
		vs.allowCIDRs = append(vs.allowCIDRs, c)
	}
	for _, raw := range s.DenyCIDRs {
		c, err := validateCIDR(raw)
		if err != nil {
			return vs, fmt.Errorf("invalid deny_cidrs entry: %w", err)
		}
		vs.denyCIDRs = append(vs.denyCIDRs, c)
	}
	if s.AccessScope == "allowlist_only" && len(vs.allowCIDRs) == 0 {
		return vs, errors.New("allowlist_only requires at least one allow_cidrs entry")
	}

	if s.TLS {
		if err := validateSafePath(s.CertPath, "certificate"); err != nil {
			return vs, err
		}
		if err := validateSafePath(s.KeyPath, "key"); err != nil {
			return vs, err
		}
		if err := validateCert(s.CertPath, s.KeyPath); err != nil {
			return vs, fmt.Errorf("TLS certificate validation failed: %w", err)
		}
	}

	return vs, nil
}

func checkSiteConflicts(sites []validatedSite) error {
	for i := 0; i < len(sites); i++ {
		for j := i + 1; j < len(sites); j++ {
			a, b := sites[i], sites[j]
			if a.cfg.ListenPort != b.cfg.ListenPort {
				continue
			}
			if !bindingsOverlap(a, b) {
				continue
			}
			if a.cfg.TLS != b.cfg.TLS {
				return fmt.Errorf("TLS mismatch between sites %q and %q on port %d", a.cfg.ID, b.cfg.ID, a.cfg.ListenPort)
			}
			domSet := make(map[string]bool, len(a.cfg.Domains))
			for _, d := range a.cfg.Domains {
				domSet[strings.ToLower(d)] = true
			}
			for _, d := range b.cfg.Domains {
				if domSet[strings.ToLower(d)] {
					return fmt.Errorf("conflicting domain %q on port %d between sites %q and %q", d, a.cfg.ListenPort, a.cfg.ID, b.cfg.ID)
				}
			}
		}
	}
	return nil
}

func canonicalListenBind(ip string, ipv6 bool) (bind string, isV6 bool, isWildcardV4 bool, bindsWildcardV6 bool) {
	if ip == "" {
		return "", false, true, ipv6
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip, false, false, false
	}
	if addr.Is4() {
		if addr.IsUnspecified() {
			return "", false, true, false
		}
		return addr.String(), false, false, false
	}
	if addr.IsUnspecified() {
		return "::", true, false, true
	}
	return addr.String(), true, false, false
}

func bindingsOverlap(a, b validatedSite) bool {
	if a.bind == b.bind {
		return true
	}
	if (a.isWildcardV4 && !b.isV6) || (b.isWildcardV4 && !a.isV6) {
		return true
	}
	if (a.bindsWildcardV6 && b.isV6) || (b.bindsWildcardV6 && a.isV6) {
		return true
	}
	return false
}

func validateDomain(d string) error {
	if d == "" || len(d) > 253 {
		return fmt.Errorf("invalid domain: %q", d)
	}
	if !domainRe.MatchString(d) {
		return fmt.Errorf("invalid domain: %q", d)
	}
	return nil
}

func validateUpstream(raw string) error {
	if raw == "" || len(raw) > 512 {
		return fmt.Errorf("invalid upstream: %q", raw)
	}
	if !upstreamRe.MatchString(raw) {
		return fmt.Errorf("invalid upstream: %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid upstream %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid upstream: %q", raw)
	}
	if strings.Contains(u.Path, "..") {
		return fmt.Errorf("invalid upstream path: %q", raw)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("invalid upstream host: %q", raw)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("invalid upstream host: %q", raw)
		}
	} else {
		for _, label := range strings.Split(host, ".") {
			if !hostLabelRe.MatchString(label) {
				return fmt.Errorf("invalid upstream host: %q", raw)
			}
		}
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid upstream port: %q", raw)
		}
	}
	return nil
}

func validateExtraProbePaths(paths []string) ([]string, error) {
	seen := make(map[string]bool, len(paths))
	var out []string
	for _, p := range paths {
		if len(p) > 128 || !probePathRe.MatchString(p) || strings.Contains(p, "..") || strings.Contains(p, "//") {
			return nil, fmt.Errorf("invalid extra_probe_paths entry: %q", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func validateCIDR(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%q", raw)
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil || p.Addr().Zone() != "" {
			return "", fmt.Errorf("%q", raw)
		}
		return p.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return "", fmt.Errorf("%q", raw)
	}
	return addr.String(), nil
}

func validateSafePath(p, label string) error {
	if p == "" || len(p) > 512 {
		return fmt.Errorf("invalid %s path: %q", label, p)
	}
	if !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || !safePathRe.MatchString(p) {
		return fmt.Errorf("invalid %s path: %q", label, p)
	}
	return nil
}

func formatListenAddr(ip string, port int) string {
	if ip == "" {
		return strconv.Itoa(port)
	}
	addr, err := netip.ParseAddr(ip)
	if err == nil && addr.Is6() {
		return fmt.Sprintf("[%s]:%d", addr.String(), port)
	}
	if err == nil {
		return fmt.Sprintf("%s:%d", addr.String(), port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func zoneName(id string) string {
	var b strings.Builder
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	clean := strings.Trim(b.String(), "_")
	if len(clean) > 16 {
		clean = clean[:16]
	}
	if clean == "" {
		clean = "site"
	}
	sum := sha256.Sum256([]byte(id))
	return fmt.Sprintf("gl_req_%s_%s", clean, hex.EncodeToString(sum[:4]))
}

func renderHTTPConf(sites []validatedSite, extraProbes []string) string {
	var b strings.Builder
	b.WriteString("# Managed by GuardLab. Do not edit manually.\n")
	b.WriteString("server_tokens off;\n\n")

	b.WriteString("map $status $gl_sec_log {\n")
	b.WriteString("    ~^[123] 0;\n")
	b.WriteString("    default 1;\n")
	b.WriteString("}\n\n")

	b.WriteString("map $http_upgrade $gl_conn_upgrade {\n")
	b.WriteString("    default upgrade;\n")
	b.WriteString("    '' close;\n")
	b.WriteString("}\n\n")

	b.WriteString("map $uri $gl_probe_hit {\n")
	b.WriteString("    default 0;\n")
	b.WriteString("    ~*^/\\.env($|[/.]) 1;\n")
	b.WriteString("    ~*^/\\.(git|svn|hg)(/|$) 1;\n")
	b.WriteString("    ~*^/(wp-login\\.php|wp-admin(/|$)|xmlrpc\\.php) 1;\n")
	b.WriteString("    ~*^/(phpmyadmin|pma|adminer\\.php)(/|$) 1;\n")
	b.WriteString("    ~*^/(actuator|vendor/phpunit)(/|$) 1;\n")
	b.WriteString("    ~*^/cgi-bin/\\.%2e 1;\n")
	for _, p := range extraProbes {
		escaped := regexp.QuoteMeta(p)
		if strings.HasSuffix(p, "/") {
			fmt.Fprintf(&b, "    ~*^%s 1;\n", escaped)
		} else {
			fmt.Fprintf(&b, "    ~*^%s($|/) 1;\n", escaped)
		}
	}
	b.WriteString("}\n\n")

	b.WriteString("log_format guardlab_sec escape=json\n")
	b.WriteString("    '{\"ip\":\"$remote_addr\",\"host\":\"$host\",\"port\":\"$server_port\",'\n")
	b.WriteString("    '\"status\":$status,\"method\":\"$request_method\",\"uri\":\"$uri\",'\n")
	b.WriteString("    '\"probe\":$gl_probe_hit,\"limit\":\"$limit_req_status\"}';\n\n")

	b.WriteString("limit_conn_zone $binary_remote_addr zone=gl_conn:4m;\n")
	b.WriteString("limit_req_status 429;\n")
	b.WriteString("limit_conn_status 429;\n")

	seenZones := make(map[string]bool)
	for _, s := range sites {
		if s.limitZone == "" || seenZones[s.limitZone] {
			continue
		}
		seenZones[s.limitZone] = true
		fmt.Fprintf(&b, "limit_req_zone $binary_remote_addr zone=%s:1m rate=%dr/s;\n", s.limitZone, s.limitRate)
	}
	return b.String()
}

func renderSitesConf(sites []validatedSite, linkageEnabled bool, sockPath string) string {
	var b strings.Builder
	b.WriteString("# Managed by GuardLab. Do not edit manually.\n")

	fallbacks := make(map[fallbackKey]*fallbackEntry)
	for _, s := range sites {
		k := fallbackKey{bind: s.bind, port: s.cfg.ListenPort, tls: s.cfg.TLS}
		fe, ok := fallbacks[k]
		if !ok {
			fe = &fallbackEntry{}
			fallbacks[k] = fe
		}
		if s.cfg.SNIFallback {
			fe.enabled = true
		}
		if s.cfg.ListenIP == "" && s.cfg.IPv6 {
			fe.ipv6 = true
		}
	}

	var keys []fallbackKey
	for k, fe := range fallbacks {
		if fe.enabled {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].port != keys[j].port {
			return keys[i].port < keys[j].port
		}
		if keys[i].bind != keys[j].bind {
			return keys[i].bind < keys[j].bind
		}
		return !keys[i].tls && keys[j].tls
	})

	syslogLine := fmt.Sprintf("syslog:server=unix:%s,tag=guardlab_sec,nohostname guardlab_sec if=$gl_sec_log;", sockPath)

	for _, k := range keys {
		fe := fallbacks[k]
		sslTok := ""
		if k.tls {
			sslTok = " ssl"
		}
		b.WriteString("\nserver {\n")
		fmt.Fprintf(&b, "    listen %s%s default_server;\n", formatListenAddr(k.bind, k.port), sslTok)
		if k.bind == "" && fe.ipv6 {
			fmt.Fprintf(&b, "    listen [::]:%d%s default_server;\n", k.port, sslTok)
		}
		b.WriteString("    server_name _;\n")
		if k.tls {
			b.WriteString("    ssl_reject_handshake on;\n")
		} else {
			if linkageEnabled {
				fmt.Fprintf(&b, "    access_log %s\n", syslogLine)
			}
			b.WriteString("    return 444;\n")
		}
		b.WriteString("}\n")
	}

	for _, s := range sites {
		sslTok := ""
		if s.cfg.TLS {
			sslTok = " ssl"
		}
		b.WriteString("\nserver {\n")
		fmt.Fprintf(&b, "    listen %s%s;\n", formatListenAddr(s.cfg.ListenIP, s.cfg.ListenPort), sslTok)
		if s.cfg.ListenIP == "" && s.cfg.IPv6 {
			fmt.Fprintf(&b, "    listen [::]:%d%s;\n", s.cfg.ListenPort, sslTok)
		}
		fmt.Fprintf(&b, "    server_name %s;\n", strings.Join(s.cfg.Domains, " "))

		if s.cfg.TLS {
			fmt.Fprintf(&b, "    ssl_certificate %s;\n", s.cfg.CertPath)
			fmt.Fprintf(&b, "    ssl_certificate_key %s;\n", s.cfg.KeyPath)
			b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
			b.WriteString("    ssl_session_cache shared:GL_SSL:10m;\n")
			b.WriteString("    ssl_session_timeout 1d;\n")
			b.WriteString("    ssl_session_tickets off;\n")
			b.WriteString("    http2 on;\n")
			if s.cfg.HSTS {
				b.WriteString("    add_header Strict-Transport-Security \"max-age=31536000\" always;\n")
			}
		}

		switch s.cfg.AccessScope {
		case "public":
			for _, c := range s.allowCIDRs {
				fmt.Fprintf(&b, "    allow %s;\n", c)
			}
			for _, c := range s.denyCIDRs {
				fmt.Fprintf(&b, "    deny %s;\n", c)
			}
		case "lan_only":
			for _, c := range s.denyCIDRs {
				fmt.Fprintf(&b, "    deny %s;\n", c)
			}
			b.WriteString("    include restrict_locally;\n")
		case "allowlist_only":
			for _, c := range s.denyCIDRs {
				fmt.Fprintf(&b, "    deny %s;\n", c)
			}
			for _, c := range s.allowCIDRs {
				fmt.Fprintf(&b, "    allow %s;\n", c)
			}
			b.WriteString("    deny all;\n")
		}

		if s.cfg.SecurityHeaders {
			b.WriteString("    add_header X-Content-Type-Options \"nosniff\" always;\n")
			b.WriteString("    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n")
			if s.cfg.XFrameOptions != "off" {
				fmt.Fprintf(&b, "    add_header X-Frame-Options \"%s\" always;\n", s.cfg.XFrameOptions)
			}
		}

		if linkageEnabled {
			fmt.Fprintf(&b, "    access_log %s\n", syslogLine)
		}

		if s.cfg.ProbeBlock {
			b.WriteString("    if ($gl_probe_hit) {\n")
			b.WriteString("        return 444;\n")
			b.WriteString("    }\n")
		}

		fmt.Fprintf(&b, "    client_max_body_size %s;\n", s.maxBodySize)
		b.WriteString("    location / {\n")
		if s.limitZone != "" {
			fmt.Fprintf(&b, "        limit_req zone=%s burst=%d nodelay;\n", s.limitZone, s.limitBurst)
			fmt.Fprintf(&b, "        limit_conn gl_conn %d;\n", s.limitConn)
		}
		fmt.Fprintf(&b, "        proxy_pass %s;\n", s.cfg.Upstream)
		b.WriteString("        proxy_set_header Host $http_host;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Host $http_host;\n")
		if s.cfg.WebSocket {
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
			b.WriteString("        proxy_set_header Connection $gl_conn_upgrade;\n")
		}
		if strings.HasPrefix(s.cfg.Upstream, "https://") {
			if s.cfg.UpstreamInsecure {
				b.WriteString("        proxy_ssl_verify off;\n")
			} else {
				b.WriteString("        proxy_ssl_verify on;\n")
			}
		}
		fmt.Fprintf(&b, "        proxy_read_timeout %ds;\n", s.readTimeout)
		b.WriteString("    }\n")
		b.WriteString("}\n")
	}

	return b.String()
}

// RenderNginxUCI updates OpenWrt /etc/config/nginx so nginx._lan (and optional
// _redirect2ssl) reflect entry while preserving config main global and unrelated sections.
func RenderNginxUCI(entry config.LuciEntryConfig, origUCI string) (string, error) {
	if err := config.ValidateLuciEntry(entry); err != nil {
		return "", err
	}
	if entry.HTTPSEnabled {
		if err := validateSafePath(entry.CertPath, "certificate"); err != nil {
			return "", err
		}
		if err := validateSafePath(entry.KeyPath, "key"); err != nil {
			return "", err
		}
	}

	normalized := strings.ReplaceAll(origUCI, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	type uciSection struct {
		kind  string
		name  string
		lines []string
	}
	var preamble []string
	var sections []uciSection
	var cur *uciSection

	for _, line := range lines {
		parts := tokenizeUCI(strings.TrimSpace(line))
		if len(parts) >= 2 && parts[0] == "config" {
			if cur != nil {
				sections = append(sections, *cur)
			}
			name := ""
			if len(parts) >= 3 {
				name = parts[2]
			}
			cur = &uciSection{
				kind:  parts[1],
				name:  name,
				lines: []string{line},
			}
			continue
		}
		if cur == nil {
			preamble = append(preamble, line)
		} else {
			cur.lines = append(cur.lines, line)
		}
	}
	if cur != nil {
		sections = append(sections, *cur)
	}

	var lanExtras []string
	for _, sec := range sections {
		if sec.kind != "server" || sec.name != "_lan" {
			continue
		}
		for _, line := range sec.lines[1:] {
			parts := tokenizeUCI(strings.TrimSpace(line))
			if len(parts) < 2 {
				continue
			}
			key := parts[1]
			val := ""
			if len(parts) >= 3 {
				val = parts[2]
			}
			switch key {
			case "listen", "server_name", "uci_manage_ssl", "ssl_certificate", "ssl_certificate_key":
				continue
			case "include":
				if val == "restrict_locally" || val == "conf.d/*.locations" {
					continue
				}
			}
			if !entry.HTTPSEnabled && (strings.HasPrefix(key, "ssl_certificate") || strings.HasPrefix(key, "ssl_session_")) {
				continue
			}
			lanExtras = append(lanExtras, line)
		}
	}

	lanBlock := renderLanSection(entry, lanExtras)
	wantRedirect := entry.RedirectHTTPS && entry.HTTPEnabled && entry.HTTPSEnabled
	redirectBlock := ""
	if wantRedirect {
		redirectBlock = renderRedirectSection(entry)
	}

	var out []string
	trimmedPreamble := trimTrailingBlanks(preamble)
	if len(trimmedPreamble) > 0 {
		out = append(out, strings.Join(trimmedPreamble, "\n"))
	}

	wroteLan := false
	wroteRedirect := false
	for _, sec := range sections {
		if sec.kind == "server" && sec.name == "_lan" {
			out = append(out, lanBlock)
			wroteLan = true
			if wantRedirect && !wroteRedirect {
				out = append(out, redirectBlock)
				wroteRedirect = true
			}
			continue
		}
		if sec.kind == "server" && sec.name == "_redirect2ssl" {
			continue
		}
		trimmed := trimTrailingBlanks(sec.lines)
		if len(trimmed) > 0 {
			out = append(out, strings.Join(trimmed, "\n"))
		}
	}
	if !wroteLan {
		out = append(out, lanBlock)
	}
	if wantRedirect && !wroteRedirect {
		out = append(out, redirectBlock)
	}

	return strings.Join(out, "\n\n") + "\n", nil
}

func renderLanSection(entry config.LuciEntryConfig, extras []string) string {
	var b strings.Builder
	b.WriteString("config server '_lan'\n")
	if entry.HTTPEnabled && !entry.RedirectHTTPS {
		fmt.Fprintf(&b, "\tlist listen '%s default_server'\n", formatListenAddr(entry.ListenIP, entry.HTTPPort))
		if entry.ListenIP == "" && entry.IPv6 {
			fmt.Fprintf(&b, "\tlist listen '[::]:%d default_server'\n", entry.HTTPPort)
		}
	}
	if entry.HTTPSEnabled {
		fmt.Fprintf(&b, "\tlist listen '%s ssl default_server'\n", formatListenAddr(entry.ListenIP, entry.HTTPSPort))
		if entry.ListenIP == "" && entry.IPv6 {
			fmt.Fprintf(&b, "\tlist listen '[::]:%d ssl default_server'\n", entry.HTTPSPort)
		}
	}
	b.WriteString("\tlist server_name '_lan'\n")
	if entry.LanOnly {
		b.WriteString("\tlist include 'restrict_locally'\n")
	}
	b.WriteString("\tlist include 'conf.d/*.locations'\n")
	if entry.HTTPSEnabled {
		fmt.Fprintf(&b, "\toption ssl_certificate '%s'\n", entry.CertPath)
		fmt.Fprintf(&b, "\toption ssl_certificate_key '%s'\n", entry.KeyPath)
	}
	for _, line := range extras {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func renderRedirectSection(entry config.LuciEntryConfig) string {
	var b strings.Builder
	b.WriteString("config server '_redirect2ssl'\n")
	fmt.Fprintf(&b, "\tlist listen '%s'\n", formatListenAddr(entry.ListenIP, entry.HTTPPort))
	if entry.ListenIP == "" && entry.IPv6 {
		fmt.Fprintf(&b, "\tlist listen '[::]:%d'\n", entry.HTTPPort)
	}
	b.WriteString("\toption server_name '_redirect2ssl'\n")
	if entry.HTTPSPort == 443 {
		b.WriteString("\toption return '302 https://$host$request_uri'\n")
	} else {
		fmt.Fprintf(&b, "\toption return '302 https://$host:%d$request_uri'\n", entry.HTTPSPort)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// ApplySites validates, atomically writes guardlab-http.conf and guardlab-sites.conf,
// runs nginx -t, and rolls back on failure. Under BootSafe, failures record LastError
// and return nil so boot and firewall reloads are not blocked.
func ApplySites(cfg config.Config, luci config.LuciEntryConfig, opts ApplyOptions) error {
	files, err := ValidateAndRender(cfg, luci, opts.SockPath, opts.ValidateCert)
	if err != nil {
		writeLastError(opts.ErrorPath, "validate", err.Error())
		if opts.BootSafe {
			return nil
		}
		return err
	}

	if err := os.MkdirAll(opts.ConfDir, 0o755); err != nil {
		writeLastError(opts.ErrorPath, "write", err.Error())
		if opts.BootSafe {
			return nil
		}
		return err
	}

	httpPath := filepath.Join(opts.ConfDir, httpConfName)
	sitesPath := filepath.Join(opts.ConfDir, sitesConfName)

	backups, err := backupFiles([]string{httpPath, sitesPath}, opts.BackupDir)
	if err != nil {
		writeLastError(opts.ErrorPath, "backup", err.Error())
		if opts.BootSafe {
			return nil
		}
		return err
	}

	if err := atomicWriteFile(httpPath, []byte(files.HTTPConf), 0o644); err != nil {
		restoreBackups(backups)
		writeLastError(opts.ErrorPath, "write", err.Error())
		if opts.BootSafe {
			return nil
		}
		return err
	}
	if err := atomicWriteFile(sitesPath, []byte(files.SitesConf), 0o644); err != nil {
		restoreBackups(backups)
		writeLastError(opts.ErrorPath, "write", err.Error())
		if opts.BootSafe {
			return nil
		}
		return err
	}

	runTest := opts.RunTest
	if runTest == nil {
		runTest = defaultRunTest
	}
	if err := runTest(defaultNginxConfPath); err != nil {
		restoreBackups(backups)
		writeLastError(opts.ErrorPath, "test", err.Error())
		if opts.BootSafe {
			return nil
		}
		return fmt.Errorf("nginx config test failed (rolled back): %w", err)
	}

	clearLastError(opts.ErrorPath)
	if opts.RunReload != nil {
		if err := opts.RunReload(); err != nil {
			writeLastError(opts.ErrorPath, "reload", err.Error())
			if opts.BootSafe {
				return nil
			}
			return fmt.Errorf("nginx reload failed: %w", err)
		}
	}
	return nil
}

// ApplyLuciEntry validates port isolation and certificate pair, atomically updates
// /etc/config/nginx, regenerates uci.conf via RunInitLan, runs nginx -t, and rolls
// back /etc/config/nginx (re-running RunInitLan) on failure.
func ApplyLuciEntry(entry config.LuciEntryConfig, sites []config.SiteConfig, opts ApplyOptions) error {
	if err := config.ValidateLuciEntry(entry); err != nil {
		return err
	}
	for _, s := range sites {
		if !s.Enabled {
			continue
		}
		if entry.HTTPEnabled && s.ListenPort == entry.HTTPPort {
			return fmt.Errorf("LuCI HTTP port %d conflicts with enabled site %q", entry.HTTPPort, s.ID)
		}
		if entry.HTTPSEnabled && s.ListenPort == entry.HTTPSPort {
			return fmt.Errorf("LuCI HTTPS port %d conflicts with enabled site %q", entry.HTTPSPort, s.ID)
		}
	}

	validateCert := opts.ValidateCert
	if validateCert == nil {
		validateCert = defaultValidateCert
	}
	if entry.HTTPSEnabled {
		if err := validateSafePath(entry.CertPath, "certificate"); err != nil {
			return err
		}
		if err := validateSafePath(entry.KeyPath, "key"); err != nil {
			return err
		}
		if err := validateCert(entry.CertPath, entry.KeyPath); err != nil {
			return fmt.Errorf("TLS certificate validation failed: %w", err)
		}
	}

	origBytes, err := os.ReadFile(opts.NginxUCIPath)
	if err != nil {
		return fmt.Errorf("read nginx UCI: %w", err)
	}
	st, err := os.Stat(opts.NginxUCIPath)
	if err != nil {
		return fmt.Errorf("stat nginx UCI: %w", err)
	}
	perm := st.Mode().Perm()

	rendered, err := RenderNginxUCI(entry, string(origBytes))
	if err != nil {
		return err
	}

	backups, err := backupFiles([]string{opts.NginxUCIPath}, opts.BackupDir)
	if err != nil {
		return fmt.Errorf("backup nginx UCI: %w", err)
	}

	rollback := func() {
		restoreBackups(backups)
		if opts.RunInitLan != nil {
			_ = opts.RunInitLan()
		}
	}

	if err := atomicWriteFile(opts.NginxUCIPath, []byte(rendered), perm); err != nil {
		restoreBackups(backups)
		return fmt.Errorf("write nginx UCI: %w", err)
	}

	if opts.RunInitLan != nil {
		if err := opts.RunInitLan(); err != nil {
			rollback()
			return fmt.Errorf("nginx init_lan failed (rolled back): %w", err)
		}
	}

	runTest := opts.RunTest
	if runTest == nil {
		runTest = defaultRunTest
	}
	if err := runTest(defaultNginxConfPath); err != nil {
		rollback()
		return fmt.Errorf("nginx config test failed (rolled back): %w", err)
	}

	if opts.RunReload != nil {
		if err := opts.RunReload(); err != nil {
			rollback()
			return fmt.Errorf("nginx reload failed (rolled back): %w", err)
		}
	}
	return nil
}

// ReadLastError loads a persisted LastError JSON file, returning nil if missing or invalid.
func ReadLastError(p string) *LastError {
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var le LastError
	if err := json.Unmarshal(b, &le); err != nil || le.Message == "" {
		return nil
	}
	return &le
}

func writeLastError(p, stage, msg string) {
	if p == "" {
		return
	}
	if len(msg) > maxErrorMsgBytes {
		msg = msg[:maxErrorMsgBytes]
	}
	le := LastError{
		Time:    time.Now().UTC().Format(time.RFC3339),
		Stage:   stage,
		Message: msg,
	}
	b, err := json.Marshal(le)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return
	}
	_ = atomicWriteFile(p, append(b, '\n'), 0o600)
}

func clearLastError(p string) {
	if p == "" {
		return
	}
	_ = os.Remove(p)
}

func backupFiles(paths []string, backupDir string) ([]fileBackup, error) {
	if backupDir != "" {
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			return nil, err
		}
	}
	out := make([]fileBackup, 0, len(paths))
	for _, p := range paths {
		fb := fileBackup{path: p, perm: 0o644}
		st, err := os.Stat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				out = append(out, fb)
				continue
			}
			return nil, err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		fb.existed = true
		fb.perm = st.Mode().Perm()
		fb.data = data
		if backupDir != "" {
			fb.bakPath = filepath.Join(backupDir, filepath.Base(p))
			if err := atomicWriteFile(fb.bakPath, data, fb.perm); err != nil {
				return nil, err
			}
		}
		out = append(out, fb)
	}
	return out, nil
}

func restoreBackups(backups []fileBackup) {
	for _, fb := range backups {
		if !fb.existed {
			_ = os.Remove(fb.path)
			continue
		}
		data := fb.data
		if fb.bakPath != "" {
			if b, err := os.ReadFile(fb.bakPath); err == nil {
				data = b
			}
		}
		_ = atomicWriteFile(fb.path, data, fb.perm)
	}
}

func atomicWriteFile(dst string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".gl-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func trimTrailingBlanks(lines []string) []string {
	end := len(lines)
	for end > 0 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	return lines[:end]
}

func tokenizeUCI(line string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	inTok := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '#' {
			break
		}
		if c == '\'' || c == '"' {
			quote = c
			inTok = true
			continue
		}
		if c == ' ' || c == '\t' {
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(c)
		inTok = true
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out
}
