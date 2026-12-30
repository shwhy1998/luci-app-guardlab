package nginxgen

import (
	"bufio"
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
	ManagedHeader   = "# Managed by GuardLab V2. Do not edit manually."
	ManagedConfName = "guardlab.conf"

	CodePortConflictLuci   = "PORT_CONFLICT_LUCI"
	CodePortConflictSite   = "PORT_CONFLICT_SITE"
	CodeTLSMismatch        = "TLS_MISMATCH"
	CodeDomainConflict     = "DOMAIN_CONFLICT"
	CodeInvalidDomain      = "INVALID_DOMAIN"
	CodeInvalidUpstream    = "INVALID_UPSTREAM"
	CodeInvalidCIDR        = "INVALID_CIDR"
	CodeInvalidPath        = "INVALID_PATH"
	CodeInvalidCert        = "INVALID_CERT"
	CodeInvalidLimit       = "INVALID_LIMIT"
	CodeInvalidTimeout     = "INVALID_TIMEOUT"
	CodeInvalidBodySize    = "INVALID_BODY_SIZE"
	CodeInvalidListenIP    = "INVALID_LISTEN_IP"
	CodeMissingAllowlist   = "MISSING_ALLOWLIST"
	CodeUnmanagedFile      = "UNMANAGED_FILE_CONFLICT"
	CodeLegacyFilesPresent = "LEGACY_FILES_PRESENT"
	CodeTestFailed         = "TEST_FAILED"
	CodeReloadFailed       = "RELOAD_FAILED"
	CodeVerifyFailed       = "VERIFY_FAILED"
	CodeRestoreFailed      = "RESTORE_FAILED"
	CodeInvalidSiteID      = "INVALID_SITE_ID"
	CodeInvalidPort        = "INVALID_PORT"
	CodeInvalidAccessScope = "INVALID_ACCESS_SCOPE"
	CodeInvalidHeader      = "INVALID_HEADER"
	CodeInvalidLinkageMode = "INVALID_LINKAGE_MODE"

	defaultSockPath      = "/var/run/guardlab/nginx.sock"
	defaultNginxConfPath = "/etc/nginx/uci.conf"
	candidateConfName    = ".guardlab.conf.cand"
	backupConfName       = "guardlab.conf.bak"
	legacyHTTPConfName   = "guardlab-http.conf"
	legacySitesConfName  = "guardlab-sites.conf"
	maxErrorMsgBytes     = 4096
)

var (
	siteIDRe          = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	domainRe          = regexp.MustCompile(`^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	hostLabelRe       = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	upstreamRe        = regexp.MustCompile(`^https?://(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?(?:/[A-Za-z0-9._/-]*)?$`)
	probePathRe       = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	maxBodySizeRe     = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,9}[kKmMgG]?)$`)
	safePathRe        = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)
	realIPDirectiveRe = regexp.MustCompile(`\b(?:set_real_ip_from|real_ip_header)\b`)
)

// ValidationError is a structured field-level error returned by validation,
// ownership checks, rendering, and atomic apply/rollback routines.
type ValidationError struct {
	Code    string `json:"code"`
	SiteID  string `json:"site_id,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	switch {
	case e.SiteID != "" && e.Field != "":
		return fmt.Sprintf("%s (site %s.%s): %s", e.Code, e.SiteID, e.Field, e.Message)
	case e.SiteID != "":
		return fmt.Sprintf("%s (site %s): %s", e.Code, e.SiteID, e.Message)
	case e.Field != "":
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Field, e.Message)
	default:
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
}

// ListenerGroup describes a unique (bind, port, tls) listening socket shared
// by one or more enabled sites.
type ListenerGroup struct {
	Bind        string `json:"bind"`
	Port        int    `json:"port"`
	TLS         bool   `json:"tls"`
	SNIFallback bool   `json:"sni_fallback"`
}

// RenderResult holds the rendered single-file guardlab.conf and derived metadata.
type RenderResult struct {
	Conf            string          `json:"conf"`
	EnabledSites    int             `json:"enabled_sites"`
	TotalSites      int             `json:"total_sites"`
	AutoExemptPorts []string        `json:"auto_exempt_ports"`
	ListenerGroups  []ListenerGroup `json:"listener_groups"`
}

// ApplyOptions configures disk writes, validation hooks, post-reload verification,
// and rollback behavior for ApplySites.
type ApplyOptions struct {
	ConfDir       string
	BackupDir     string
	NginxUCIPath  string
	ErrorPath     string
	SockPath      string
	BootSafe      bool
	RunTest       func(confPath string) error
	RunReload     func() error
	VerifyApplied func(res RenderResult) error
	ValidateCert  func(certPath, keyPath string) error
}

// LastError records the most recent validation, ownership, test, reload, verify,
// or restore failure.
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
	limitReqZone    string
	limitConnZone   string
	limitRate       int
	limitBurst      int
	limitConn       int
}

type listenerKey struct {
	bind string
	port int
	tls  bool
}

type fileBackup struct {
	path    string
	bakPath string
	perm    os.FileMode
	existed bool
	data    []byte
}

func defaultValidateCert(certPath, keyPath string) error {
	_, err := certs.ValidatePairUsable(certPath, keyPath)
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

// DetectExternalRealIP scans non-GuardLab *.conf files in confDir and uciConfPath
// (ignoring commented lines) for set_real_ip_from or real_ip_header directives.
// It is read-only and never modifies third-party files.
func DetectExternalRealIP(confDir, uciConfPath string) bool {
	if confDir != "" {
		entries, err := os.ReadDir(confDir)
		if err == nil {
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				name := entry.Name()
				if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".conf") {
					continue
				}
				if name == ManagedConfName || name == legacyHTTPConfName || name == legacySitesConfName {
					continue
				}
				if fileHasRealIPDirective(filepath.Join(confDir, name)) {
					return true
				}
			}
		}
	}
	if uciConfPath != "" {
		if fileHasRealIPDirective(uciConfPath) {
			return true
		}
	}
	return false
}

func fileHasRealIPDirective(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		cleaned := stripConfigComment(sc.Text())
		if cleaned == "" {
			continue
		}
		if realIPDirectiveRe.MatchString(cleaned) {
			return true
		}
	}
	return false
}

func stripConfigComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

// ValidateAndRender validates GuardLab V2 proxy sites, LuCI port isolation,
// and linkage settings, then renders the single managed guardlab.conf file.
func ValidateAndRender(cfg config.Config, luci config.LuciEntryConfig, sockPath string, validateCert func(string, string) error) (RenderResult, error) {
	if validateCert == nil {
		validateCert = defaultValidateCert
	}
	if sockPath == "" {
		sockPath = defaultSockPath
	}

	switch cfg.Linkage.Mode {
	case "off", "monitor", "active":
	default:
		return RenderResult{}, &ValidationError{
			Code:    CodeInvalidLinkageMode,
			Field:   "linkage.mode",
			Message: fmt.Sprintf("invalid linkage mode %q: expected off|monitor|active", cfg.Linkage.Mode),
		}
	}

	if cfg.Linkage.Mode != "off" {
		if err := validateSafePath(sockPath, "sock_path", "socket"); err != nil {
			return RenderResult{}, err
		}
	}

	extraProbes, err := validateExtraProbePaths(cfg.Linkage.ExtraProbePaths)
	if err != nil {
		return RenderResult{}, err
	}

	reserved := make(map[int]string)
	if luci.HTTPEnabled && luci.HTTPPort > 0 {
		reserved[luci.HTTPPort] = "HTTP"
	}
	if luci.HTTPSEnabled && luci.HTTPSPort > 0 {
		reserved[luci.HTTPSPort] = "HTTPS"
	}

	var enabled []validatedSite
	seenIDs := make(map[string]bool)
	for _, s := range cfg.Sites {
		if !s.Enabled {
			continue
		}
		if !siteIDRe.MatchString(s.ID) {
			return RenderResult{}, &ValidationError{
				Code:    CodeInvalidSiteID,
				SiteID:  s.ID,
				Field:   "id",
				Message: fmt.Sprintf("invalid site ID %q: must match ^[A-Za-z0-9_]{1,32}$", s.ID),
			}
		}
		if seenIDs[s.ID] {
			return RenderResult{}, &ValidationError{
				Code:    CodeInvalidSiteID,
				SiteID:  s.ID,
				Field:   "id",
				Message: fmt.Sprintf("duplicate enabled site ID %q", s.ID),
			}
		}
		seenIDs[s.ID] = true

		vs, err := validateSite(s, reserved, validateCert)
		if err != nil {
			return RenderResult{}, err
		}
		enabled = append(enabled, vs)
	}

	if err := checkSiteConflicts(enabled); err != nil {
		return RenderResult{}, err
	}

	autoExempt := cfg.AutoExemptTCPPorts()
	if len(enabled) == 0 {
		return RenderResult{
			Conf:            ManagedHeader + "\n# No enabled proxy sites.\n",
			EnabledSites:    0,
			TotalSites:      len(cfg.Sites),
			AutoExemptPorts: autoExempt,
		}, nil
	}

	groups := buildListenerGroups(enabled)
	conf := renderGuardLabConf(enabled, groups, extraProbes, cfg.Linkage.Mode, sockPath)
	return RenderResult{
		Conf:            conf,
		EnabledSites:    len(enabled),
		TotalSites:      len(cfg.Sites),
		AutoExemptPorts: autoExempt,
		ListenerGroups:  groups,
	}, nil
}

func validateSite(s config.SiteConfig, reserved map[int]string, validateCert func(string, string) error) (validatedSite, error) {
	vs := validatedSite{cfg: s}
	verr := func(code, field, msg string) (validatedSite, error) {
		return vs, &ValidationError{
			Code:    code,
			SiteID:  s.ID,
			Field:   field,
			Message: msg,
		}
	}

	if s.ListenPort < 1 || s.ListenPort > 65535 {
		return verr(CodeInvalidPort, "listen_port", fmt.Sprintf("invalid listen_port: %d", s.ListenPort))
	}
	if kind, clash := reserved[s.ListenPort]; clash {
		return verr(CodePortConflictLuci, "listen_port", fmt.Sprintf("listen_port %d conflicts with LuCI %s port", s.ListenPort, kind))
	}

	if s.ListenIP != "" {
		addr, err := netip.ParseAddr(s.ListenIP)
		if err != nil || addr.Zone() != "" {
			return verr(CodeInvalidListenIP, "listen_ip", fmt.Sprintf("invalid listen_ip: %q", s.ListenIP))
		}
	}
	vs.bind, vs.isV6, vs.isWildcardV4, vs.bindsWildcardV6 = canonicalListenBind(s.ListenIP, s.IPv6)

	if len(s.Domains) == 0 {
		return verr(CodeInvalidDomain, "domains", "at least one domain is required")
	}
	seenDomains := make(map[string]bool, len(s.Domains))
	for _, d := range s.Domains {
		if err := validateDomain(s.ID, d); err != nil {
			return vs, err
		}
		low := strings.ToLower(d)
		if seenDomains[low] {
			return verr(CodeDomainConflict, "domains", fmt.Sprintf("duplicate domain in site: %q", d))
		}
		seenDomains[low] = true
	}

	if err := validateUpstream(s.ID, s.Upstream); err != nil {
		return vs, err
	}

	maxBody := s.MaxBodySize
	if maxBody == "" {
		maxBody = "64m"
	}
	if !maxBodySizeRe.MatchString(maxBody) {
		return verr(CodeInvalidBodySize, "max_body_size", fmt.Sprintf("invalid max_body_size: %q", s.MaxBodySize))
	}
	vs.maxBodySize = maxBody

	readTimeout := s.ReadTimeout
	if readTimeout == 0 {
		readTimeout = 120
	}
	if readTimeout < 10 || readTimeout > 3600 {
		return verr(CodeInvalidTimeout, "read_timeout", fmt.Sprintf("invalid read_timeout: %d (must be 10..3600)", s.ReadTimeout))
	}
	vs.readTimeout = readTimeout

	switch s.AccessScope {
	case "public", "lan_only", "allowlist_only":
	default:
		return verr(CodeInvalidAccessScope, "access_scope", fmt.Sprintf("invalid access_scope: %q", s.AccessScope))
	}

	switch s.LinkageMode {
	case "inherit", "monitor", "off":
	default:
		return verr(CodeInvalidLinkageMode, "linkage_mode", fmt.Sprintf("invalid linkage_mode: %q (expected inherit|monitor|off)", s.LinkageMode))
	}

	switch s.XFrameOptions {
	case "SAMEORIGIN", "DENY", "off":
	default:
		return verr(CodeInvalidHeader, "x_frame_options", fmt.Sprintf("invalid x_frame_options: %q", s.XFrameOptions))
	}

	switch s.LimitMode {
	case "off":
	case "relaxed":
		vs.limitReqZone, vs.limitConnZone = siteZones(s.ID)
		vs.limitRate = 20
		vs.limitBurst = 60
		vs.limitConn = 30
	case "strict":
		vs.limitReqZone, vs.limitConnZone = siteZones(s.ID)
		vs.limitRate = 5
		vs.limitBurst = 15
		vs.limitConn = 10
	case "custom":
		if s.LimitRate < 1 || s.LimitRate > 1000 {
			return verr(CodeInvalidLimit, "limit_rate", fmt.Sprintf("invalid limit_rate: %d (must be 1..1000)", s.LimitRate))
		}
		if s.LimitBurst < 1 || s.LimitBurst > 5000 {
			return verr(CodeInvalidLimit, "limit_burst", fmt.Sprintf("invalid limit_burst: %d (must be 1..5000)", s.LimitBurst))
		}
		if s.LimitConn < 1 || s.LimitConn > 1000 {
			return verr(CodeInvalidLimit, "limit_conn", fmt.Sprintf("invalid limit_conn: %d (must be 1..1000)", s.LimitConn))
		}
		vs.limitReqZone, vs.limitConnZone = siteZones(s.ID)
		vs.limitRate = s.LimitRate
		vs.limitBurst = s.LimitBurst
		vs.limitConn = s.LimitConn
	default:
		return verr(CodeInvalidLimit, "limit_mode", fmt.Sprintf("invalid limit_mode: %q", s.LimitMode))
	}

	for _, raw := range s.AllowCIDRs {
		c, err := validateCIDR(s.ID, "allow_cidrs", raw)
		if err != nil {
			return vs, err
		}
		vs.allowCIDRs = append(vs.allowCIDRs, c)
	}
	for _, raw := range s.DenyCIDRs {
		c, err := validateCIDR(s.ID, "deny_cidrs", raw)
		if err != nil {
			return vs, err
		}
		vs.denyCIDRs = append(vs.denyCIDRs, c)
	}
	if s.AccessScope == "allowlist_only" && len(vs.allowCIDRs) == 0 {
		return verr(CodeMissingAllowlist, "allow_cidrs", "allowlist_only requires at least one allow_cidrs entry")
	}

	if s.TLS {
		if err := validateSiteSafePath(s.ID, "cert_path", s.CertPath, "certificate"); err != nil {
			return vs, err
		}
		if err := validateSiteSafePath(s.ID, "key_path", s.KeyPath, "key"); err != nil {
			return vs, err
		}
		if err := validateCert(s.CertPath, s.KeyPath); err != nil {
			return verr(CodeInvalidCert, "cert_path", fmt.Sprintf("TLS certificate validation failed: %v", err))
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
				return &ValidationError{
					Code:    CodeTLSMismatch,
					SiteID:  b.cfg.ID,
					Field:   "tls",
					Message: fmt.Sprintf("TLS mismatch between sites %q and %q on port %d", a.cfg.ID, b.cfg.ID, a.cfg.ListenPort),
				}
			}
			domSet := make(map[string]bool, len(a.cfg.Domains))
			for _, d := range a.cfg.Domains {
				domSet[strings.ToLower(d)] = true
			}
			for _, d := range b.cfg.Domains {
				if domSet[strings.ToLower(d)] {
					return &ValidationError{
						Code:    CodeDomainConflict,
						SiteID:  b.cfg.ID,
						Field:   "domains",
						Message: fmt.Sprintf("conflicting domain %q on port %d between sites %q and %q", d, a.cfg.ListenPort, a.cfg.ID, b.cfg.ID),
					}
				}
			}
		}
	}
	return nil
}

func buildListenerGroups(sites []validatedSite) []ListenerGroup {
	byKey := make(map[listenerKey]bool)
	add := func(k listenerKey, fallback bool) {
		if cur, exists := byKey[k]; exists {
			byKey[k] = cur || fallback
		} else {
			byKey[k] = fallback
		}
	}

	for _, s := range sites {
		add(listenerKey{bind: s.bind, port: s.cfg.ListenPort, tls: s.cfg.TLS}, s.cfg.SNIFallback)
		if s.cfg.ListenIP == "" && s.cfg.IPv6 {
			add(listenerKey{bind: "::", port: s.cfg.ListenPort, tls: s.cfg.TLS}, s.cfg.SNIFallback)
		}
	}

	groups := make([]ListenerGroup, 0, len(byKey))
	for k, fb := range byKey {
		groups = append(groups, ListenerGroup{
			Bind:        k.bind,
			Port:        k.port,
			TLS:         k.tls,
			SNIFallback: fb,
		})
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Port != groups[j].Port {
			return groups[i].Port < groups[j].Port
		}
		if groups[i].Bind != groups[j].Bind {
			return groups[i].Bind < groups[j].Bind
		}
		return !groups[i].TLS && groups[j].TLS
	})
	return groups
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

func validateDomain(siteID, d string) error {
	if d == "" || len(d) > 253 || !domainRe.MatchString(d) {
		return &ValidationError{
			Code:    CodeInvalidDomain,
			SiteID:  siteID,
			Field:   "domains",
			Message: fmt.Sprintf("invalid domain: %q", d),
		}
	}
	return nil
}

func validateUpstream(siteID, raw string) error {
	verr := func(msg string) error {
		return &ValidationError{
			Code:    CodeInvalidUpstream,
			SiteID:  siteID,
			Field:   "upstream",
			Message: msg,
		}
	}
	if raw == "" || len(raw) > 512 || !upstreamRe.MatchString(raw) {
		return verr(fmt.Sprintf("invalid upstream: %q", raw))
	}
	u, err := url.Parse(raw)
	if err != nil {
		return verr(fmt.Sprintf("invalid upstream %q: %v", raw, err))
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return verr(fmt.Sprintf("invalid upstream: %q", raw))
	}
	if strings.Contains(u.Path, "..") {
		return verr(fmt.Sprintf("invalid upstream path: %q", raw))
	}
	host := u.Hostname()
	if host == "" {
		return verr(fmt.Sprintf("invalid upstream host: %q", raw))
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return verr(fmt.Sprintf("invalid upstream host: %q", raw))
		}
	} else {
		for _, label := range strings.Split(host, ".") {
			if !hostLabelRe.MatchString(label) {
				return verr(fmt.Sprintf("invalid upstream host: %q", raw))
			}
		}
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return verr(fmt.Sprintf("invalid upstream port: %q", raw))
		}
	}
	return nil
}

func validateExtraProbePaths(paths []string) ([]string, error) {
	seen := make(map[string]bool, len(paths))
	var out []string
	for _, p := range paths {
		if len(p) > 128 || !probePathRe.MatchString(p) || strings.Contains(p, "..") || strings.Contains(p, "//") {
			return nil, &ValidationError{
				Code:    CodeInvalidPath,
				Field:   "extra_probe_paths",
				Message: fmt.Sprintf("invalid extra_probe_paths entry: %q", p),
			}
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func validateCIDR(siteID, field, raw string) (string, error) {
	verr := func() (string, error) {
		return "", &ValidationError{
			Code:    CodeInvalidCIDR,
			SiteID:  siteID,
			Field:   field,
			Message: fmt.Sprintf("invalid %s entry: %q", field, raw),
		}
	}
	if raw == "" {
		return verr()
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil || p.Addr().Zone() != "" {
			return verr()
		}
		return p.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return verr()
	}
	return addr.String(), nil
}

func validateSafePath(p, field, label string) error {
	if p == "" || len(p) > 512 || !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || !safePathRe.MatchString(p) {
		return &ValidationError{
			Code:    CodeInvalidPath,
			Field:   field,
			Message: fmt.Sprintf("invalid %s path: %q", label, p),
		}
	}
	return nil
}

func validateSiteSafePath(siteID, field, p, label string) error {
	if p == "" || len(p) > 512 || !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || !safePathRe.MatchString(p) {
		return &ValidationError{
			Code:    CodeInvalidPath,
			SiteID:  siteID,
			Field:   field,
			Message: fmt.Sprintf("invalid %s path: %q", label, p),
		}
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

func siteZones(id string) (reqZone, connZone string) {
	clean := id
	if len(clean) > 16 {
		clean = clean[:16]
	}
	sum := sha256.Sum256([]byte(id))
	suffix := fmt.Sprintf("%s_%s", clean, hex.EncodeToString(sum[:4]))
	return "gl_req_" + suffix, "gl_conn_" + suffix
}

func probeRegexForPath(p string) string {
	escaped := regexp.QuoteMeta(p)
	if strings.HasSuffix(p, "/") {
		return "~*^" + escaped
	}
	return "~*^" + escaped + "($|/)"
}

// Only 497 enters this location. Capture the validated DNS name without the
// client-supplied port, even when this site is the implicit default server.
func renderHTTPSRedirect(b *strings.Builder, site config.SiteConfig) {
	port := ""
	if site.ListenPort != 443 {
		port = fmt.Sprintf(":%d", site.ListenPort)
	}
	b.WriteString("    error_page 497 = @gl_https;\n")
	b.WriteString("    location @gl_https {\n")
	b.WriteString("        if ($request_uri !~ ^/) { return 444; }\n")
	for _, domain := range site.Domains {
		suffix, wildcard := strings.CutPrefix(domain, "*.")
		pattern := strings.ReplaceAll(suffix, ".", "[.]")
		if wildcard {
			// Like nginx server_name, allow one or more complete labels.
			pattern = `(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+` + pattern
		}
		fmt.Fprintf(b, "        if ($http_host ~* \"^(%s)[.]?(?::[0-9]{1,5})?$\") {\n", pattern)
		fmt.Fprintf(b, "            return 307 https://$1%s$request_uri;\n", port)
		b.WriteString("        }\n")
	}
	b.WriteString("        return 444;\n")
	b.WriteString("    }\n")
}

func renderGuardLabConf(sites []validatedSite, groups []ListenerGroup, extraProbes []string, linkageMode, sockPath string) string {
	var b strings.Builder
	b.WriteString(ManagedHeader + "\n\n")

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
		fmt.Fprintf(&b, "    %s 1;\n", probeRegexForPath(p))
	}
	b.WriteString("}\n\n")

	b.WriteString("map $uri $gl_uri_cat {\n")
	b.WriteString("    default \"other\";\n")
	b.WriteString("    ~*^/$ \"root\";\n")
	b.WriteString("    ~*^/\\.env($|[/.]) \"probe:env\";\n")
	b.WriteString("    ~*^/\\.(git|svn|hg)(/|$) \"probe:vcs\";\n")
	b.WriteString("    ~*^/(wp-login\\.php|wp-admin(/|$)|xmlrpc\\.php) \"probe:wp\";\n")
	b.WriteString("    ~*^/(phpmyadmin|pma|adminer\\.php)(/|$) \"probe:dbadmin\";\n")
	b.WriteString("    ~*^/(actuator|vendor/phpunit)(/|$) \"probe:framework\";\n")
	b.WriteString("    ~*^/cgi-bin/\\.%2e \"probe:cgi\";\n")
	for _, p := range extraProbes {
		fmt.Fprintf(&b, "    %s \"probe:custom\";\n", probeRegexForPath(p))
	}
	b.WriteString("    \"~*^/([A-Za-z0-9._-]{1,24})(?:$|/)\" \"seg:$1\";\n")
	b.WriteString("}\n\n")

	b.WriteString("log_format guardlab_sec escape=json\n")
	b.WriteString("    '{\"site\":\"$gl_site_id\",\"ip\":\"$remote_addr\",\"host\":\"$host\",\"port\":\"$server_port\",'\n")
	b.WriteString("    '\"status\":$status,\"method\":\"$request_method\",\"uri_cat\":\"$gl_uri_cat\",'\n")
	b.WriteString("    '\"probe\":$gl_site_probe,\"limit\":\"$limit_req_status\",\"time\":\"$time_iso8601\"}';\n")

	wroteZones := false
	seenReqZones := make(map[string]bool)
	seenConnZones := make(map[string]bool)
	for _, s := range sites {
		if s.limitReqZone == "" {
			continue
		}
		if !wroteZones {
			b.WriteByte('\n')
			wroteZones = true
		}
		if !seenReqZones[s.limitReqZone] {
			seenReqZones[s.limitReqZone] = true
			fmt.Fprintf(&b, "limit_req_zone $binary_remote_addr zone=%s:1m rate=%dr/s;\n", s.limitReqZone, s.limitRate)
		}
		if !seenConnZones[s.limitConnZone] {
			seenConnZones[s.limitConnZone] = true
			fmt.Fprintf(&b, "limit_conn_zone $binary_remote_addr zone=%s:1m;\n", s.limitConnZone)
		}
	}

	globalLinkageOn := linkageMode != "off"
	syslogLine := fmt.Sprintf("syslog:server=unix:%s,tag=guardlab_sec,nohostname guardlab_sec if=$gl_sec_log;", sockPath)

	for _, g := range groups {
		if !g.SNIFallback {
			continue
		}
		sslTok := ""
		if g.TLS {
			sslTok = " ssl"
		}
		b.WriteString("\nserver {\n")
		fmt.Fprintf(&b, "    listen %s%s default_server;\n", formatListenAddr(g.Bind, g.Port), sslTok)
		b.WriteString("    server_name _;\n")
		b.WriteString("    server_tokens off;\n")
		if g.TLS {
			b.WriteString("    access_log off;\n")
			b.WriteString("    ssl_reject_handshake on;\n")
			b.WriteString("    error_page 400 497 = @gl_drop;\n")
			b.WriteString("    location @gl_drop {\n")
			b.WriteString("        return 444;\n")
			b.WriteString("    }\n")
		} else {
			b.WriteString("    set $gl_site_id \"__fallback__\";\n")
			b.WriteString("    set $gl_site_probe 0;\n")
			if globalLinkageOn {
				fmt.Fprintf(&b, "    access_log %s\n", syslogLine)
			} else {
				b.WriteString("    access_log off;\n")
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
		fmt.Fprintf(&b, "    listen %s%s;\n", formatListenAddr(s.bind, s.cfg.ListenPort), sslTok)
		if s.cfg.ListenIP == "" && s.cfg.IPv6 {
			fmt.Fprintf(&b, "    listen [::]:%d%s;\n", s.cfg.ListenPort, sslTok)
		}
		fmt.Fprintf(&b, "    server_name %s;\n", strings.Join(s.cfg.Domains, " "))
		b.WriteString("    server_tokens off;\n")

		if s.limitReqZone != "" {
			b.WriteString("    limit_req_status 429;\n")
			b.WriteString("    limit_conn_status 429;\n")
		}

		if s.cfg.TLS {
			fmt.Fprintf(&b, "    ssl_certificate %s;\n", s.cfg.CertPath)
			fmt.Fprintf(&b, "    ssl_certificate_key %s;\n", s.cfg.KeyPath)
			b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
			b.WriteString("    ssl_session_cache shared:GL_SSL:10m;\n")
			b.WriteString("    ssl_session_timeout 1d;\n")
			b.WriteString("    ssl_session_tickets off;\n")
			b.WriteString("    http2 on;\n")
			if s.cfg.ForceHTTPS {
				renderHTTPSRedirect(&b, s.cfg)
			} else {
				b.WriteString("    error_page 497 = @gl_drop;\n")
				b.WriteString("    location @gl_drop {\n")
				b.WriteString("        return 444;\n")
				b.WriteString("    }\n")
			}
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

		fmt.Fprintf(&b, "    set $gl_site_id \"%s\";\n", s.cfg.ID)
		if s.cfg.ProbeBlock {
			b.WriteString("    set $gl_site_probe $gl_probe_hit;\n")
		} else {
			b.WriteString("    set $gl_site_probe 0;\n")
		}

		if globalLinkageOn && s.cfg.LinkageMode != "off" {
			fmt.Fprintf(&b, "    access_log %s\n", syslogLine)
		} else {
			b.WriteString("    access_log off;\n")
		}

		if s.cfg.ProbeBlock {
			b.WriteString("    if ($gl_probe_hit) {\n")
			b.WriteString("        return 444;\n")
			b.WriteString("    }\n")
		}

		fmt.Fprintf(&b, "    client_max_body_size %s;\n", s.maxBodySize)
		b.WriteString("    location / {\n")
		if s.limitReqZone != "" {
			fmt.Fprintf(&b, "        limit_req zone=%s burst=%d nodelay;\n", s.limitReqZone, s.limitBurst)
			fmt.Fprintf(&b, "        limit_conn %s %d;\n", s.limitConnZone, s.limitConn)
		}
		fmt.Fprintf(&b, "        proxy_pass %s;\n", s.cfg.Upstream)
		b.WriteString("        proxy_set_header Host $http_host;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Host $http_host;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Port $server_port;\n")
		b.WriteString("        proxy_set_header Forwarded \"\";\n")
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
				b.WriteString("        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;\n")
				b.WriteString("        proxy_ssl_server_name on;\n")
			}
		}
		fmt.Fprintf(&b, "        proxy_read_timeout %ds;\n", s.readTimeout)
		b.WriteString("    }\n")
		b.WriteString("}\n")
	}

	return b.String()
}

func checkOwnershipAndLegacy(confDir string) error {
	for _, legacyName := range []string{legacyHTTPConfName, legacySitesConfName} {
		p := filepath.Join(confDir, legacyName)
		_, err := os.Lstat(p)
		if err == nil {
			return &ValidationError{
				Code:    CodeLegacyFilesPresent,
				Message: "legacy GuardLab nginx files exist; remove them before V2 takeover",
			}
		}
		if !errors.Is(err, os.ErrNotExist) {
			return &ValidationError{
				Code:    CodeLegacyFilesPresent,
				Message: fmt.Sprintf("unable to inspect legacy nginx file %s: %v", legacyName, err),
			}
		}
	}

	managedPath := filepath.Join(confDir, ManagedConfName)
	st, err := os.Lstat(managedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return &ValidationError{
			Code:    CodeUnmanagedFile,
			Message: fmt.Sprintf("unable to inspect existing %s: %v", ManagedConfName, err),
		}
	}
	if !st.Mode().IsRegular() {
		return &ValidationError{
			Code:    CodeUnmanagedFile,
			Message: "existing guardlab.conf is not managed by GuardLab V2",
		}
	}
	data, err := os.ReadFile(managedPath)
	if err != nil {
		return &ValidationError{
			Code:    CodeUnmanagedFile,
			Message: fmt.Sprintf("unable to read existing %s: %v", ManagedConfName, err),
		}
	}
	firstLine := string(data)
	if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
		firstLine = firstLine[:idx]
	}
	if firstLine != ManagedHeader {
		return &ValidationError{
			Code:    CodeUnmanagedFile,
			Message: "existing guardlab.conf is not managed by GuardLab V2",
		}
	}
	return nil
}

// ApplySites validates, verifies V2 ownership and absence of legacy files,
// stages .guardlab.conf.cand, backs up the prior guardlab.conf outside *.conf,
// atomically publishes guardlab.conf, runs nginx -t, reload, and VerifyApplied,
// and restores (re-running nginx -t and reload) on any post-publish failure.
// Under BootSafe, failures record LastError (preserving backup on RESTORE_FAILED)
// and return nil so boot and firewall reloads are not blocked.
func ApplySites(cfg config.Config, luci config.LuciEntryConfig, opts ApplyOptions) error {
	failBeforePublish := func(stage string, err error) error {
		writeLastError(opts.ErrorPath, stage, err.Error())
		if opts.BootSafe {
			return nil
		}
		return err
	}

	res, err := ValidateAndRender(cfg, luci, opts.SockPath, opts.ValidateCert)
	if err != nil {
		return failBeforePublish("validate", err)
	}

	if opts.ConfDir == "" {
		return failBeforePublish("write", &ValidationError{
			Code:    CodeInvalidPath,
			Field:   "conf_dir",
			Message: "conf_dir is empty",
		})
	}

	if err := checkOwnershipAndLegacy(opts.ConfDir); err != nil {
		return failBeforePublish("ownership", err)
	}

	if err := os.MkdirAll(opts.ConfDir, 0o755); err != nil {
		return failBeforePublish("write", err)
	}

	dstPath := filepath.Join(opts.ConfDir, ManagedConfName)
	candPath := filepath.Join(opts.ConfDir, candidateConfName)
	defer func() {
		_ = os.Remove(candPath)
	}()

	if err := writeCandidateFile(candPath, []byte(res.Conf), 0o644); err != nil {
		return failBeforePublish("write", err)
	}

	backup, err := backupManagedFile(dstPath, opts.BackupDir)
	if err != nil {
		return failBeforePublish("backup", err)
	}

	if err := os.Rename(candPath, dstPath); err != nil {
		return failBeforePublish("write", err)
	}

	runTest := opts.RunTest
	if runTest == nil {
		runTest = defaultRunTest
	}

	rollback := func(stage, code string, cause error) error {
		if rErr := restoreManagedFile(backup); rErr != nil {
			err := &ValidationError{
				Code:    CodeRestoreFailed,
				Message: fmt.Sprintf("after %s failure (%v), restoring %s failed: %v", stage, cause, ManagedConfName, rErr),
			}
			writeLastError(opts.ErrorPath, "restore", err.Error())
			if opts.BootSafe {
				return nil
			}
			return err
		}
		if rtErr := runTest(defaultNginxConfPath); rtErr != nil {
			err := &ValidationError{
				Code:    CodeRestoreFailed,
				Message: fmt.Sprintf("after %s failure (%v), restore nginx test failed: %v", stage, cause, rtErr),
			}
			writeLastError(opts.ErrorPath, "restore", err.Error())
			if opts.BootSafe {
				return nil
			}
			return err
		}
		if opts.RunReload != nil {
			if rrErr := opts.RunReload(); rrErr != nil {
				err := &ValidationError{
					Code:    CodeRestoreFailed,
					Message: fmt.Sprintf("after %s failure (%v), restore nginx reload failed: %v", stage, cause, rrErr),
				}
				writeLastError(opts.ErrorPath, "restore", err.Error())
				if opts.BootSafe {
					return nil
				}
				return err
			}
		}

		err := &ValidationError{
			Code:    code,
			Message: fmt.Sprintf("%s (rolled back): %v", stageFailurePrefix(stage), cause),
		}
		writeLastError(opts.ErrorPath, stage, cause.Error())
		if opts.BootSafe {
			return nil
		}
		return err
	}

	if err := runTest(defaultNginxConfPath); err != nil {
		return rollback("test", CodeTestFailed, err)
	}

	if opts.RunReload != nil {
		if err := opts.RunReload(); err != nil {
			return rollback("reload", CodeReloadFailed, err)
		}
	}

	if opts.VerifyApplied != nil {
		if err := opts.VerifyApplied(res); err != nil {
			return rollback("verify", CodeVerifyFailed, err)
		}
	}

	clearLastError(opts.ErrorPath)
	return nil
}

func stageFailurePrefix(stage string) string {
	switch stage {
	case "test":
		return "nginx config test failed"
	case "reload":
		return "nginx reload failed"
	case "verify":
		return "post-reload verification failed"
	default:
		return stage + " failed"
	}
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

func writeCandidateFile(candPath string, data []byte, perm os.FileMode) error {
	if err := os.Remove(candPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(candPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(candPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func backupManagedFile(srcPath, backupDir string) (fileBackup, error) {
	fb := fileBackup{path: srcPath, perm: 0o644}
	if backupDir != "" {
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			return fb, err
		}
	}
	st, err := os.Stat(srcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fb, nil
		}
		return fb, err
	}
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return fb, err
	}
	fb.existed = true
	fb.perm = st.Mode().Perm()
	fb.data = data
	if backupDir != "" {
		fb.bakPath = filepath.Join(backupDir, backupConfName)
		if err := atomicWriteFile(fb.bakPath, data, fb.perm); err != nil {
			return fb, err
		}
	}
	return fb, nil
}

func restoreManagedFile(fb fileBackup) error {
	if !fb.existed {
		if err := os.Remove(fb.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data := fb.data
	if fb.bakPath != "" {
		if b, err := os.ReadFile(fb.bakPath); err == nil {
			data = b
		} else if data == nil {
			return err
		}
	}
	return atomicWriteFile(fb.path, data, fb.perm)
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
	if err := tmp.Sync(); err != nil {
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
