package config

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type ExemptPort struct {
	Proto string // "tcp", "udp", or "both"
	Port  string // "500" or "50000-50100"
}

type LinkageConfig struct {
	Enabled         bool
	ProbeEnabled    bool
	BurstEnabled    bool
	ProbeThreshold  int
	ProbeWindow     int
	ProbeBanSec     int
	ExtraProbePaths []string
	BurstStatuses   []int
	BurstThreshold  int
	BurstWindow     int
	BurstBanSec     int
}

type SiteConfig struct {
	ID               string
	Name             string
	Enabled          bool
	Domains          []string
	ListenIP         string
	ListenPort       int
	IPv6             bool
	TLS              bool
	CertPath         string
	KeyPath          string
	HSTS             bool
	SNIFallback      bool
	Upstream         string
	UpstreamInsecure bool
	WebSocket        bool
	MaxBodySize      string
	ReadTimeout      int
	AccessScope      string
	AllowCIDRs       []string
	DenyCIDRs        []string
	SecurityHeaders  bool
	XFrameOptions    string
	ProbeBlock       bool
	LimitMode        string
	LimitRate        int
	LimitBurst       int
	LimitConn        int
}

type LuciEntryConfig struct {
	ListenIP      string
	IPv6          bool
	HTTPEnabled   bool
	HTTPPort      int
	HTTPSEnabled  bool
	HTTPSPort     int
	CertPath      string
	KeyPath       string
	RedirectHTTPS bool
	LanOnly       bool
}

type Config struct {
	Enabled           bool
	WanIfaces         []string
	Feeds             []string
	CustomFeeds       []string
	GeoIPMode         string // "off", "allow", "block"
	GeoIPCountries    []string
	ExemptPorts       []string
	AntiScanEnabled   bool
	AntiScanThreshold int
	AntiScanWindow    int // seconds
	AntiScanBanSec    int // seconds
	LogEnabled        bool
	LogRate           string
	AutoUpdate        bool
	UpdateHour        int
	Allowlist         []string
	Blocklist         []string
	AutoExemptNginx   bool
	Linkage           LinkageConfig
	Sites             []SiteConfig
}

func DefaultLinkage() LinkageConfig {
	return LinkageConfig{
		Enabled:        true,
		ProbeEnabled:   true,
		BurstEnabled:   true,
		ProbeThreshold: 2,
		ProbeWindow:    60,
		ProbeBanSec:    3600,
		BurstStatuses:  []int{401, 403, 429, 444},
		BurstThreshold: 20,
		BurstWindow:    60,
		BurstBanSec:    3600,
	}
}

func DefaultSite(id string) SiteConfig {
	return SiteConfig{
		ID:              id,
		Enabled:         true,
		ListenPort:      8443,
		TLS:             true,
		SNIFallback:     true,
		WebSocket:       true,
		MaxBodySize:     "64m",
		ReadTimeout:     120,
		AccessScope:     "public",
		SecurityHeaders: true,
		XFrameOptions:   "SAMEORIGIN",
		ProbeBlock:      true,
		LimitMode:       "relaxed",
		LimitRate:       20,
		LimitBurst:      60,
		LimitConn:       30,
	}
}

func Default() Config {
	return Config{
		Enabled:           false,
		Feeds:             []string{"littlejake_all", "spamhaus_dropv6"},
		GeoIPMode:         "off",
		GeoIPCountries:    []string{"CN"},
		AntiScanEnabled:   true,
		AntiScanThreshold: 15,
		AntiScanWindow:    10,
		AntiScanBanSec:    3600,
		LogEnabled:        true,
		LogRate:           "5/minute",
		AutoUpdate:        true,
		UpdateHour:        4,
		AutoExemptNginx:   true,
		Linkage:           DefaultLinkage(),
	}
}

// AutoExemptTCPPorts returns sorted unique TCP port strings for enabled public/allowlist sites
// when AutoExemptNginx is enabled.
func (c Config) AutoExemptTCPPorts() []string {
	if !c.AutoExemptNginx {
		return nil
	}
	seen := make(map[int]bool)
	var ports []int
	for _, s := range c.Sites {
		if !s.Enabled || s.AccessScope == "lan_only" {
			continue
		}
		if s.ListenPort < 1 || s.ListenPort > 65535 || seen[s.ListenPort] {
			continue
		}
		seen[s.ListenPort] = true
		ports = append(ports, s.ListenPort)
	}
	if len(ports) == 0 {
		return nil
	}
	sort.Ints(ports)
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(p)
	}
	return out
}

func LoadFile(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Default(), err
	}
	defer f.Close()
	return ParseUCI(f)
}

var countryCode = regexp.MustCompile(`^[A-Za-z]{2}$`)

type siteParserState struct {
	site           SiteConfig
	setProbeBlock  bool
	setSNIFallback bool
	setLimitMode   bool
}

func (s *siteParserState) finalize() SiteConfig {
	if s.site.AccessScope == "lan_only" {
		if !s.setProbeBlock {
			s.site.ProbeBlock = false
		}
		if !s.setSNIFallback {
			s.site.SNIFallback = false
		}
		if !s.setLimitMode {
			s.site.LimitMode = "off"
		}
	} else {
		if !s.setProbeBlock {
			s.site.ProbeBlock = true
		}
		if !s.setSNIFallback {
			s.site.SNIFallback = true
		}
		if !s.setLimitMode {
			s.site.LimitMode = "relaxed"
		}
	}
	return s.site
}

// ParseUCI parses `guardlab.main`, `linkage`, and `site` sections from an OpenWrt UCI config file.
func ParseUCI(r io.Reader) (Config, error) {
	cfg := Default()
	sc := bufio.NewScanner(r)
	section := ""
	seenMain := false
	invalidCountry := false

	var curSite *siteParserState
	var burstStatuses []int
	seenBurstStatuses := false
	seenBurstMap := make(map[int]bool)

	flushSection := func() {
		if section == "site" && curSite != nil {
			cfg.Sites = append(cfg.Sites, curSite.finalize())
			curSite = nil
		}
		if section == "linkage" && seenBurstStatuses && len(burstStatuses) > 0 {
			cfg.Linkage.BurstStatuses = burstStatuses
		}
	}

	for sc.Scan() {
		parts := tokenizeUCI(strings.TrimSpace(sc.Text()))
		if len(parts) == 0 {
			continue
		}
		if parts[0] == "config" {
			flushSection()
			section = ""
			if len(parts) >= 3 && parts[1] == "guardlab" && parts[2] == "main" {
				section = "main"
				if !seenMain {
					cfg.Feeds = nil
					cfg.GeoIPCountries = nil
					seenMain = true
				}
			} else if len(parts) >= 2 && parts[1] == "linkage" && (len(parts) == 2 || parts[2] == "linkage") {
				section = "linkage"
			} else if len(parts) >= 2 && parts[1] == "site" {
				section = "site"
				id := fmt.Sprintf("site_%d", len(cfg.Sites))
				if len(parts) >= 3 && parts[2] != "" {
					id = parts[2]
				}
				curSite = &siteParserState{site: DefaultSite(id)}
			}
			continue
		}
		if section == "" || len(parts) < 3 {
			continue
		}
		kind, key, val := parts[0], parts[1], parts[2]
		switch section {
		case "main":
			parseMainOption(&cfg, kind, key, val, &invalidCountry)
		case "linkage":
			parseLinkageOption(&cfg.Linkage, kind, key, val, &burstStatuses, &seenBurstStatuses, seenBurstMap)
		case "site":
			if curSite != nil {
				parseSiteOption(curSite, kind, key, val)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, err
	}
	flushSection()

	if !seenMain {
		return cfg, fmt.Errorf("missing UCI section: config guardlab 'main'")
	}
	// The mode may follow the list. Allow disabling GeoIP even with stale invalid entries.
	if invalidCountry && cfg.GeoIPMode != "off" {
		return cfg, fmt.Errorf("invalid geoip_countries: expected two ASCII letters per country code")
	}
	return cfg, nil
}

func parseMainOption(cfg *Config, kind, key, val string, invalidCountry *bool) {
	switch kind {
	case "option":
		switch key {
		case "enabled":
			cfg.Enabled = parseUCIBool(val)
		case "auto_exempt_nginx":
			cfg.AutoExemptNginx = parseUCIBool(val)
		case "geoip_mode":
			switch strings.ToLower(val) {
			case "allow", "block", "off":
				cfg.GeoIPMode = strings.ToLower(val)
			}
		case "antiscan_enabled":
			cfg.AntiScanEnabled = parseUCIBool(val)
		case "antiscan_threshold":
			if n, ok := parseIntRange(val, 3, 1000); ok {
				cfg.AntiScanThreshold = n
			}
		case "antiscan_window":
			if n, ok := parseIntRange(val, 1, 300); ok {
				cfg.AntiScanWindow = n
			}
		case "antiscan_ban_timeout":
			if n, ok := parseIntRange(val, 60, 604800); ok {
				cfg.AntiScanBanSec = n
			}
		case "log_enabled":
			cfg.LogEnabled = parseUCIBool(val)
		case "log_rate":
			if isValidRate(val) {
				cfg.LogRate = val
			}
		case "auto_update":
			cfg.AutoUpdate = parseUCIBool(val)
		case "update_hour":
			if n, ok := parseIntRange(val, 0, 23); ok {
				cfg.UpdateHour = n
			}
		}
	case "list":
		switch key {
		case "wan_ifaces":
			if val != "" {
				cfg.WanIfaces = append(cfg.WanIfaces, val)
			}
		case "feeds":
			if val != "" {
				cfg.Feeds = append(cfg.Feeds, val)
			}
		case "custom_feeds":
			if val != "" {
				cfg.CustomFeeds = append(cfg.CustomFeeds, val)
			}
		case "geoip_countries":
			cc := strings.TrimSpace(val)
			if countryCode.MatchString(cc) {
				cfg.GeoIPCountries = append(cfg.GeoIPCountries, strings.ToUpper(cc))
			} else if cc != "" {
				*invalidCountry = true
			}
		case "exempt_ports":
			if val != "" {
				cfg.ExemptPorts = append(cfg.ExemptPorts, val)
			}
		case "allowlist":
			if val != "" {
				cfg.Allowlist = append(cfg.Allowlist, val)
			}
		case "blocklist":
			if val != "" {
				cfg.Blocklist = append(cfg.Blocklist, val)
			}
		}
	}
}

func parseLinkageOption(l *LinkageConfig, kind, key, val string, burstStatuses *[]int, seenBurst *bool, seenMap map[int]bool) {
	switch kind {
	case "option":
		switch key {
		case "enabled":
			l.Enabled = parseUCIBool(val)
		case "probe_enabled":
			l.ProbeEnabled = parseUCIBool(val)
		case "probe_threshold":
			if n, ok := parseIntRange(val, 1, 20); ok {
				l.ProbeThreshold = n
			}
		case "probe_window":
			if n, ok := parseIntRange(val, 10, 600); ok {
				l.ProbeWindow = n
			}
		case "probe_ban_timeout":
			if n, ok := parseIntRange(val, 60, 604800); ok {
				l.ProbeBanSec = n
			}
		case "burst_enabled":
			l.BurstEnabled = parseUCIBool(val)
		case "burst_threshold":
			if n, ok := parseIntRange(val, 5, 1000); ok {
				l.BurstThreshold = n
			}
		case "burst_window":
			if n, ok := parseIntRange(val, 10, 600); ok {
				l.BurstWindow = n
			}
		case "burst_ban_timeout":
			if n, ok := parseIntRange(val, 60, 604800); ok {
				l.BurstBanSec = n
			}
		}
	case "list":
		switch key {
		case "extra_probe_paths":
			if val != "" {
				l.ExtraProbePaths = append(l.ExtraProbePaths, val)
			}
		case "burst_statuses":
			*seenBurst = true
			if code, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && isAllowedBurstStatus(code) && !seenMap[code] {
				seenMap[code] = true
				*burstStatuses = append(*burstStatuses, code)
			}
		}
	}
}

func parseSiteOption(st *siteParserState, kind, key, val string) {
	s := &st.site
	switch kind {
	case "option":
		switch key {
		case "name":
			s.Name = val
		case "enabled":
			s.Enabled = parseUCIBool(val)
		case "listen_ip":
			s.ListenIP = strings.TrimSpace(val)
		case "listen_port":
			if n, ok := parseIntRange(val, 1, 65535); ok {
				s.ListenPort = n
			}
		case "ipv6":
			s.IPv6 = parseUCIBool(val)
		case "tls":
			s.TLS = parseUCIBool(val)
		case "cert_path":
			s.CertPath = val
		case "key_path":
			s.KeyPath = val
		case "hsts":
			s.HSTS = parseUCIBool(val)
		case "sni_fallback":
			s.SNIFallback = parseUCIBool(val)
			st.setSNIFallback = true
		case "upstream":
			s.Upstream = val
		case "upstream_insecure":
			s.UpstreamInsecure = parseUCIBool(val)
		case "websocket":
			s.WebSocket = parseUCIBool(val)
		case "max_body_size":
			if val != "" {
				s.MaxBodySize = val
			}
		case "read_timeout":
			if n, ok := parseIntRange(val, 10, 3600); ok {
				s.ReadTimeout = n
			}
		case "access_scope":
			switch strings.ToLower(val) {
			case "public", "lan_only", "allowlist_only":
				s.AccessScope = strings.ToLower(val)
			}
		case "security_headers":
			s.SecurityHeaders = parseUCIBool(val)
		case "x_frame_options":
			switch strings.ToUpper(val) {
			case "SAMEORIGIN", "DENY":
				s.XFrameOptions = strings.ToUpper(val)
			case "OFF":
				s.XFrameOptions = "off"
			}
		case "probe_block":
			s.ProbeBlock = parseUCIBool(val)
			st.setProbeBlock = true
		case "limit_mode":
			switch strings.ToLower(val) {
			case "off", "relaxed", "strict", "custom":
				s.LimitMode = strings.ToLower(val)
				st.setLimitMode = true
			}
		case "limit_rate":
			if n, ok := parseIntRange(val, 1, 1000); ok {
				s.LimitRate = n
			}
		case "limit_burst":
			if n, ok := parseIntRange(val, 1, 5000); ok {
				s.LimitBurst = n
			}
		case "limit_conn":
			if n, ok := parseIntRange(val, 1, 1000); ok {
				s.LimitConn = n
			}
		}
	case "list":
		switch key {
		case "domains":
			if val != "" {
				s.Domains = append(s.Domains, val)
			}
		case "allow_cidrs":
			if val != "" {
				s.AllowCIDRs = append(s.AllowCIDRs, val)
			}
		case "deny_cidrs":
			if val != "" {
				s.DenyCIDRs = append(s.DenyCIDRs, val)
			}
		}
	}
}

func isAllowedBurstStatus(code int) bool {
	switch code {
	case 400, 401, 403, 404, 429, 444:
		return true
	}
	return false
}

func parseUCIBool(val string) bool {
	return val == "1" || strings.EqualFold(val, "true")
}

func parseIntRange(val string, minVal, maxVal int) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || n < minVal || n > maxVal {
		return 0, false
	}
	return n, true
}

func LoadNginxFile(path string) (LuciEntryConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return LuciEntryConfig{HTTPPort: 80, HTTPSPort: 443}, err
	}
	defer f.Close()
	return ParseNginxUCI(f)
}

// ParseNginxUCI parses OpenWrt /etc/config/nginx (`_lan` and optional `_redirect2ssl` sections).
func ParseNginxUCI(r io.Reader) (LuciEntryConfig, error) {
	entry := LuciEntryConfig{
		HTTPPort:  80,
		HTTPSPort: 443,
	}
	sc := bufio.NewScanner(r)
	section := ""
	seenLan := false
	seenRedirect := false

	for sc.Scan() {
		parts := tokenizeUCI(strings.TrimSpace(sc.Text()))
		if len(parts) == 0 {
			continue
		}
		if parts[0] == "config" {
			section = ""
			if len(parts) >= 3 && parts[1] == "server" {
				switch parts[2] {
				case "_lan":
					section = "_lan"
					seenLan = true
				case "_redirect2ssl":
					section = "_redirect2ssl"
					seenRedirect = true
				}
			}
			continue
		}
		if section == "" || len(parts) < 3 {
			continue
		}
		kind, key, val := parts[0], parts[1], parts[2]
		if kind != "list" && kind != "option" {
			continue
		}
		switch section {
		case "_lan":
			switch key {
			case "listen":
				ip, port, isIPv6, isSSL, ok := parseNginxListen(val)
				if !ok {
					continue
				}
				if isSSL {
					entry.HTTPSEnabled = true
					entry.HTTPSPort = port
				} else {
					entry.HTTPEnabled = true
					entry.HTTPPort = port
				}
				if isIPv6 {
					entry.IPv6 = true
				} else if ip != "" && entry.ListenIP == "" {
					entry.ListenIP = ip
				}
			case "include":
				if strings.TrimSpace(val) == "restrict_locally" {
					entry.LanOnly = true
				}
			case "ssl_certificate":
				entry.CertPath = val
			case "ssl_certificate_key":
				entry.KeyPath = val
			}
		case "_redirect2ssl":
			if key == "listen" {
				ip, port, isIPv6, isSSL, ok := parseNginxListen(val)
				if !ok || isSSL {
					continue
				}
				entry.HTTPEnabled = true
				entry.HTTPPort = port
				if isIPv6 {
					entry.IPv6 = true
				} else if ip != "" && entry.ListenIP == "" {
					entry.ListenIP = ip
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return entry, err
	}
	if !seenLan {
		return entry, fmt.Errorf("missing UCI section: config server '_lan'")
	}
	if seenRedirect && entry.HTTPEnabled && entry.HTTPSEnabled {
		entry.RedirectHTTPS = true
	}
	return entry, nil
}

func parseNginxListen(raw string) (ip string, port int, isIPv6 bool, isSSL bool, ok bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", 0, false, false, false
	}
	for _, tok := range fields[1:] {
		if tok == "ssl" {
			isSSL = true
		}
	}
	addrPort := fields[0]
	defaultPort := 80
	if isSSL {
		defaultPort = 443
	}

	if strings.HasPrefix(addrPort, "[") {
		end := strings.IndexByte(addrPort, ']')
		if end < 0 {
			return "", 0, false, false, false
		}
		host := addrPort[1:end]
		if host != "" {
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.Is6() || addr.Zone() != "" {
				return "", 0, false, false, false
			}
			if addr.IsUnspecified() {
				isIPv6 = true
				host = ""
			} else {
				host = addr.String()
			}
		} else {
			isIPv6 = true
		}
		rest := addrPort[end+1:]
		if rest == "" {
			return host, defaultPort, isIPv6, isSSL, true
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, false, false, false
		}
		p, err := strconv.Atoi(rest[1:])
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false, false, false
		}
		return host, p, isIPv6, isSSL, true
	}

	if idx := strings.LastIndexByte(addrPort, ':'); idx >= 0 {
		host := addrPort[:idx]
		p, err := strconv.Atoi(addrPort[idx+1:])
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false, false, false
		}
		if host == "*" || host == "0.0.0.0" {
			host = ""
		}
		return host, p, false, isSSL, true
	}

	if p, err := strconv.Atoi(addrPort); err == nil {
		if p < 1 || p > 65535 {
			return "", 0, false, false, false
		}
		return "", p, false, isSSL, true
	}

	if addr, err := netip.ParseAddr(addrPort); err == nil && addr.Is4() {
		return addr.String(), defaultPort, false, isSSL, true
	}
	return "", 0, false, false, false
}

// ValidateLuciEntry validates LuciEntryConfig constraints before rendering /etc/config/nginx.
func ValidateLuciEntry(e LuciEntryConfig) error {
	if !e.HTTPEnabled && !e.HTTPSEnabled {
		return fmt.Errorf("at least one of HTTP or HTTPS must be enabled")
	}
	if e.HTTPEnabled && (e.HTTPPort < 1 || e.HTTPPort > 65535) {
		return fmt.Errorf("invalid HTTP port: %d", e.HTTPPort)
	}
	if e.HTTPSEnabled && (e.HTTPSPort < 1 || e.HTTPSPort > 65535) {
		return fmt.Errorf("invalid HTTPS port: %d", e.HTTPSPort)
	}
	if e.HTTPEnabled && e.HTTPSEnabled && e.HTTPPort == e.HTTPSPort {
		return fmt.Errorf("HTTP and HTTPS ports cannot be identical: %d", e.HTTPPort)
	}
	if e.RedirectHTTPS && (!e.HTTPEnabled || !e.HTTPSEnabled) {
		return fmt.Errorf("redirect_https requires both HTTP and HTTPS enabled")
	}
	if e.ListenIP != "" {
		addr, err := netip.ParseAddr(e.ListenIP)
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("invalid listen_ip: %q", e.ListenIP)
		}
	}
	return nil
}

// ParseExemptPorts validates and splits exempt port specs like "udp/500", "tcp/51798", "both/51798".
func ParseExemptPorts(specs []string) (tcpPorts []string, udpPorts []string) {
	seenTCP := map[string]bool{}
	seenUDP := map[string]bool{}
	for _, raw := range specs {
		s := strings.TrimSpace(strings.ToLower(raw))
		if s == "" {
			continue
		}
		proto := "both"
		portSpec := s
		if strings.Contains(s, "/") {
			parts := strings.SplitN(s, "/", 2)
			proto = strings.TrimSpace(parts[0])
			portSpec = strings.TrimSpace(parts[1])
		}
		if !isValidPortSpec(portSpec) {
			continue
		}
		switch proto {
		case "tcp":
			if !seenTCP[portSpec] {
				seenTCP[portSpec] = true
				tcpPorts = append(tcpPorts, portSpec)
			}
		case "udp":
			if !seenUDP[portSpec] {
				seenUDP[portSpec] = true
				udpPorts = append(udpPorts, portSpec)
			}
		case "both", "tcpudp", "all":
			if !seenTCP[portSpec] {
				seenTCP[portSpec] = true
				tcpPorts = append(tcpPorts, portSpec)
			}
			if !seenUDP[portSpec] {
				seenUDP[portSpec] = true
				udpPorts = append(udpPorts, portSpec)
			}
		}
	}
	return tcpPorts, udpPorts
}

func isValidPortSpec(s string) bool {
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		a, err1 := strconv.Atoi(parts[0])
		b, err2 := strconv.Atoi(parts[1])
		return err1 == nil && err2 == nil && a >= 1 && b <= 65535 && a <= b
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func isValidRate(s string) bool {
	parts := strings.SplitN(strings.TrimSpace(s), "/", 2)
	if len(parts) != 2 {
		return false
	}
	n, err := strconv.Atoi(parts[0])
	if err != nil || n < 1 || n > 1000 {
		return false
	}
	switch parts[1] {
	case "second", "minute", "hour":
		return true
	}
	return false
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

func FormatDurationSec(sec int) string {
	return fmt.Sprintf("%ds", sec)
}
