package config

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const (
	ErrMissingMain             = "MISSING_MAIN"
	ErrUnsupportedLegacyConfig = "UNSUPPORTED_LEGACY_CONFIG"
	ErrAnonymousSite           = "ANONYMOUS_SITE"
	ErrInvalidSiteID           = "INVALID_SITE_ID"
	ErrUnknownOption           = "UNKNOWN_OPTION"
	ErrInvalidValue            = "INVALID_VALUE"
	ErrOutOfRange              = "OUT_OF_RANGE"
	ErrMissingRequired         = "MISSING_REQUIRED"
)

// ConfigError represents a structured UCI parsing or validation error.
type ConfigError struct {
	Code    string `json:"code"`
	Section string `json:"section,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

func (e *ConfigError) Error() string {
	if e == nil {
		return ""
	}
	if e.Section != "" && e.Field != "" {
		return fmt.Sprintf("%s (%s.%s): %s", e.Code, e.Section, e.Field, e.Message)
	}
	if e.Section != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Section, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

type ExemptPort struct {
	Proto string // "tcp", "udp", or "both"
	Port  string // "500" or "50000-50100"
}

type LinkageConfig struct {
	Mode            string // "off", "monitor", "active"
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
	ID                  string
	Name                string
	Enabled             bool
	Domains             []string
	ListenIP            string
	ListenPort          int
	IPv6                bool
	TLS                 bool
	CertPath            string
	KeyPath             string
	ForceHTTPS          bool
	HSTS                bool
	SNIFallback         bool
	Upstream            string
	UpstreamInsecure    bool
	WebSocket           bool
	MaxBodySize         string
	ReadTimeout         int
	AccessScope         string
	AllowCIDRs          []string
	DenyCIDRs           []string
	SecurityHeaders     bool
	XFrameOptions       string
	ProbeBlock          bool
	LimitMode           string
	LinkageMode         string
	LimitRate           int
	LimitBurst          int
	LimitConn           int
	ExplicitSNIFallback bool
	ExplicitProbeBlock  bool
	ExplicitLimitMode   bool
	ExplicitLinkageMode bool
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

type GeoRuleConfig struct {
	ID        string
	Name      string
	Enabled   bool
	Ports     []string
	Mode      string // "allow", "block"
	Countries []string
}

type Config struct {
	Enabled           bool
	WanIfaces         []string
	Feeds             []string
	CustomFeeds       []string
	GeoIPMode         string // "off", "allow", "block"
	GeoIPCountries    []string
	GeoRules          []GeoRuleConfig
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

// AllGeoCountries returns the deduplicated uppercase country codes needed by
// global GeoIP (when enabled) and all enabled per-port GeoIP rules.
func (c Config) AllGeoCountries() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(list []string) {
		for _, raw := range list {
			cc := strings.ToUpper(strings.TrimSpace(raw))
			if len(cc) != 2 || seen[cc] {
				continue
			}
			seen[cc] = true
			out = append(out, cc)
		}
	}
	if c.GeoIPMode == "allow" || c.GeoIPMode == "block" {
		add(c.GeoIPCountries)
	}
	for _, r := range c.GeoRules {
		if r.Enabled && (r.Mode == "allow" || r.Mode == "block") {
			add(r.Countries)
		}
	}
	return out
}

func DefaultLinkage() LinkageConfig {
	return LinkageConfig{
		Mode:           "active",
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

// SiteScopeDefaults returns the V2 default values derived from a site's access_scope.
func SiteScopeDefaults(scope string) (sniFallback, probeBlock bool, limitMode, linkageMode string) {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "allowlist_only", "public":
		return true, true, "relaxed", "inherit"
	default:
		return false, false, "off", "off"
	}
}

func DefaultSite(id string) SiteConfig {
	sniFallback, probeBlock, limitMode, linkageMode := SiteScopeDefaults("lan_only")
	return SiteConfig{
		ID:               id,
		Enabled:          false,
		ListenPort:       0,
		TLS:              true,
		ForceHTTPS:       true,
		WebSocket:        true,
		HSTS:             false,
		MaxBodySize:      "64m",
		ReadTimeout:      120,
		AccessScope:      "lan_only",
		SecurityHeaders:  true,
		XFrameOptions:    "SAMEORIGIN",
		UpstreamInsecure: false,
		SNIFallback:      sniFallback,
		ProbeBlock:       probeBlock,
		LimitMode:        limitMode,
		LinkageMode:      linkageMode,
		LimitRate:        20,
		LimitBurst:       60,
		LimitConn:        30,
	}
}

// SiteDefaultsSpec returns Go's authoritative V2 defaults table for new sites.
func SiteDefaultsSpec() map[string]any {
	d := DefaultSite("")
	scopes := make(map[string]any, 3)
	for _, scope := range []string{"lan_only", "allowlist_only", "public"} {
		sni, probe, limitMode, linkageMode := SiteScopeDefaults(scope)
		scopes[scope] = map[string]any{
			"sni_fallback": sni,
			"probe_block":  probe,
			"limit_mode":   limitMode,
			"linkage_mode": linkageMode,
		}
	}
	return map[string]any{
		"enabled":           d.Enabled,
		"access_scope":      d.AccessScope,
		"listen_port":       d.ListenPort,
		"tls":               d.TLS,
		"force_https":       d.ForceHTTPS,
		"websocket":         d.WebSocket,
		"hsts":              d.HSTS,
		"max_body_size":     d.MaxBodySize,
		"read_timeout":      d.ReadTimeout,
		"security_headers":  d.SecurityHeaders,
		"x_frame_options":   d.XFrameOptions,
		"upstream_insecure": d.UpstreamInsecure,
		"limit_rate":        d.LimitRate,
		"limit_burst":       d.LimitBurst,
		"limit_conn":        d.LimitConn,
		"scopes":            scopes,
	}
}

func Default() Config {
	return Config{
		Enabled:           false,
		Feeds:             []string{"littlejake_all", "spamhaus_dropv6"},
		GeoIPMode:         "off",
		GeoIPCountries:    nil,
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

var (
	countryCodeRe = regexp.MustCompile(`^[A-Za-z]{2}$`)
	siteIDRe      = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	feedIDRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	maxBodySizeRe = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,9}[kKmMgG]?)$`)
)

func finalizeSite(s SiteConfig) SiteConfig {
	sniFallback, probeBlock, limitMode, linkageMode := SiteScopeDefaults(s.AccessScope)
	if !s.ExplicitSNIFallback {
		s.SNIFallback = sniFallback
	}
	if !s.ExplicitProbeBlock {
		s.ProbeBlock = probeBlock
	}
	if !s.ExplicitLimitMode {
		s.LimitMode = limitMode
	}
	if !s.ExplicitLinkageMode {
		s.LinkageMode = linkageMode
	}
	return s
}

// ParseUCI strictly parses V2 guardlab.main, linkage, and named site and geo_rule sections.
func ParseUCI(r io.Reader) (Config, error) {
	cfg := Default()
	sc := bufio.NewScanner(r)
	section := ""
	sectionLabel := ""
	seenMain := false
	seenLinkage := false

	var curSite *SiteConfig
	var curGeoRule *GeoRuleConfig
	var curGeoRuleCountries map[string]bool
	seenSiteIDs := make(map[string]bool)
	seenGeoRuleIDs := make(map[string]bool)
	seenCountries := make(map[string]bool)
	seenFeeds := make(map[string]bool)

	var burstStatuses []int
	seenBurstStatuses := false
	seenBurstMap := make(map[int]bool)

	flushSection := func() error {
		if section == "main" && cfg.GeoIPMode != "off" && len(cfg.GeoIPCountries) == 0 {
			return &ConfigError{
				Code:    ErrMissingRequired,
				Section: "main",
				Field:   "geoip_countries",
				Message: "global GeoIP allow or block mode requires at least one country",
			}
		}
		if section == "site" && curSite != nil {
			cfg.Sites = append(cfg.Sites, finalizeSite(*curSite))
			curSite = nil
		}
		if section == "geo_rule" && curGeoRule != nil {
			if curGeoRule.Enabled && len(curGeoRule.Ports) == 0 {
				return &ConfigError{
					Code:    ErrMissingRequired,
					Section: curGeoRule.ID,
					Field:   "ports",
					Message: "enabled geo_rule requires at least one port",
				}
			}
			if curGeoRule.Enabled && len(curGeoRule.Countries) == 0 {
				return &ConfigError{
					Code:    ErrMissingRequired,
					Section: curGeoRule.ID,
					Field:   "countries",
					Message: "enabled geo_rule requires at least one country",
				}
			}
			cfg.GeoRules = append(cfg.GeoRules, *curGeoRule)
			curGeoRule = nil
			curGeoRuleCountries = nil
		}
		if section == "linkage" && seenBurstStatuses {
			if len(burstStatuses) == 0 {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "linkage",
					Field:   "burst_statuses",
					Message: "burst_statuses list cannot be empty",
				}
			}
			cfg.Linkage.BurstStatuses = burstStatuses
		}
		return nil
	}

	for sc.Scan() {
		parts := tokenizeUCI(strings.TrimSpace(sc.Text()))
		if len(parts) == 0 {
			continue
		}
		if parts[0] == "package" && section == "" {
			if len(parts) == 2 && parts[1] == "guardlab" {
				continue
			}
			return cfg, &ConfigError{
				Code:    ErrUnsupportedLegacyConfig,
				Message: fmt.Sprintf("unsupported UCI package directive %q", strings.Join(parts, " ")),
			}
		}
		if parts[0] == "config" {
			if err := flushSection(); err != nil {
				return cfg, err
			}
			section = ""
			sectionLabel = ""
			if len(parts) < 2 {
				return cfg, &ConfigError{
					Code:    ErrMissingRequired,
					Message: "missing section type in config directive",
				}
			}
			switch parts[1] {
			case "guardlab":
				if len(parts) != 3 || parts[2] != "main" {
					return cfg, &ConfigError{
						Code:    ErrUnsupportedLegacyConfig,
						Section: "guardlab",
						Message: "only config guardlab 'main' is supported in V2",
					}
				}
				if seenMain {
					return cfg, &ConfigError{
						Code:    ErrUnsupportedLegacyConfig,
						Section: "main",
						Message: "duplicate guardlab 'main' section",
					}
				}
				section = "main"
				sectionLabel = "main"
				cfg.Feeds = nil
				cfg.GeoIPCountries = nil
				seenMain = true
			case "linkage":
				if len(parts) > 3 || (len(parts) == 3 && parts[2] != "linkage") {
					return cfg, &ConfigError{
						Code:    ErrUnsupportedLegacyConfig,
						Section: "linkage",
						Message: "only config linkage 'linkage' is supported in V2",
					}
				}
				if seenLinkage {
					return cfg, &ConfigError{
						Code:    ErrUnsupportedLegacyConfig,
						Section: "linkage",
						Message: "duplicate linkage section",
					}
				}
				section = "linkage"
				sectionLabel = "linkage"
				seenLinkage = true
			case "site":
				if len(parts) < 3 || parts[2] == "" {
					return cfg, &ConfigError{
						Code:    ErrAnonymousSite,
						Section: "site",
						Message: "anonymous site section is not supported in V2; specify a named site ID",
					}
				}
				if len(parts) > 3 {
					return cfg, &ConfigError{
						Code:    ErrInvalidSiteID,
						Section: parts[2],
						Field:   "id",
						Message: "unexpected extra tokens in site section header",
					}
				}
				id := parts[2]
				if !siteIDRe.MatchString(id) {
					return cfg, &ConfigError{
						Code:    ErrInvalidSiteID,
						Section: id,
						Field:   "id",
						Message: fmt.Sprintf("invalid site ID %q: must match ^[A-Za-z0-9_]{1,32}$", id),
					}
				}
				if seenSiteIDs[id] {
					return cfg, &ConfigError{
						Code:    ErrInvalidSiteID,
						Section: id,
						Field:   "id",
						Message: fmt.Sprintf("duplicate site ID %q", id),
					}
				}
				seenSiteIDs[id] = true
				section = "site"
				sectionLabel = id
				site := DefaultSite(id)
				curSite = &site
			case "geo_rule":
				if len(parts) < 3 || parts[2] == "" {
					return cfg, &ConfigError{
						Code:    ErrMissingRequired,
						Section: "geo_rule",
						Message: "anonymous geo_rule section is not supported; specify a named rule ID",
					}
				}
				if len(parts) > 3 {
					return cfg, &ConfigError{
						Code:    ErrInvalidValue,
						Section: parts[2],
						Field:   "id",
						Message: "unexpected extra tokens in geo_rule section header",
					}
				}
				id := parts[2]
				if !siteIDRe.MatchString(id) {
					return cfg, &ConfigError{
						Code:    ErrInvalidValue,
						Section: id,
						Field:   "id",
						Message: fmt.Sprintf("invalid geo_rule ID %q: must match ^[A-Za-z0-9_]{1,32}$", id),
					}
				}
				if seenGeoRuleIDs[id] {
					return cfg, &ConfigError{
						Code:    ErrInvalidValue,
						Section: id,
						Field:   "id",
						Message: fmt.Sprintf("duplicate geo_rule ID %q", id),
					}
				}
				seenGeoRuleIDs[id] = true
				section = "geo_rule"
				sectionLabel = id
				rule := GeoRuleConfig{ID: id, Enabled: true, Mode: "allow"}
				curGeoRule = &rule
				curGeoRuleCountries = make(map[string]bool)
			default:
				return cfg, &ConfigError{
					Code:    ErrUnsupportedLegacyConfig,
					Section: parts[1],
					Message: fmt.Sprintf("unsupported UCI section type %q in V2", parts[1]),
				}
			}
			continue
		}
		if section == "" {
			return cfg, &ConfigError{
				Code:    ErrInvalidValue,
				Message: fmt.Sprintf("unexpected directive %q outside UCI section", parts[0]),
			}
		}
		kind := parts[0]
		if kind != "option" && kind != "list" {
			return cfg, &ConfigError{
				Code:    ErrInvalidValue,
				Section: sectionLabel,
				Message: fmt.Sprintf("unsupported UCI directive %q", kind),
			}
		}
		if len(parts) < 3 {
			field := ""
			if len(parts) >= 2 {
				field = parts[1]
			}
			return cfg, &ConfigError{
				Code:    ErrMissingRequired,
				Section: sectionLabel,
				Field:   field,
				Message: fmt.Sprintf("missing value for %s %q", kind, field),
			}
		}
		if len(parts) > 3 {
			return cfg, &ConfigError{
				Code:    ErrInvalidValue,
				Section: sectionLabel,
				Field:   parts[1],
				Message: fmt.Sprintf("unexpected extra tokens for %s %q", kind, parts[1]),
			}
		}
		key, val := parts[1], parts[2]
		switch section {
		case "main":
			if err := parseMainOption(&cfg, kind, key, val, seenCountries, seenFeeds); err != nil {
				return cfg, err
			}
		case "linkage":
			if err := parseLinkageOption(&cfg.Linkage, kind, key, val, &burstStatuses, &seenBurstStatuses, seenBurstMap); err != nil {
				return cfg, err
			}
		case "site":
			if err := parseSiteOption(curSite, kind, key, val); err != nil {
				return cfg, err
			}
		case "geo_rule":
			if err := parseGeoRuleOption(curGeoRule, kind, key, val, curGeoRuleCountries); err != nil {
				return cfg, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, err
	}
	if err := flushSection(); err != nil {
		return cfg, err
	}
	if !seenMain {
		return cfg, &ConfigError{
			Code:    ErrMissingMain,
			Section: "main",
			Message: "missing UCI section: config guardlab 'main'",
		}
	}
	return cfg, nil
}

func parseMainOption(cfg *Config, kind, key, val string, seenCountries, seenFeeds map[string]bool) error {
	switch kind {
	case "option":
		switch key {
		case "enabled":
			b, err := parseStrictBool("main", key, val)
			if err != nil {
				return err
			}
			cfg.Enabled = b
		case "auto_exempt_nginx":
			b, err := parseStrictBool("main", key, val)
			if err != nil {
				return err
			}
			cfg.AutoExemptNginx = b
		case "geoip_mode":
			mode := strings.ToLower(strings.TrimSpace(val))
			switch mode {
			case "allow", "block", "off":
				cfg.GeoIPMode = mode
			default:
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "main",
					Field:   key,
					Message: fmt.Sprintf("invalid geoip_mode %q: expected off|allow|block", val),
				}
			}
		case "antiscan_enabled":
			b, err := parseStrictBool("main", key, val)
			if err != nil {
				return err
			}
			cfg.AntiScanEnabled = b
		case "antiscan_threshold":
			n, err := parseStrictIntRange("main", key, val, 3, 1000)
			if err != nil {
				return err
			}
			cfg.AntiScanThreshold = n
		case "antiscan_window":
			n, err := parseStrictIntRange("main", key, val, 1, 300)
			if err != nil {
				return err
			}
			cfg.AntiScanWindow = n
		case "antiscan_ban_timeout":
			n, err := parseStrictIntRange("main", key, val, 60, 604800)
			if err != nil {
				return err
			}
			cfg.AntiScanBanSec = n
		case "log_enabled":
			b, err := parseStrictBool("main", key, val)
			if err != nil {
				return err
			}
			cfg.LogEnabled = b
		case "log_rate":
			rate, err := parseStrictRate("main", key, val)
			if err != nil {
				return err
			}
			cfg.LogRate = rate
		case "auto_update":
			b, err := parseStrictBool("main", key, val)
			if err != nil {
				return err
			}
			cfg.AutoUpdate = b
		case "update_hour":
			n, err := parseStrictIntRange("main", key, val, 0, 23)
			if err != nil {
				return err
			}
			cfg.UpdateHour = n
		default:
			return &ConfigError{
				Code:    ErrUnknownOption,
				Section: "main",
				Field:   key,
				Message: fmt.Sprintf("unknown option %q in main", key),
			}
		}
	case "list":
		switch key {
		case "wan_ifaces":
			iface := strings.TrimSpace(val)
			if iface == "" || strings.ContainsAny(iface, " \t\r\n") {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "main",
					Field:   key,
					Message: fmt.Sprintf("invalid wan_ifaces entry %q", val),
				}
			}
			cfg.WanIfaces = append(cfg.WanIfaces, iface)
		case "feeds":
			feedID := strings.TrimSpace(val)
			if !feedIDRe.MatchString(feedID) {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "main",
					Field:   key,
					Message: fmt.Sprintf("invalid feed ID %q", val),
				}
			}
			if !seenFeeds[feedID] {
				seenFeeds[feedID] = true
				cfg.Feeds = append(cfg.Feeds, feedID)
			}
		case "custom_feeds":
			cf := strings.TrimSpace(val)
			if !validCustomFeedURL(cf) {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "main",
					Field:   key,
					Message: "custom feed must be a valid HTTP or HTTPS URL",
				}
			}
			// Feed consumers match lowercase schemes. Preserve the rest byte
			// for byte, including signed queries and the original escaping.
			scheme, rest, _ := strings.Cut(cf, ":")
			cfg.CustomFeeds = append(cfg.CustomFeeds, strings.ToLower(scheme)+":"+rest)
		case "geoip_countries":
			cc := strings.TrimSpace(val)
			if !countryCodeRe.MatchString(cc) {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "main",
					Field:   key,
					Message: fmt.Sprintf("invalid geoip_countries entry %q: expected two ASCII letters", val),
				}
			}
			upper := strings.ToUpper(cc)
			if !seenCountries[upper] {
				seenCountries[upper] = true
				cfg.GeoIPCountries = append(cfg.GeoIPCountries, upper)
			}
		case "exempt_ports":
			norm, err := parseStrictExemptPort("main", key, val)
			if err != nil {
				return err
			}
			cfg.ExemptPorts = append(cfg.ExemptPorts, norm)
		case "allowlist", "blocklist":
			entry, err := parseStrictIPOrCIDR("main", key, val)
			if err != nil {
				return err
			}
			if key == "allowlist" {
				cfg.Allowlist = append(cfg.Allowlist, entry)
			} else {
				cfg.Blocklist = append(cfg.Blocklist, entry)
			}
		default:
			return &ConfigError{
				Code:    ErrUnknownOption,
				Section: "main",
				Field:   key,
				Message: fmt.Sprintf("unknown list %q in main", key),
			}
		}
	}
	return nil
}

// Keep parse errors private: net/url errors can contain credentials and tokens.
func validCustomFeedURL(raw string) bool {
	if strings.ContainsFunc(raw, unicode.IsSpace) || strings.ContainsFunc(raw, unicode.IsControl) || strings.Contains(raw, "\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	// Parse leaves the query untouched, including malformed percent escapes.
	_, err = url.QueryUnescape(u.RawQuery)
	return err == nil
}

func parseGeoRuleOption(r *GeoRuleConfig, kind, key, val string, seenCountries map[string]bool) error {
	sec := r.ID
	switch kind {
	case "option":
		switch key {
		case "enabled":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			r.Enabled = b
		case "name":
			r.Name = strings.TrimSpace(val)
		case "mode":
			mode := strings.ToLower(strings.TrimSpace(val))
			switch mode {
			case "allow", "block":
				r.Mode = mode
			default:
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: sec,
					Field:   key,
					Message: fmt.Sprintf("invalid geo_rule mode %q: expected allow|block", val),
				}
			}
		default:
			return &ConfigError{
				Code:    ErrUnknownOption,
				Section: sec,
				Field:   key,
				Message: fmt.Sprintf("unknown option %q in geo_rule %s", key, sec),
			}
		}
	case "list":
		switch key {
		case "ports":
			norm, err := parseStrictExemptPort(sec, key, val)
			if err != nil {
				return err
			}
			r.Ports = append(r.Ports, norm)
		case "countries":
			cc := strings.TrimSpace(val)
			if !countryCodeRe.MatchString(cc) {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: sec,
					Field:   key,
					Message: fmt.Sprintf("invalid countries entry %q: expected two ASCII letters", val),
				}
			}
			upper := strings.ToUpper(cc)
			if !seenCountries[upper] {
				seenCountries[upper] = true
				r.Countries = append(r.Countries, upper)
			}
		default:
			return &ConfigError{
				Code:    ErrUnknownOption,
				Section: sec,
				Field:   key,
				Message: fmt.Sprintf("unknown list %q in geo_rule %s", key, sec),
			}
		}
	}
	return nil
}

func parseLinkageOption(l *LinkageConfig, kind, key, val string, burstStatuses *[]int, seenBurst *bool, seenMap map[int]bool) error {
	switch kind {
	case "option":
		switch key {
		case "enabled":
			return &ConfigError{
				Code:    ErrUnsupportedLegacyConfig,
				Section: "linkage",
				Field:   "enabled",
				Message: "legacy linkage.enabled is not supported in V2; use option mode 'off|monitor|active'",
			}
		case "mode":
			mode := strings.ToLower(strings.TrimSpace(val))
			switch mode {
			case "off", "monitor", "active":
				l.Mode = mode
			default:
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "linkage",
					Field:   key,
					Message: fmt.Sprintf("invalid linkage mode %q: expected off|monitor|active", val),
				}
			}
		case "probe_enabled":
			b, err := parseStrictBool("linkage", key, val)
			if err != nil {
				return err
			}
			l.ProbeEnabled = b
		case "probe_threshold":
			n, err := parseStrictIntRange("linkage", key, val, 1, 20)
			if err != nil {
				return err
			}
			l.ProbeThreshold = n
		case "probe_window":
			n, err := parseStrictIntRange("linkage", key, val, 10, 600)
			if err != nil {
				return err
			}
			l.ProbeWindow = n
		case "probe_ban_timeout":
			n, err := parseStrictIntRange("linkage", key, val, 60, 604800)
			if err != nil {
				return err
			}
			l.ProbeBanSec = n
		case "burst_enabled":
			b, err := parseStrictBool("linkage", key, val)
			if err != nil {
				return err
			}
			l.BurstEnabled = b
		case "burst_threshold":
			n, err := parseStrictIntRange("linkage", key, val, 5, 1000)
			if err != nil {
				return err
			}
			l.BurstThreshold = n
		case "burst_window":
			n, err := parseStrictIntRange("linkage", key, val, 10, 600)
			if err != nil {
				return err
			}
			l.BurstWindow = n
		case "burst_ban_timeout":
			n, err := parseStrictIntRange("linkage", key, val, 60, 604800)
			if err != nil {
				return err
			}
			l.BurstBanSec = n
		default:
			return &ConfigError{
				Code:    ErrUnknownOption,
				Section: "linkage",
				Field:   key,
				Message: fmt.Sprintf("unknown option %q in linkage", key),
			}
		}
	case "list":
		switch key {
		case "extra_probe_paths":
			p := strings.TrimSpace(val)
			if p == "" || strings.ContainsAny(p, "\r\n") {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "linkage",
					Field:   key,
					Message: fmt.Sprintf("invalid extra_probe_paths entry %q", val),
				}
			}
			l.ExtraProbePaths = append(l.ExtraProbePaths, p)
		case "burst_statuses":
			*seenBurst = true
			code, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || !isAllowedBurstStatus(code) {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: "linkage",
					Field:   key,
					Message: fmt.Sprintf("invalid burst_statuses entry %q: expected one of 400, 401, 403, 404, 429, 444", val),
				}
			}
			if !seenMap[code] {
				seenMap[code] = true
				*burstStatuses = append(*burstStatuses, code)
			}
		default:
			return &ConfigError{
				Code:    ErrUnknownOption,
				Section: "linkage",
				Field:   key,
				Message: fmt.Sprintf("unknown list %q in linkage", key),
			}
		}
	}
	return nil
}

func parseSiteOption(s *SiteConfig, kind, key, val string) error {
	sec := s.ID
	switch kind {
	case "option":
		switch key {
		case "name":
			s.Name = val
		case "enabled":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.Enabled = b
		case "listen_ip":
			ipStr := strings.TrimSpace(val)
			if ipStr != "" {
				addr, err := netip.ParseAddr(ipStr)
				if err != nil || addr.Zone() != "" {
					return &ConfigError{
						Code:    ErrInvalidValue,
						Section: sec,
						Field:   key,
						Message: fmt.Sprintf("invalid listen_ip %q", val),
					}
				}
				ipStr = addr.String()
			}
			s.ListenIP = ipStr
		case "listen_port":
			n, err := parseStrictIntRange(sec, key, val, 1, 65535)
			if err != nil {
				return err
			}
			s.ListenPort = n
		case "ipv6":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.IPv6 = b
		case "tls":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.TLS = b
		case "cert_path":
			s.CertPath = strings.TrimSpace(val)
		case "key_path":
			s.KeyPath = strings.TrimSpace(val)
		case "force_https":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.ForceHTTPS = b
		case "hsts":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.HSTS = b
		case "sni_fallback":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.SNIFallback = b
			s.ExplicitSNIFallback = true
		case "upstream":
			s.Upstream = strings.TrimSpace(val)
		case "upstream_insecure":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.UpstreamInsecure = b
		case "websocket":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.WebSocket = b
		case "max_body_size":
			trimmed := strings.TrimSpace(val)
			if !maxBodySizeRe.MatchString(trimmed) {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: sec,
					Field:   key,
					Message: fmt.Sprintf("invalid max_body_size %q", val),
				}
			}
			s.MaxBodySize = trimmed
		case "read_timeout":
			n, err := parseStrictIntRange(sec, key, val, 10, 3600)
			if err != nil {
				return err
			}
			s.ReadTimeout = n
		case "access_scope":
			scope := strings.ToLower(strings.TrimSpace(val))
			switch scope {
			case "public", "lan_only", "allowlist_only":
				s.AccessScope = scope
			default:
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: sec,
					Field:   key,
					Message: fmt.Sprintf("invalid access_scope %q: expected public|lan_only|allowlist_only", val),
				}
			}
		case "security_headers":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.SecurityHeaders = b
		case "x_frame_options":
			switch strings.ToUpper(strings.TrimSpace(val)) {
			case "SAMEORIGIN":
				s.XFrameOptions = "SAMEORIGIN"
			case "DENY":
				s.XFrameOptions = "DENY"
			case "OFF":
				s.XFrameOptions = "off"
			default:
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: sec,
					Field:   key,
					Message: fmt.Sprintf("invalid x_frame_options %q: expected SAMEORIGIN|DENY|off", val),
				}
			}
		case "probe_block":
			b, err := parseStrictBool(sec, key, val)
			if err != nil {
				return err
			}
			s.ProbeBlock = b
			s.ExplicitProbeBlock = true
		case "limit_mode":
			mode := strings.ToLower(strings.TrimSpace(val))
			switch mode {
			case "off", "relaxed", "strict", "custom":
				s.LimitMode = mode
				s.ExplicitLimitMode = true
			default:
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: sec,
					Field:   key,
					Message: fmt.Sprintf("invalid limit_mode %q: expected off|relaxed|strict|custom", val),
				}
			}
		case "linkage_mode":
			mode := strings.ToLower(strings.TrimSpace(val))
			switch mode {
			case "inherit", "monitor", "off":
				s.LinkageMode = mode
				s.ExplicitLinkageMode = true
			default:
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: sec,
					Field:   key,
					Message: fmt.Sprintf("invalid linkage_mode %q: expected inherit|monitor|off", val),
				}
			}
		case "limit_rate":
			n, err := parseStrictIntRange(sec, key, val, 1, 1000)
			if err != nil {
				return err
			}
			s.LimitRate = n
		case "limit_burst":
			n, err := parseStrictIntRange(sec, key, val, 1, 5000)
			if err != nil {
				return err
			}
			s.LimitBurst = n
		case "limit_conn":
			n, err := parseStrictIntRange(sec, key, val, 1, 1000)
			if err != nil {
				return err
			}
			s.LimitConn = n
		default:
			return &ConfigError{
				Code:    ErrUnknownOption,
				Section: sec,
				Field:   key,
				Message: fmt.Sprintf("unknown option %q in site %q", key, sec),
			}
		}
	case "list":
		switch key {
		case "domains":
			d := strings.TrimSpace(val)
			if d == "" || strings.ContainsAny(d, " \t\r\n") {
				return &ConfigError{
					Code:    ErrInvalidValue,
					Section: sec,
					Field:   key,
					Message: fmt.Sprintf("invalid domains entry %q", val),
				}
			}
			s.Domains = append(s.Domains, d)
		case "allow_cidrs", "deny_cidrs":
			entry, err := parseStrictIPOrCIDR(sec, key, val)
			if err != nil {
				return err
			}
			if key == "allow_cidrs" {
				s.AllowCIDRs = append(s.AllowCIDRs, entry)
			} else {
				s.DenyCIDRs = append(s.DenyCIDRs, entry)
			}
		default:
			return &ConfigError{
				Code:    ErrUnknownOption,
				Section: sec,
				Field:   key,
				Message: fmt.Sprintf("unknown list %q in site %q", key, sec),
			}
		}
	}
	return nil
}

func isAllowedBurstStatus(code int) bool {
	switch code {
	case 400, 401, 403, 404, 429, 444:
		return true
	}
	return false
}

func parseStrictBool(section, field, val string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	default:
		return false, &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("invalid boolean %q: expected 0|1|true|false", val),
		}
	}
}

func parseStrictIntRange(section, field, val string, minVal, maxVal int) (int, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return 0, &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: "empty integer value",
		}
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("invalid integer %q", val),
		}
	}
	if n < minVal || n > maxVal {
		return 0, &ConfigError{
			Code:    ErrOutOfRange,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("value %d out of range [%d, %d]", n, minVal, maxVal),
		}
	}
	return n, nil
}

func parseStrictRate(section, field, val string) (string, error) {
	parts := strings.SplitN(strings.TrimSpace(val), "/", 2)
	if len(parts) != 2 {
		return "", &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("invalid log_rate %q: expected <1..1000>/<second|minute|hour>", val),
		}
	}
	n, err := parseStrictIntRange(section, field, parts[0], 1, 1000)
	if err != nil {
		return "", err
	}
	unit := strings.ToLower(strings.TrimSpace(parts[1]))
	switch unit {
	case "second", "minute", "hour":
		return fmt.Sprintf("%d/%s", n, unit), nil
	default:
		return "", &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("invalid log_rate unit %q: expected second|minute|hour", parts[1]),
		}
	}
}

func parseStrictExemptPort(section, field, val string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(val))
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return "", &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("invalid exempt_ports entry %q: expected <tcp|udp|both>/<port[-port]>", val),
		}
	}
	proto := parts[0]
	portSpec := parts[1]
	switch proto {
	case "tcp", "udp", "both":
	default:
		return "", &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("invalid exempt_ports protocol %q: expected tcp|udp|both", proto),
		}
	}
	if !isStrictPortSpec(portSpec) {
		return "", &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("invalid exempt_ports port spec %q", portSpec),
		}
	}
	return proto + "/" + portSpec, nil
}

func parseStrictIPOrCIDR(section, field, val string) (string, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "", &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("empty %s entry", field),
		}
	}
	if strings.Contains(trimmed, "/") {
		p, err := netip.ParsePrefix(trimmed)
		if err != nil || p.Addr().Zone() != "" {
			return "", &ConfigError{
				Code:    ErrInvalidValue,
				Section: section,
				Field:   field,
				Message: fmt.Sprintf("invalid CIDR %q", val),
			}
		}
		return trimmed, nil
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || addr.Zone() != "" {
		return "", &ConfigError{
			Code:    ErrInvalidValue,
			Section: section,
			Field:   field,
			Message: fmt.Sprintf("invalid IP %q", val),
		}
	}
	return trimmed, nil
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

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isStrictPortSpec(s string) bool {
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		if !isAllDigits(parts[0]) || !isAllDigits(parts[1]) {
			return false
		}
		a, err1 := strconv.Atoi(parts[0])
		b, err2 := strconv.Atoi(parts[1])
		return err1 == nil && err2 == nil && a >= 1 && b <= 65535 && a <= b
	}
	if !isAllDigits(s) {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func isValidPortSpec(s string) bool {
	return isStrictPortSpec(s)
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
