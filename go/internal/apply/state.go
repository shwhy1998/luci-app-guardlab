package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"guardlab/internal/config"
)

// DefaultStatePath is the default tmpfs path for persisted GuardLab runtime state.
const DefaultStatePath = "/var/run/guardlab/state.json"

const (
	SiteStateApplied  = "applied"
	SiteStateFailed   = "failed"
	SiteStateDisabled = "disabled"
	SiteStatePending  = "pending"
)

// SiteApplyStatus records the last confirmed apply outcome for a single Nginx site.
type SiteApplyStatus struct {
	State       string   `json:"state"`
	ListenPort  int      `json:"listen_port"`
	Domains     []string `json:"domains,omitempty"`
	AccessScope string   `json:"access_scope,omitempty"`
	Error       string   `json:"error,omitempty"`
	AppliedAt   string   `json:"applied_at,omitempty"`
}

// FirewallState records the target and last confirmed runtime state of the firewall domain.
type FirewallState struct {
	TargetHash             string            `json:"target_hash,omitempty"`
	AppliedHash            string            `json:"applied_hash,omitempty"`
	Active                 bool              `json:"active"`
	WanIfaces              []string          `json:"wan_ifaces,omitempty"`
	AppliedCounts          map[string]int    `json:"applied_counts,omitempty"`
	AppliedSetHashes       map[string]string `json:"applied_set_hashes,omitempty"`
	GeoV4Active            bool              `json:"geo_v4_active"`
	GeoV6Active            bool              `json:"geo_v6_active"`
	GeoWarning             string            `json:"geo_warning,omitempty"`
	AppliedAutoExemptPorts []string          `json:"applied_auto_exempt_ports,omitempty"`
	CountersSince          string            `json:"counters_since,omitempty"`
	LastAttemptAt          string            `json:"last_attempt_at,omitempty"`
	LastSuccessAt          string            `json:"last_success_at,omitempty"`
	LastError              string            `json:"last_error,omitempty"`
}

// NginxState records the target and last confirmed runtime state of the Nginx domain.
type NginxState struct {
	TargetHash             string                     `json:"target_hash,omitempty"`
	AppliedHash            string                     `json:"applied_hash,omitempty"`
	EnabledSites           int                        `json:"enabled_sites"`
	TotalSites             int                        `json:"total_sites"`
	AppliedSites           map[string]SiteApplyStatus `json:"applied_sites,omitempty"`
	AppliedAutoExemptPorts []string                   `json:"applied_auto_exempt_ports,omitempty"`
	DirectIPWarning        bool                       `json:"direct_ip_warning"`
	LastAttemptAt          string                     `json:"last_attempt_at,omitempty"`
	LastSuccessAt          string                     `json:"last_success_at,omitempty"`
	LastError              string                     `json:"last_error,omitempty"`
}

// WatchState records the target and last confirmed runtime state of the linkage watcher domain.
type WatchState struct {
	TargetHash     string `json:"target_hash,omitempty"`
	AppliedHash    string `json:"applied_hash,omitempty"`
	ConfiguredMode string `json:"configured_mode,omitempty"`
	EffectiveMode  string `json:"effective_mode,omitempty"`
	DegradedReason string `json:"degraded_reason,omitempty"`
	LastReloadAt   string `json:"last_reload_at,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// CronState records the target and last confirmed runtime state of scheduled updates.
type CronState struct {
	TargetHash  string `json:"target_hash,omitempty"`
	AppliedHash string `json:"applied_hash,omitempty"`
	Scheduled   bool   `json:"scheduled"`
	LastError   string `json:"last_error,omitempty"`
}

// RuntimeState holds the unified confirmed runtime snapshot across all GuardLab domains.
type RuntimeState struct {
	UpdatedAt string        `json:"updated_at,omitempty"`
	Firewall  FirewallState `json:"firewall"`
	Nginx     NginxState    `json:"nginx"`
	Watch     WatchState    `json:"watch"`
	Cron      CronState     `json:"cron"`
}

// NewRuntimeState returns a zero RuntimeState with initialized maps.
func NewRuntimeState() RuntimeState {
	return RuntimeState{
		Firewall: FirewallState{
			AppliedCounts:    make(map[string]int),
			AppliedSetHashes: make(map[string]string),
		},
		Nginx: NginxState{
			AppliedSites: make(map[string]SiteApplyStatus),
		},
	}
}

func ensureStateMaps(st *RuntimeState) {
	if st.Firewall.AppliedCounts == nil {
		st.Firewall.AppliedCounts = make(map[string]int)
	}
	if st.Firewall.AppliedSetHashes == nil {
		st.Firewall.AppliedSetHashes = make(map[string]string)
	}
	if st.Nginx.AppliedSites == nil {
		st.Nginx.AppliedSites = make(map[string]SiteApplyStatus)
	}
}

// LoadState reads persisted RuntimeState from path.
// A missing file returns a zero RuntimeState with initialized maps and nil error.
// Corrupt JSON or unreadable paths return a zero RuntimeState and a non-nil error.
func LoadState(path string) (RuntimeState, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultStatePath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewRuntimeState(), nil
		}
		return NewRuntimeState(), err
	}
	var st RuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return NewRuntimeState(), fmt.Errorf("parse state %s: %w", path, err)
	}
	ensureStateMaps(&st)
	return st, nil
}

// SaveState atomically persists st to path using a temp file and rename with mode 0644.
func SaveState(path string, st RuntimeState) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultStatePath
	}
	ensureStateMaps(&st)

	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir state dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename state file %s: %w", path, err)
	}
	cleanup = false
	return nil
}

// FirewallTargetHash computes a deterministic SHA256 hex digest over firewall-relevant inputs.
func FirewallTargetHash(cfg config.Config, wanIfaces []string, appliedAutoPorts []string, dataVersion string) string {
	type canonicalGeoRule struct {
		ID        string   `json:"id"`
		Enabled   bool     `json:"enabled"`
		Ports     []string `json:"ports"`
		Mode      string   `json:"mode"`
		Countries []string `json:"countries"`
	}
	geoRules := make([]canonicalGeoRule, 0, len(cfg.GeoRules))
	for _, r := range cfg.GeoRules {
		geoRules = append(geoRules, canonicalGeoRule{
			ID:        r.ID,
			Enabled:   r.Enabled,
			Ports:     canonicalUniqueStrings(r.Ports),
			Mode:      strings.ToLower(strings.TrimSpace(r.Mode)),
			Countries: canonicalUpperStrings(r.Countries),
		})
	}
	type canonical struct {
		Enabled           bool               `json:"enabled"`
		CfgWanIfaces      []string           `json:"cfg_wan_ifaces"`
		WanIfaces         []string           `json:"wan_ifaces"`
		Feeds             []string           `json:"feeds"`
		CustomFeeds       []string           `json:"custom_feeds"`
		GeoIPMode         string             `json:"geoip_mode"`
		GeoIPCountries    []string           `json:"geoip_countries"`
		GeoRules          []canonicalGeoRule `json:"geo_rules,omitempty"`
		ExemptPorts       []string           `json:"exempt_ports"`
		AntiScanEnabled   bool               `json:"antiscan_enabled"`
		AntiScanThreshold int                `json:"antiscan_threshold"`
		AntiScanWindow    int                `json:"antiscan_window"`
		AntiScanBanSec    int                `json:"antiscan_ban_sec"`
		LogEnabled        bool               `json:"log_enabled"`
		LogRate           string             `json:"log_rate"`
		Allowlist         []string           `json:"allowlist"`
		Blocklist         []string           `json:"blocklist"`
		AutoExemptNginx   bool               `json:"auto_exempt_nginx"`
		AppliedAutoPorts  []string           `json:"applied_auto_ports"`
		DataVersion       string             `json:"data_version"`
		AntiScanVersion   string             `json:"antiscan_version,omitempty"`
	}
	// Invalidate packet-counting rules only when anti-scan is rendered.
	var antiScanVersion string
	if cfg.Enabled && cfg.AntiScanEnabled {
		antiScanVersion = "syn-udp-distinct-ports-v1"
	}
	return hashJSON(canonical{
		Enabled:           cfg.Enabled,
		CfgWanIfaces:      canonicalUniqueStrings(cfg.WanIfaces),
		WanIfaces:         canonicalUniqueStrings(wanIfaces),
		Feeds:             canonicalUniqueStrings(cfg.Feeds),
		CustomFeeds:       canonicalUniqueStrings(cfg.CustomFeeds),
		GeoIPMode:         strings.ToLower(strings.TrimSpace(cfg.GeoIPMode)),
		GeoIPCountries:    canonicalUpperStrings(cfg.GeoIPCountries),
		GeoRules:          geoRules,
		ExemptPorts:       canonicalUniqueStrings(cfg.ExemptPorts),
		AntiScanEnabled:   cfg.AntiScanEnabled,
		AntiScanThreshold: cfg.AntiScanThreshold,
		AntiScanWindow:    cfg.AntiScanWindow,
		AntiScanBanSec:    cfg.AntiScanBanSec,
		LogEnabled:        cfg.LogEnabled,
		LogRate:           strings.TrimSpace(cfg.LogRate),
		Allowlist:         canonicalUniqueStrings(cfg.Allowlist),
		Blocklist:         canonicalUniqueStrings(cfg.Blocklist),
		AutoExemptNginx:   cfg.AutoExemptNginx,
		AppliedAutoPorts:  canonicalUniqueStrings(appliedAutoPorts),
		DataVersion:       dataVersion,
		AntiScanVersion:   antiScanVersion,
	})
}

// NginxTargetHash computes a deterministic SHA256 hex digest over Nginx-relevant inputs.
// Firewall-only toggles, WAN IPs, and linkage thresholds are intentionally excluded.
func NginxTargetHash(cfg config.Config, luci config.LuciEntryConfig, certFingerprint string) string {
	type canonicalSite struct {
		ID               string   `json:"id"`
		Name             string   `json:"name"`
		Enabled          bool     `json:"enabled"`
		Domains          []string `json:"domains"`
		ListenIP         string   `json:"listen_ip"`
		ListenPort       int      `json:"listen_port"`
		IPv6             bool     `json:"ipv6"`
		TLS              bool     `json:"tls"`
		CertPath         string   `json:"cert_path"`
		KeyPath          string   `json:"key_path"`
		ForceHTTPS       bool     `json:"force_https"`
		HSTS             bool     `json:"hsts"`
		SNIFallback      bool     `json:"sni_fallback"`
		Upstream         string   `json:"upstream"`
		UpstreamInsecure bool     `json:"upstream_insecure"`
		WebSocket        bool     `json:"websocket"`
		MaxBodySize      string   `json:"max_body_size"`
		ReadTimeout      int      `json:"read_timeout"`
		AccessScope      string   `json:"access_scope"`
		AllowCIDRs       []string `json:"allow_cidrs"`
		DenyCIDRs        []string `json:"deny_cidrs"`
		SecurityHeaders  bool     `json:"security_headers"`
		XFrameOptions    string   `json:"x_frame_options"`
		ProbeBlock       bool     `json:"probe_block"`
		LimitMode        string   `json:"limit_mode"`
		LinkageMode      string   `json:"linkage_mode"`
		LimitRate        int      `json:"limit_rate"`
		LimitBurst       int      `json:"limit_burst"`
		LimitConn        int      `json:"limit_conn"`
	}
	type canonicalLuci struct {
		ListenIP      string `json:"listen_ip"`
		IPv6          bool   `json:"ipv6"`
		HTTPEnabled   bool   `json:"http_enabled"`
		HTTPPort      int    `json:"http_port"`
		HTTPSEnabled  bool   `json:"https_enabled"`
		HTTPSPort     int    `json:"https_port"`
		CertPath      string `json:"cert_path"`
		KeyPath       string `json:"key_path"`
		RedirectHTTPS bool   `json:"redirect_https"`
		LanOnly       bool   `json:"lan_only"`
	}
	type canonical struct {
		Sites           []canonicalSite `json:"sites"`
		LinkageMode     string          `json:"linkage_mode"`
		ExtraProbePaths []string        `json:"extra_probe_paths"`
		Luci            canonicalLuci   `json:"luci"`
		CertFingerprint string          `json:"cert_fingerprint"`
		RedirectVersion string          `json:"redirect_version,omitempty"`
	}

	// Invalidate pre-307 renders only when a site emits the HTTPS redirect.
	var redirectVersion string
	sites := make([]canonicalSite, 0, len(cfg.Sites))
	for _, s := range cfg.Sites {
		if s.Enabled && s.TLS && s.ForceHTTPS {
			redirectVersion = "force-https-307-v1"
		}
		sites = append(sites, canonicalSite{
			ID:               s.ID,
			Name:             s.Name,
			Enabled:          s.Enabled,
			Domains:          nonNilStrings(s.Domains),
			ListenIP:         strings.TrimSpace(s.ListenIP),
			ListenPort:       s.ListenPort,
			IPv6:             s.IPv6,
			TLS:              s.TLS,
			CertPath:         s.CertPath,
			KeyPath:          s.KeyPath,
			ForceHTTPS:       s.ForceHTTPS,
			HSTS:             s.HSTS,
			SNIFallback:      s.SNIFallback,
			Upstream:         s.Upstream,
			UpstreamInsecure: s.UpstreamInsecure,
			WebSocket:        s.WebSocket,
			MaxBodySize:      s.MaxBodySize,
			ReadTimeout:      s.ReadTimeout,
			AccessScope:      strings.ToLower(strings.TrimSpace(s.AccessScope)),
			AllowCIDRs:       canonicalUniqueStrings(s.AllowCIDRs),
			DenyCIDRs:        canonicalUniqueStrings(s.DenyCIDRs),
			SecurityHeaders:  s.SecurityHeaders,
			XFrameOptions:    s.XFrameOptions,
			ProbeBlock:       s.ProbeBlock,
			LimitMode:        strings.ToLower(strings.TrimSpace(s.LimitMode)),
			LinkageMode:      strings.ToLower(strings.TrimSpace(s.LinkageMode)),
			LimitRate:        s.LimitRate,
			LimitBurst:       s.LimitBurst,
			LimitConn:        s.LimitConn,
		})
	}
	sort.Slice(sites, func(i, j int) bool {
		return sites[i].ID < sites[j].ID
	})

	return hashJSON(canonical{
		Sites:           sites,
		LinkageMode:     strings.ToLower(strings.TrimSpace(cfg.Linkage.Mode)),
		ExtraProbePaths: canonicalUniqueStrings(cfg.Linkage.ExtraProbePaths),
		Luci: canonicalLuci{
			ListenIP:      strings.TrimSpace(luci.ListenIP),
			IPv6:          luci.IPv6,
			HTTPEnabled:   luci.HTTPEnabled,
			HTTPPort:      luci.HTTPPort,
			HTTPSEnabled:  luci.HTTPSEnabled,
			HTTPSPort:     luci.HTTPSPort,
			CertPath:      luci.CertPath,
			KeyPath:       luci.KeyPath,
			RedirectHTTPS: luci.RedirectHTTPS,
			LanOnly:       luci.LanOnly,
		},
		CertFingerprint: certFingerprint,
		RedirectVersion: redirectVersion,
	})
}

// WatchTargetHash computes a deterministic SHA256 hex digest over linkage watcher inputs.
func WatchTargetHash(cfg config.Config, wanIPs []string, wanVerified bool, fwActive bool) string {
	type canonicalSite struct {
		ID          string `json:"id"`
		Enabled     bool   `json:"enabled"`
		LinkageMode string `json:"linkage_mode"`
		ProbeBlock  bool   `json:"probe_block"`
	}
	type canonicalLinkage struct {
		Mode            string   `json:"mode"`
		ProbeEnabled    bool     `json:"probe_enabled"`
		BurstEnabled    bool     `json:"burst_enabled"`
		ProbeThreshold  int      `json:"probe_threshold"`
		ProbeWindow     int      `json:"probe_window"`
		ProbeBanSec     int      `json:"probe_ban_sec"`
		ExtraProbePaths []string `json:"extra_probe_paths"`
		BurstStatuses   []int    `json:"burst_statuses"`
		BurstThreshold  int      `json:"burst_threshold"`
		BurstWindow     int      `json:"burst_window"`
		BurstBanSec     int      `json:"burst_ban_sec"`
	}
	type canonical struct {
		Linkage     canonicalLinkage `json:"linkage"`
		Allowlist   []string         `json:"allowlist"`
		Sites       []canonicalSite  `json:"sites"`
		WanIPs      []string         `json:"wan_ips"`
		WanVerified bool             `json:"wan_verified"`
		FWActive    bool             `json:"fw_active"`
	}

	sites := make([]canonicalSite, 0, len(cfg.Sites))
	for _, s := range cfg.Sites {
		sites = append(sites, canonicalSite{
			ID:          s.ID,
			Enabled:     s.Enabled,
			LinkageMode: strings.ToLower(strings.TrimSpace(s.LinkageMode)),
			ProbeBlock:  s.ProbeBlock,
		})
	}
	sort.Slice(sites, func(i, j int) bool {
		return sites[i].ID < sites[j].ID
	})

	return hashJSON(canonical{
		Linkage: canonicalLinkage{
			Mode:            strings.ToLower(strings.TrimSpace(cfg.Linkage.Mode)),
			ProbeEnabled:    cfg.Linkage.ProbeEnabled,
			BurstEnabled:    cfg.Linkage.BurstEnabled,
			ProbeThreshold:  cfg.Linkage.ProbeThreshold,
			ProbeWindow:     cfg.Linkage.ProbeWindow,
			ProbeBanSec:     cfg.Linkage.ProbeBanSec,
			ExtraProbePaths: canonicalUniqueStrings(cfg.Linkage.ExtraProbePaths),
			BurstStatuses:   canonicalUniqueInts(cfg.Linkage.BurstStatuses),
			BurstThreshold:  cfg.Linkage.BurstThreshold,
			BurstWindow:     cfg.Linkage.BurstWindow,
			BurstBanSec:     cfg.Linkage.BurstBanSec,
		},
		Allowlist:   canonicalUniqueStrings(cfg.Allowlist),
		Sites:       sites,
		WanIPs:      canonicalUniqueStrings(wanIPs),
		WanVerified: wanVerified,
		FWActive:    fwActive,
	})
}

// CronTargetHash computes a deterministic SHA256 hex digest over scheduled update settings.
func CronTargetHash(cfg config.Config) string {
	type canonical struct {
		Active     bool `json:"active"`
		UpdateHour int  `json:"update_hour"`
	}
	return hashJSON(canonical{
		Active:     cfg.Enabled && cfg.AutoUpdate,
		UpdateHour: cfg.UpdateHour,
	})
}

func hashJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		// All canonical structs contain only JSON-safe primitives.
		panic(fmt.Sprintf("apply: marshal canonical hash input: %v", err))
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func nonNilStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func canonicalUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func canonicalUpperStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.ToUpper(strings.TrimSpace(raw))
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func canonicalUniqueInts(in []int) []int {
	if len(in) == 0 {
		return []int{}
	}
	seen := make(map[int]bool, len(in))
	out := make([]int, 0, len(in))
	for _, n := range in {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}
