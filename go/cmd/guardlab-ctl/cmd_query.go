package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"guardlab/internal/apply"
	"guardlab/internal/banmeta"
	"guardlab/internal/certs"
	"guardlab/internal/cidr"
	"guardlab/internal/config"
	"guardlab/internal/entry"
	"guardlab/internal/feeds"
	"guardlab/internal/geoip"
	"guardlab/internal/nft"
	"guardlab/internal/nginxgen"
	"guardlab/internal/watch"
)

var (
	queryReTag   = regexp.MustCompile(`guardlab:([a-z]+)`)
	queryReKV    = regexp.MustCompile(`\b(IN|SRC|DST|PROTO|SPT|DPT)=([^\s]+)`)
	queryReStamp = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+)?([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)`)
)

type queryBanItem struct {
	IP         string   `json:"ip"`
	Family     string   `json:"family"`
	Country    string   `json:"country,omitempty"`
	Source     string   `json:"source"`
	Sources    []string `json:"sources"`
	Reason     string   `json:"reason,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
	Site       string   `json:"site,omitempty"`
	Sites      []string `json:"sites,omitempty"`
	Port       int      `json:"port,omitempty"`
	ExpiresSec int64    `json:"expires_sec"`
}

type queryLinkageRecord struct {
	IP        string `json:"ip"`
	Country   string `json:"country,omitempty"`
	Site      string `json:"site,omitempty"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Reason    string `json:"reason"`
	Time      string `json:"time"`
	ExpiresAt int64  `json:"expires_at"`
	Outcome   string `json:"outcome"`
}

type querySiteItem struct {
	ID               string                `json:"id"`
	Name             string                `json:"name"`
	Enabled          bool                  `json:"enabled"`
	Domains          []string              `json:"domains"`
	ListenIP         string                `json:"listen_ip"`
	ListenPort       int                   `json:"listen_port"`
	IPv6             bool                  `json:"ipv6"`
	TLS              bool                  `json:"tls"`
	CertPath         string                `json:"cert_path"`
	KeyPath          string                `json:"key_path"`
	HSTS             bool                  `json:"hsts"`
	SNIFallback      bool                  `json:"sni_fallback"`
	Upstream         string                `json:"upstream"`
	UpstreamInsecure bool                  `json:"upstream_insecure"`
	WebSocket        bool                  `json:"websocket"`
	MaxBodySize      string                `json:"max_body_size"`
	ReadTimeout      int                   `json:"read_timeout"`
	AccessScope      string                `json:"access_scope"`
	AllowCIDRs       []string              `json:"allow_cidrs"`
	DenyCIDRs        []string              `json:"deny_cidrs"`
	SecurityHeaders  bool                  `json:"security_headers"`
	XFrameOptions    string                `json:"x_frame_options"`
	ProbeBlock       bool                  `json:"probe_block"`
	LimitMode        string                `json:"limit_mode"`
	LinkageMode      string                `json:"linkage_mode"`
	LimitRate        int                   `json:"limit_rate"`
	LimitBurst       int                   `json:"limit_burst"`
	LimitConn        int                   `json:"limit_conn"`
	AppliedStatus    apply.SiteApplyStatus `json:"applied_status"`
}

type queryReasonRow struct {
	Reason    string `json:"reason"`
	Count     int    `json:"count"`
	UniqueIPs int    `json:"unique_ips"`
	LastTime  string `json:"last_time"`
}

type queryCountryRow struct {
	Country   string `json:"country"`
	Count     int    `json:"count"`
	UniqueIPs int    `json:"unique_ips"`
	LastTime  string `json:"last_time"`
}

type queryPortRow struct {
	Proto     string `json:"proto"`
	Port      string `json:"port"`
	Count     int    `json:"count"`
	UniqueIPs int    `json:"unique_ips"`
	LastTime  string `json:"last_time"`
}

type querySyslogSummary struct {
	TotalEvents int               `json:"total_events"`
	UniqueIPs   int               `json:"unique_ips"`
	ByReason    []queryReasonRow  `json:"by_reason"`
	ByCountry   []queryCountryRow `json:"by_country"`
	ByPort      []queryPortRow    `json:"by_port"`
	Lines       []string          `json:"lines"`
}

func queryNonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func queryCountSites(sites []config.SiteConfig) (enabled, total int) {
	total = len(sites)
	for _, s := range sites {
		if s.Enabled {
			enabled++
		}
	}
	return enabled, total
}

func queryLuciEntryMap(e config.LuciEntryConfig) map[string]any {
	return map[string]any{
		"listen_ip":      e.ListenIP,
		"ipv6":           e.IPv6,
		"http_enabled":   e.HTTPEnabled,
		"http_port":      e.HTTPPort,
		"https_enabled":  e.HTTPSEnabled,
		"https_port":     e.HTTPSPort,
		"cert_path":      e.CertPath,
		"key_path":       e.KeyPath,
		"redirect_https": e.RedirectHTTPS,
		"lan_only":       e.LanOnly,
	}
}

func queryReadPendingEntry(path string) (entry.PendingTx, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return entry.PendingTx{}, false, nil
		}
		return entry.PendingTx{}, false, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return entry.PendingTx{}, false, nil
	}
	var ptx entry.PendingTx
	if err := json.Unmarshal(data, &ptx); err != nil {
		return entry.PendingTx{}, false, err
	}
	return ptx, true, nil
}

func querySumCounters(counters map[string]counterStat, names ...string) (int64, int64) {
	var pkts, bytesTotal int64
	for _, n := range names {
		st := counters[n]
		pkts += st.Packets
		bytesTotal += st.Bytes
	}
	return pkts, bytesTotal
}

// cmdStatus serves an O(1) runtime snapshot without running nft list set, logread, or MMDB opens.
func cmdStatus() {
	cfg, _, err := readConfigWithVersion(uciPath)
	if err != nil {
		printErrCode("CONFIG_READ_FAILED", err.Error())
		os.Exit(1)
	}

	now := time.Now().UTC()
	state, stateErr := apply.LoadState(statePath())
	tableActive, counters, countersErr := readCounters()
	wStats, watchErr := fetchWatchStats()
	snap, snapErr := entry.LoadSnapshot(nginxUCIPath)
	ptx, ptxExists, ptxErr := queryReadPendingEntry(entryPendingPath())
	syncRep := feeds.LoadPreviousSyncReport(filepath.Join(dataDir, "feeds"))
	nginxRunning := isNginxRunning()

	wanIfaces := queryNonNilStrings(resolveWanIfaces(cfg))
	allowV4, allowV6 := parseUserList(cfg.Allowlist)
	blockV4, blockV6 := parseUserList(cfg.Blocklist)

	feedV4, feedV6 := syncRep.FeedV4Total, syncRep.FeedV6Total
	if tableActive {
		if v, ok := state.Firewall.AppliedCounts["feed_v4"]; ok {
			feedV4 = v
		}
		if v, ok := state.Firewall.AppliedCounts["feed_v6"]; ok {
			feedV6 = v
		}
	}

	geoV4, geoV6 := 0, 0
	if cfg.GeoIPMode == "allow" || cfg.GeoIPMode == "block" {
		geoV4, geoV6 = syncRep.GeoV4Total, syncRep.GeoV6Total
		if tableActive {
			if v, ok := state.Firewall.AppliedCounts["geo_v4"]; ok {
				geoV4 = v
			}
			if v, ok := state.Firewall.AppliedCounts["geo_v6"]; ok {
				geoV6 = v
			}
		}
	}

	fwLastErr := state.Firewall.LastError
	if fwLastErr == "" && stateErr != nil {
		fwLastErr = stateErr.Error()
	}

	fwMap := map[string]any{
		"enabled":           cfg.Enabled,
		"active":            tableActive,
		"wan_ifaces":        wanIfaces,
		"allow_v4":          len(allowV4),
		"allow_v6":          len(allowV6),
		"block_v4":          len(blockV4),
		"block_v6":          len(blockV6),
		"feed_v4":           feedV4,
		"feed_v6":           feedV6,
		"geo_v4":            geoV4,
		"geo_v6":            geoV6,
		"geoip_mode":        cfg.GeoIPMode,
		"geoip_countries":   queryNonNilStrings(cfg.GeoIPCountries),
		"geo_v4_active":     tableActive && state.Firewall.GeoV4Active,
		"geo_v6_active":     tableActive && state.Firewall.GeoV6Active,
		"geo_warning":       state.Firewall.GeoWarning,
		"auto_exempt_ports": queryNonNilStrings(state.Firewall.AppliedAutoExemptPorts),
		"counters_since":    state.Firewall.CountersSince,
		"last_attempt_at":   state.Firewall.LastAttemptAt,
		"last_success_at":   state.Firewall.LastSuccessAt,
		"last_error":        fwLastErr,
	}
	if countersErr != nil {
		fwMap["kernel_error"] = countersErr.Error()
	}

	appliedSitesCount := 0
	for _, st := range state.Nginx.AppliedSites {
		if st.State == apply.SiteStateApplied {
			appliedSitesCount++
		}
	}
	enabledSites, totalSites := queryCountSites(cfg.Sites)
	var luciMap map[string]any
	if snapErr == nil {
		luciMap = queryLuciEntryMap(snap.Entry)
	}

	nginxMap := map[string]any{
		"running":             nginxRunning,
		"applied_sites_count": appliedSitesCount,
		"applied_sites":       state.Nginx.AppliedSites,
		"enabled_sites":       enabledSites,
		"total_sites":         totalSites,
		"auto_exempt_ports":   queryNonNilStrings(state.Nginx.AppliedAutoExemptPorts),
		"direct_ip_warning":   state.Nginx.DirectIPWarning,
		"luci_entry":          luciMap,
		"last_attempt_at":     state.Nginx.LastAttemptAt,
		"last_success_at":     state.Nginx.LastSuccessAt,
		"last_error":          state.Nginx.LastError,
	}

	configuredMode := cfg.Linkage.Mode
	effectiveMode := state.Watch.EffectiveMode
	degradedReason := state.Watch.DegradedReason
	if watchErr == nil {
		if wStats.ConfiguredMode != "" {
			configuredMode = wStats.ConfiguredMode
		}
		effectiveMode = wStats.EffectiveMode
		degradedReason = wStats.DegradedReason
	} else if effectiveMode == "" {
		effectiveMode = "off"
	}

	watchMap := map[string]any{
		"running":         watchErr == nil && wStats.Running,
		"configured_mode": configuredMode,
		"effective_mode":  effectiveMode,
		"degraded_reason": degradedReason,
		"received":        wStats.Received,
		"tracked_ips":     wStats.TrackedIPs,
		"exempted":        wStats.Exempted,
		"monitor_bans":    wStats.MonitorBans,
		"triggered":       wStats.Triggered,
		"failed":          wStats.BanErrors,
		"dropped":         wStats.DroppedParse + wStats.DroppedQueue,
		"dropped_parse":   wStats.DroppedParse,
		"dropped_queue":   wStats.DroppedQueue,
		"last_reload_at":  state.Watch.LastReloadAt,
		"last_error":      state.Watch.LastError,
	}
	if cfg.Linkage.Mode != "off" && watchErr != nil {
		watchMap["ipc_error"] = watchErr.Error()
	}

	entryState := entry.StateConfirmed
	entryPending := false
	var remainingSec int64
	var deadlineUnix int64
	createdAt := ""
	entryLastErr := ""
	switch {
	case ptxErr != nil:
		entryState = "error"
		entryLastErr = ptxErr.Error()
	case ptxExists:
		switch ptx.State {
		case entry.StatePending:
			entryState = entry.StatePending
			entryPending = true
			deadlineUnix = ptx.DeadlineUnix
			createdAt = ptx.CreatedAt
			entryLastErr = ptx.LastError
			if ptx.DeadlineUnix > now.Unix() {
				remainingSec = ptx.DeadlineUnix - now.Unix()
			}
		case entry.StateRollbackFailed:
			entryState = entry.StateRollbackFailed
			deadlineUnix = ptx.DeadlineUnix
			createdAt = ptx.CreatedAt
			entryLastErr = ptx.LastError
		default:
			entryState = "error"
			createdAt = ptx.CreatedAt
			entryLastErr = ptx.LastError
			if entryLastErr == "" {
				entryLastErr = fmt.Sprintf("unexpected pending state %q", ptx.State)
			}
		}
	case snapErr != nil:
		entryState = "error"
		entryLastErr = snapErr.Error()
	}

	entryMap := map[string]any{
		"state":         entryState,
		"pending":       entryPending,
		"remaining_sec": remainingSec,
		"deadline_unix": deadlineUnix,
		"created_at":    createdAt,
		"last_error":    entryLastErr,
		"current":       luciMap,
	}

	cronMap := map[string]any{
		"scheduled":  state.Cron.Scheduled,
		"last_error": state.Cron.LastError,
	}

	var statsMap map[string]any
	if countersErr != nil {
		statsMap = map[string]any{
			"error": countersErr.Error(),
		}
	} else if tableActive {
		dropPkts, dropBytes := querySumCounters(counters,
			"cnt_block_v4", "cnt_block_v6",
			"cnt_dynamic_v4", "cnt_dynamic_v6",
			"cnt_nginx_v4", "cnt_nginx_v6",
			"cnt_feed_v4", "cnt_feed_v6",
			"cnt_geo_v4", "cnt_geo_v6",
			"cnt_scan_v4", "cnt_scan_v6",
		)
		statsMap = map[string]any{
			"counters_since":        state.Firewall.CountersSince,
			"total_dropped_packets": dropPkts,
			"total_dropped_bytes":   dropBytes,
		}
	} else {
		statsMap = map[string]any{}
	}

	syncSources := syncRep.Sources
	if syncSources == nil {
		syncSources = []feeds.SourceResult{}
	}
	lastSyncMap := map[string]any{
		"time":       syncRep.Time,
		"ok":         syncRep.OK,
		"proxy_used": syncRep.ProxyUsed,
		"sources":    syncSources,
	}

	writeJSON(map[string]any{
		"ok":           true,
		"version":      appVersion,
		"collected_at": now.Format(time.RFC3339),
		"firewall":     fwMap,
		"nginx":        nginxMap,
		"watch":        watchMap,
		"entry":        entryMap,
		"cron":         cronMap,
		"bans_summary": map[string]any{"status": "pending_query"},
		"stats":        statsMap,
		"last_sync":    lastSyncMap,
	})
}

func queryCacheCounts(cacheDir, id string) (int, int, bool) {
	data, err := os.ReadFile(feeds.CacheFile(cacheDir, id))
	if err != nil {
		return 0, 0, false
	}
	v4, v6, _ := cidr.ParseLines(bytes.NewReader(data), true)
	switch {
	case strings.HasPrefix(id, "geo_v4_"):
		return len(v4), 0, true
	case strings.HasPrefix(id, "geo_v6_"):
		return 0, len(v6), true
	default:
		return len(v4), len(v6), true
	}
}

func cmdFeeds() {
	cfg, _, err := readConfigWithVersion(uciPath)
	if err != nil {
		printErrCode("CONFIG_READ_FAILED", err.Error())
		os.Exit(1)
	}

	cacheDir := filepath.Join(dataDir, "feeds")
	rep := feeds.LoadPreviousSyncReport(cacheDir)
	state, _ := apply.LoadState(statePath())
	geoRes := feeds.LoadGeoIPDetailed(cacheDir, cfg.GeoIPCountries, cfg.GeoIPMode)

	prevByID := make(map[string]feeds.SourceResult, len(rep.Sources))
	for _, s := range rep.Sources {
		if s.ID != "" {
			prevByID[s.ID] = s
		}
	}

	buildSource := func(id, kind, displayName string) feeds.SourceResult {
		prev, hasPrev := prevByID[id]
		v4, v6, hasCache := queryCacheCounts(cacheDir, id)
		res := feeds.SourceResult{
			ID:            id,
			Kind:          kind,
			DisplayName:   displayName,
			LastAttemptAt: prev.LastAttemptAt,
			LastSuccessAt: prev.LastSuccessAt,
			Error:         prev.Error,
		}
		if hasPrev {
			switch {
			case prev.OK || prev.Status == "ok":
				res.OK = true
				res.Status = "ok"
				if hasCache {
					res.V4Count = v4
					res.V6Count = v6
				} else {
					res.V4Count = prev.V4Count
					res.V6Count = prev.V6Count
				}
			case (hasCache && v4+v6 > 0) || prev.Cached || prev.Status == "cached":
				res.Cached = true
				res.Status = "cached"
				if hasCache && v4+v6 > 0 {
					res.V4Count = v4
					res.V6Count = v6
				} else {
					res.V4Count = prev.V4Count
					res.V6Count = prev.V6Count
				}
			default:
				res.Status = "unavailable"
			}
			return res
		}
		if hasCache && v4+v6 > 0 {
			res.Cached = true
			res.Status = "cached"
			res.V4Count = v4
			res.V6Count = v6
		} else {
			res.Status = "unavailable"
		}
		return res
	}

	builtins := feeds.BuiltinMap()
	sources := make([]feeds.SourceResult, 0, len(cfg.Feeds)+len(cfg.CustomFeeds)+len(cfg.GeoIPCountries)*2+1)

	for _, id := range cfg.Feeds {
		displayName := id
		if def, ok := builtins[id]; ok {
			displayName = def.Name
		}
		sources = append(sources, buildSource("feed_"+id, "builtin", displayName))
	}

	for _, rawURL := range cfg.CustomFeeds {
		u := strings.TrimSpace(rawURL)
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		sources = append(sources, buildSource(feeds.CustomFeedID(u), "custom", feeds.SanitizeCustomDisplay(u)))
	}

	if cfg.GeoIPMode == "allow" || cfg.GeoIPMode == "block" {
		seenCC := make(map[string]bool, len(cfg.GeoIPCountries))
		for _, cc := range cfg.GeoIPCountries {
			low := strings.ToLower(strings.TrimSpace(cc))
			if len(low) != 2 || seenCC[low] {
				continue
			}
			seenCC[low] = true
			upper := strings.ToUpper(low)
			sources = append(sources, buildSource("geo_v4_"+low, "geo_v4", fmt.Sprintf("GeoIP %s (IPv4)", upper)))
			sources = append(sources, buildSource("geo_v6_"+low, "geo_v6", fmt.Sprintf("GeoIP %s (IPv6)", upper)))
		}
	}

	prevMMDB, hasPrevMMDB := prevByID["mmdb"]
	_, mmdbErr := openGeoDB()
	mmdbRes := feeds.SourceResult{
		ID:            "mmdb",
		Kind:          "mmdb",
		DisplayName:   "GeoLite2 归属地数据库 (MMDB)",
		LastAttemptAt: prevMMDB.LastAttemptAt,
		LastSuccessAt: prevMMDB.LastSuccessAt,
		Error:         prevMMDB.Error,
	}
	if mmdbErr == nil {
		if hasPrevMMDB && !prevMMDB.OK {
			mmdbRes.Cached = true
			mmdbRes.Status = "cached"
		} else {
			mmdbRes.OK = true
			mmdbRes.Status = "ok"
		}
	} else {
		mmdbRes.Status = "unavailable"
		if mmdbRes.Error == "" {
			mmdbRes.Error = mmdbErr.Error()
		}
	}
	sources = append(sources, mmdbRes)

	v4Count, v6Count := 0, 0
	v4Active, v6Active := false, false
	warning := ""
	if cfg.GeoIPMode == "allow" || cfg.GeoIPMode == "block" {
		v4Count = len(geoRes.V4)
		v6Count = len(geoRes.V6)
		v4Active = state.Firewall.Active && state.Firewall.GeoV4Active
		v6Active = state.Firewall.Active && state.Firewall.GeoV6Active
		warning = state.Firewall.GeoWarning
		if warning == "" && cfg.GeoIPMode == "allow" && (!geoRes.V4Complete || !geoRes.V6Complete) {
			warning = "仅允许模式下部分地址族地区数据不完整，对应地址族规则未激活以防断网"
		}
	}

	writeJSON(map[string]any{
		"ok":         true,
		"time":       rep.Time,
		"proxy_used": rep.ProxyUsed,
		"sources":    sources,
		"geoip": map[string]any{
			"mode":                 cfg.GeoIPMode,
			"v4_count":             v4Count,
			"v6_count":             v6Count,
			"v4_complete":          geoRes.V4Complete,
			"v6_complete":          geoRes.V6Complete,
			"missing_v4_countries": queryNonNilStrings(geoRes.MissingV4Countries),
			"missing_v6_countries": queryNonNilStrings(geoRes.MissingV6Countries),
			"v4_active":            v4Active,
			"v6_active":            v6Active,
			"warning":              warning,
		},
	})
}

func cmdSites() {
	cfg, _, err := readConfigWithVersion(uciPath)
	if err != nil {
		printErrCode("CONFIG_READ_FAILED", err.Error())
		os.Exit(1)
	}

	state, _ := apply.LoadState(statePath())
	snap, snapErr := entry.LoadSnapshot(nginxUCIPath)
	certList, _ := certs.ScanDir(certDir)

	siteItems := make([]querySiteItem, 0, len(cfg.Sites))
	for _, s := range cfg.Sites {
		appliedStatus, ok := state.Nginx.AppliedSites[s.ID]
		if !ok {
			if s.Enabled {
				appliedStatus = apply.SiteApplyStatus{
					State:       apply.SiteStatePending,
					ListenPort:  s.ListenPort,
					Domains:     queryNonNilStrings(s.Domains),
					AccessScope: s.AccessScope,
				}
			} else {
				appliedStatus = apply.SiteApplyStatus{
					State:       apply.SiteStateDisabled,
					ListenPort:  s.ListenPort,
					Domains:     queryNonNilStrings(s.Domains),
					AccessScope: s.AccessScope,
				}
			}
		}
		siteItems = append(siteItems, querySiteItem{
			ID:               s.ID,
			Name:             s.Name,
			Enabled:          s.Enabled,
			Domains:          queryNonNilStrings(s.Domains),
			ListenIP:         s.ListenIP,
			ListenPort:       s.ListenPort,
			IPv6:             s.IPv6,
			TLS:              s.TLS,
			CertPath:         s.CertPath,
			KeyPath:          s.KeyPath,
			HSTS:             s.HSTS,
			SNIFallback:      s.SNIFallback,
			Upstream:         s.Upstream,
			UpstreamInsecure: s.UpstreamInsecure,
			WebSocket:        s.WebSocket,
			MaxBodySize:      s.MaxBodySize,
			ReadTimeout:      s.ReadTimeout,
			AccessScope:      s.AccessScope,
			AllowCIDRs:       queryNonNilStrings(s.AllowCIDRs),
			DenyCIDRs:        queryNonNilStrings(s.DenyCIDRs),
			SecurityHeaders:  s.SecurityHeaders,
			XFrameOptions:    s.XFrameOptions,
			ProbeBlock:       s.ProbeBlock,
			LimitMode:        s.LimitMode,
			LinkageMode:      s.LinkageMode,
			LimitRate:        s.LimitRate,
			LimitBurst:       s.LimitBurst,
			LimitConn:        s.LimitConn,
			AppliedStatus:    appliedStatus,
		})
	}

	uciConfPath := filepath.Join(filepath.Dir(nginxConfDir), "uci.conf")
	directIPWarn := state.Nginx.DirectIPWarning || nginxgen.DetectExternalRealIP(nginxConfDir, uciConfPath)

	resp := map[string]any{
		"ok":                true,
		"defaults":          config.SiteDefaultsSpec(),
		"sites":             siteItems,
		"applied_sites":     state.Nginx.AppliedSites,
		"direct_ip_warning": directIPWarn,
		"last_error":        state.Nginx.LastError,
		"cert_count":        len(certList),
	}
	if snapErr == nil {
		resp["luci_entry"] = queryLuciEntryMap(snap.Entry)
	}
	writeJSON(resp)
}

func cmdCerts() {
	list, err := certs.ScanDir(certDir)
	if err != nil {
		printErrCode("CERTS_SCAN_FAILED", err.Error())
		os.Exit(1)
	}
	if list == nil {
		list = []certs.CertInfo{}
	}

	seen := make(map[string]bool, len(list))
	for _, c := range list {
		if c.CertPath != "" && c.KeyPath != "" {
			seen[c.CertPath+"\x00"+c.KeyPath] = true
		}
	}

	addCustomPair := func(cp, kp string) {
		cp = strings.TrimSpace(cp)
		kp = strings.TrimSpace(kp)
		if cp == "" || kp == "" {
			return
		}
		key := cp + "\x00" + kp
		if seen[key] {
			return
		}
		seen[key] = true
		info, _ := certs.ValidatePair(cp, kp)
		list = append(list, info)
	}

	if cfg, _, cfgErr := readConfigWithVersion(uciPath); cfgErr == nil {
		for _, s := range cfg.Sites {
			if s.TLS {
				addCustomPair(s.CertPath, s.KeyPath)
			}
		}
	}
	if snap, snapErr := entry.LoadSnapshot(nginxUCIPath); snapErr == nil && snap.Entry.HTTPSEnabled {
		addCustomPair(snap.Entry.CertPath, snap.Entry.KeyPath)
	}

	writeJSON(map[string]any{
		"ok":    true,
		"certs": list,
	})
}

func querySourcePriority(src string) int {
	switch src {
	case "manual":
		return 0
	case "nginx":
		return 1
	case "scan":
		return 2
	default:
		return 3
	}
}

func queryAddUniqueString(dst *[]string, val string) {
	v := strings.TrimSpace(val)
	if v == "" || slices.Contains(*dst, v) {
		return
	}
	*dst = append(*dst, v)
}

func queryMergeBanEntries(scanEntries, nginxEntries []nft.DynamicEntry, manualMeta map[string]banmeta.Entry, watchBans []watch.BanRecord) []queryBanItem {
	watchByIP := make(map[string]watch.BanRecord, len(watchBans))
	for _, wb := range watchBans {
		if wb.Outcome != "banned" {
			continue
		}
		addr, err := parseCleanIP(wb.IP)
		if err != nil {
			continue
		}
		key := addr.String()
		if _, exists := watchByIP[key]; !exists {
			watchByIP[key] = wb
		}
	}

	manualByIP := make(map[string]banmeta.Entry, len(manualMeta))
	for k, me := range manualMeta {
		ip := me.IP
		if ip == "" {
			ip = k
		}
		addr, err := parseCleanIP(ip)
		if err != nil {
			continue
		}
		manualByIP[addr.String()] = me
	}

	merged := make(map[string]*queryBanItem, len(scanEntries)+len(nginxEntries))
	ensureItem := func(addr netip.Addr) *queryBanItem {
		key := addr.String()
		if it, ok := merged[key]; ok {
			return it
		}
		family := "ipv4"
		if addr.Is6() {
			family = "ipv6"
		}
		it := &queryBanItem{
			IP:      key,
			Family:  family,
			Sources: []string{},
			Reasons: []string{},
			Sites:   []string{},
		}
		merged[key] = it
		return it
	}

	for _, e := range nginxEntries {
		addr, err := parseCleanIP(e.IP)
		if err != nil {
			continue
		}
		it := ensureItem(addr)
		if e.ExpiresSec > it.ExpiresSec {
			it.ExpiresSec = e.ExpiresSec
		}
		key := addr.String()
		me, hasManual := manualByIP[key]
		wb, hasWatch := watchByIP[key]
		if hasManual {
			if len(me.Sources) > 0 {
				for _, s := range me.Sources {
					queryAddUniqueString(&it.Sources, s)
				}
			}
			src := strings.TrimSpace(me.Source)
			if src == "" {
				src = "manual"
			}
			queryAddUniqueString(&it.Sources, src)
			if me.Reason != "" {
				queryAddUniqueString(&it.Reasons, me.Reason)
			} else {
				queryAddUniqueString(&it.Reasons, "manual")
			}
			if me.Site != "" {
				queryAddUniqueString(&it.Sites, me.Site)
			}
			if it.Port == 0 && me.Port > 0 {
				it.Port = me.Port
			}
		}
		if hasWatch {
			queryAddUniqueString(&it.Sources, "nginx")
			if wb.Reason != "" {
				queryAddUniqueString(&it.Reasons, wb.Reason)
			} else {
				queryAddUniqueString(&it.Reasons, "nginx")
			}
			siteName := strings.TrimSpace(wb.Site)
			if siteName == "" {
				siteName = strings.TrimSpace(wb.Host)
			}
			if siteName != "" {
				queryAddUniqueString(&it.Sites, siteName)
			}
			if it.Port == 0 && wb.Port > 0 {
				it.Port = wb.Port
			}
		}
		if !hasManual && !hasWatch {
			queryAddUniqueString(&it.Sources, "unknown")
		}
	}

	for _, e := range scanEntries {
		addr, err := parseCleanIP(e.IP)
		if err != nil {
			continue
		}
		it := ensureItem(addr)
		if e.ExpiresSec > it.ExpiresSec {
			it.ExpiresSec = e.ExpiresSec
		}
		queryAddUniqueString(&it.Sources, "scan")
		queryAddUniqueString(&it.Reasons, "scan")
	}

	out := make([]queryBanItem, 0, len(merged))
	for _, it := range merged {
		if len(it.Sources) == 0 {
			it.Sources = []string{"unknown"}
		}
		sort.Slice(it.Sources, func(i, j int) bool {
			pi, pj := querySourcePriority(it.Sources[i]), querySourcePriority(it.Sources[j])
			if pi != pj {
				return pi < pj
			}
			return it.Sources[i] < it.Sources[j]
		})
		it.Source = it.Sources[0]
		if len(it.Reasons) > 0 {
			it.Reason = strings.Join(it.Reasons, ", ")
		}
		if len(it.Sites) > 0 {
			it.Site = it.Sites[0]
		}
		out = append(out, *it)
	}
	return out
}

func queryMatchBanSearch(it queryBanItem, searchLower string, searchPrefix netip.Prefix, hasPrefix bool) bool {
	if searchLower == "" {
		return true
	}
	if strings.Contains(strings.ToLower(it.IP), searchLower) {
		return true
	}
	if hasPrefix {
		if addr, err := netip.ParseAddr(it.IP); err == nil && searchPrefix.Contains(addr) {
			return true
		}
	}
	if strings.Contains(strings.ToLower(it.Reason), searchLower) {
		return true
	}
	for _, r := range it.Reasons {
		if strings.Contains(strings.ToLower(r), searchLower) {
			return true
		}
	}
	if strings.Contains(strings.ToLower(it.Site), searchLower) {
		return true
	}
	for _, s := range it.Sites {
		if strings.Contains(strings.ToLower(s), searchLower) {
			return true
		}
	}
	return false
}

func queryMatchBanSite(it queryBanItem, siteLower string) bool {
	if siteLower == "" {
		return true
	}
	if strings.Contains(strings.ToLower(it.Site), siteLower) {
		return true
	}
	for _, s := range it.Sites {
		if strings.Contains(strings.ToLower(s), siteLower) {
			return true
		}
		if it.Port > 0 {
			withPort := strings.ToLower(fmt.Sprintf("%s:%d", s, it.Port))
			if strings.Contains(withPort, siteLower) {
				return true
			}
		}
	}
	return false
}

func cmdBans(args []string) {
	fs := flag.NewFlagSet("bans", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	search := fs.String("search", "", "search filter")
	source := fs.String("source", "all", "source filter")
	site := fs.String("site", "", "site filter")
	sortField := fs.String("sort", "expires", "sort field")
	order := fs.String("order", "desc", "sort order")
	page := fs.Int("page", 1, "page number")
	pageSize := fs.Int("page-size", 20, "page size")

	if err := fs.Parse(args); err != nil {
		printErrCode("INVALID_ARGUMENT", err.Error())
		os.Exit(2)
	}

	srcFilter := strings.ToLower(strings.TrimSpace(*source))
	switch srcFilter {
	case "", "all", "scan", "nginx", "manual", "unknown":
		if srcFilter == "" {
			srcFilter = "all"
		}
	default:
		printErrCode("INVALID_ARGUMENT", fmt.Sprintf("invalid source %q", *source))
		os.Exit(2)
	}

	sortBy := strings.ToLower(strings.TrimSpace(*sortField))
	switch sortBy {
	case "", "expires", "ip", "source":
		if sortBy == "" {
			sortBy = "expires"
		}
	default:
		printErrCode("INVALID_ARGUMENT", fmt.Sprintf("invalid sort %q", *sortField))
		os.Exit(2)
	}

	sortOrder := strings.ToLower(strings.TrimSpace(*order))
	switch sortOrder {
	case "", "asc", "desc":
		if sortOrder == "" {
			sortOrder = "desc"
		}
	default:
		printErrCode("INVALID_ARGUMENT", fmt.Sprintf("invalid order %q", *order))
		os.Exit(2)
	}

	if *page < 1 {
		printErrCode("INVALID_ARGUMENT", "page must be >= 1")
		os.Exit(2)
	}
	if *pageSize < 1 || *pageSize > 100 {
		printErrCode("INVALID_ARGUMENT", "page-size must be between 1 and 100")
		os.Exit(2)
	}

	nowUnix := time.Now().Unix()
	scanV4, scanV6, nginxV4, nginxV6, kernelErr := listFirewallDynamicEntries()
	manualMeta, metaErr := banmeta.LoadStrict(manualBansPath(), nowUnix)
	watchBans, watchErr := fetchWatchBans()

	warnings := []string{}
	if metaErr != nil {
		warnings = append(warnings, "manual_bans metadata corrupt: "+metaErr.Error())
	}
	watchErrStr := ""
	if watchErr != nil {
		watchErrStr = watchErr.Error()
	}

	if kernelErr != nil {
		writeJSON(map[string]any{
			"ok":           false,
			"error_code":   "KERNEL_ERROR",
			"error":        "KERNEL_ERROR",
			"message":      kernelErr.Error(),
			"items":        []queryBanItem{},
			"total":        0,
			"page":         *page,
			"page_size":    *pageSize,
			"total_pages":  1,
			"kernel_error": kernelErr.Error(),
			"mmdb_error":   "",
			"watch_error":  watchErrStr,
			"warnings":     warnings,
		})
		return
	}

	scanAll := append(scanV4, scanV6...)
	nginxAll := append(nginxV4, nginxV6...)
	merged := queryMergeBanEntries(scanAll, nginxAll, manualMeta, watchBans)

	searchStr := strings.TrimSpace(*search)
	searchLower := strings.ToLower(searchStr)
	var searchPrefix netip.Prefix
	hasPrefix := false
	if strings.Contains(searchStr, "/") {
		if p, err := netip.ParsePrefix(searchStr); err == nil {
			searchPrefix = p.Masked()
			hasPrefix = true
		}
	}
	siteLower := strings.ToLower(strings.TrimSpace(*site))

	filtered := make([]queryBanItem, 0, len(merged))
	for _, it := range merged {
		if srcFilter != "all" && !slices.Contains(it.Sources, srcFilter) {
			continue
		}
		if !queryMatchBanSearch(it, searchLower, searchPrefix, hasPrefix) {
			continue
		}
		if !queryMatchBanSite(it, siteLower) {
			continue
		}
		filtered = append(filtered, it)
	}

	addrCache := make(map[string]netip.Addr, len(filtered))
	getAddr := func(ip string) netip.Addr {
		if a, ok := addrCache[ip]; ok {
			return a
		}
		a, _ := netip.ParseAddr(ip)
		addrCache[ip] = a
		return a
	}

	sort.Slice(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		cmp := 0
		switch sortBy {
		case "ip":
			cmp = getAddr(a.IP).Compare(getAddr(b.IP))
		case "source":
			pa, pb := querySourcePriority(a.Source), querySourcePriority(b.Source)
			switch {
			case pa < pb:
				cmp = -1
			case pa > pb:
				cmp = 1
			default:
				cmp = strings.Compare(a.Source, b.Source)
			}
			if cmp == 0 {
				if a.ExpiresSec != b.ExpiresSec {
					if a.ExpiresSec < b.ExpiresSec {
						cmp = -1
					} else {
						cmp = 1
					}
				} else {
					cmp = getAddr(a.IP).Compare(getAddr(b.IP))
				}
			}
		default: // "expires"
			switch {
			case a.ExpiresSec < b.ExpiresSec:
				cmp = -1
			case a.ExpiresSec > b.ExpiresSec:
				cmp = 1
			default:
				cmp = getAddr(a.IP).Compare(getAddr(b.IP))
			}
		}
		if sortOrder == "desc" {
			return cmp > 0
		}
		return cmp < 0
	})

	total := len(filtered)
	totalPages := (total + *pageSize - 1) / *pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	curPage := *page
	if curPage > totalPages {
		curPage = totalPages
	}
	start := (curPage - 1) * *pageSize
	end := start + *pageSize
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}

	pageItems := make([]queryBanItem, end-start)
	copy(pageItems, filtered[start:end])

	mmdbErrStr := ""
	if len(pageItems) > 0 {
		db, mmdbErr := openGeoDB()
		if mmdbErr != nil {
			mmdbErrStr = mmdbErr.Error()
		}
		for i := range pageItems {
			if db != nil {
				pageItems[i].Country = db.LookupLabel(pageItems[i].IP)
			} else {
				pageItems[i].Country = "未知"
			}
		}
	}

	writeJSON(map[string]any{
		"ok":           true,
		"items":        pageItems,
		"total":        total,
		"page":         curPage,
		"page_size":    *pageSize,
		"total_pages":  totalPages,
		"kernel_error": "",
		"mmdb_error":   mmdbErrStr,
		"watch_error":  watchErrStr,
		"warnings":     warnings,
	})
}

func querySanitizeLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func queryReadSyslogSummary(limit int, db *geoip.DB) (querySyslogSummary, error) {
	empty := querySyslogSummary{
		ByReason:  []queryReasonRow{},
		ByCountry: []queryCountryRow{},
		ByPort:    []queryPortRow{},
		Lines:     []string{},
	}
	raw, err := exec.Command("logread", "-e", "guardlab:").Output()
	if err != nil {
		return empty, err
	}

	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	const maxScan = 2000
	if len(lines) > maxScan {
		lines = lines[len(lines)-maxScan:]
	}

	ipCountryCache := map[string]string{}
	lookupCountry := func(ip string) string {
		if c, ok := ipCountryCache[ip]; ok {
			return c
		}
		c := "未知"
		if db != nil {
			c = db.LookupLabel(ip)
		}
		ipCountryCache[ip] = c
		return c
	}

	type agg struct {
		count    int
		ips      map[string]struct{}
		lastTime string
	}
	addAgg := func(m map[string]*agg, key, ip, ts string) {
		a := m[key]
		if a == nil {
			a = &agg{ips: map[string]struct{}{}}
			m[key] = a
		}
		a.count++
		if ip != "" {
			a.ips[ip] = struct{}{}
		}
		if ts != "" {
			a.lastTime = ts
		}
	}

	formatLogTimestamp := func(tsRaw string) string {
		tsRaw = strings.TrimSpace(tsRaw)
		if tsRaw == "" {
			return ""
		}
		for _, layout := range []string{
			"Jan _2 15:04:05 2006",
			"Jan _2 15:04:05",
		} {
			if t, err := time.Parse(layout, tsRaw); err == nil {
				return t.Format("01-02 15:04:05")
			}
		}
		return tsRaw
	}

	totalEvents := 0
	allIPs := map[string]struct{}{}
	reasonAgg := map[string]*agg{}
	countryAgg := map[string]*agg{}
	portAgg := map[string]*agg{}
	sanitizedLines := make([]string, 0, min(len(lines), limit))

	for _, rawLine := range lines {
		line := querySanitizeLine(rawLine)
		if line == "" {
			continue
		}
		var ts, reason, src, proto, dpt string
		if m := queryReStamp.FindStringSubmatch(line); len(m) == 2 {
			ts = formatLogTimestamp(m[1])
		}
		if m := queryReTag.FindStringSubmatch(line); len(m) == 2 {
			reason = m[1]
		}
		for _, m := range queryReKV.FindAllStringSubmatch(line, -1) {
			switch m[1] {
			case "SRC":
				src = m[2]
			case "PROTO":
				proto = m[2]
			case "DPT":
				dpt = m[2]
			}
		}
		if src == "" {
			continue
		}
		addr, err := parseCleanIP(src)
		if err != nil {
			continue
		}
		srcIP := addr.String()
		totalEvents++
		allIPs[srcIP] = struct{}{}
		if reason == "" {
			reason = "other"
		}
		country := lookupCountry(srcIP)
		addAgg(reasonAgg, reason, srcIP, ts)
		addAgg(countryAgg, country, srcIP, ts)
		if dpt != "" {
			p := proto
			if p == "" {
				p = "-"
			}
			addAgg(portAgg, p+"/"+dpt, srcIP, ts)
		}

		tsPart := ts
		if tsPart == "" {
			tsPart = "-"
		}
		lineFmt := fmt.Sprintf("[%s] %s %s (%s)", tsPart, reason, srcIP, country)
		if dpt != "" {
			p := proto
			if p == "" {
				p = "-"
			}
			lineFmt += fmt.Sprintf(" %s/%s", p, dpt)
		}
		sanitizedLines = append(sanitizedLines, lineFmt)
	}

	if limit > 0 && len(sanitizedLines) > limit {
		sanitizedLines = sanitizedLines[len(sanitizedLines)-limit:]
	}

	byReason := make([]queryReasonRow, 0, len(reasonAgg))
	for k, a := range reasonAgg {
		byReason = append(byReason, queryReasonRow{
			Reason:    k,
			Count:     a.count,
			UniqueIPs: len(a.ips),
			LastTime:  a.lastTime,
		})
	}
	sort.Slice(byReason, func(i, j int) bool {
		if byReason[i].Count != byReason[j].Count {
			return byReason[i].Count > byReason[j].Count
		}
		return byReason[i].Reason < byReason[j].Reason
	})

	byCountry := make([]queryCountryRow, 0, len(countryAgg))
	for k, a := range countryAgg {
		byCountry = append(byCountry, queryCountryRow{
			Country:   k,
			Count:     a.count,
			UniqueIPs: len(a.ips),
			LastTime:  a.lastTime,
		})
	}
	sort.Slice(byCountry, func(i, j int) bool {
		if byCountry[i].Count != byCountry[j].Count {
			return byCountry[i].Count > byCountry[j].Count
		}
		return byCountry[i].Country < byCountry[j].Country
	})
	if len(byCountry) > 15 {
		byCountry = byCountry[:15]
	}

	byPort := make([]queryPortRow, 0, len(portAgg))
	for k, a := range portAgg {
		parts := strings.SplitN(k, "/", 2)
		proto, port := "-", k
		if len(parts) == 2 {
			proto, port = parts[0], parts[1]
		}
		byPort = append(byPort, queryPortRow{
			Proto:     proto,
			Port:      port,
			Count:     a.count,
			UniqueIPs: len(a.ips),
			LastTime:  a.lastTime,
		})
	}
	sort.Slice(byPort, func(i, j int) bool {
		if byPort[i].Count != byPort[j].Count {
			return byPort[i].Count > byPort[j].Count
		}
		return byPort[i].Port < byPort[j].Port
	})
	if len(byPort) > 15 {
		byPort = byPort[:15]
	}

	return querySyslogSummary{
		TotalEvents: totalEvents,
		UniqueIPs:   len(allIPs),
		ByReason:    byReason,
		ByCountry:   byCountry,
		ByPort:      byPort,
		Lines:       sanitizedLines,
	}, nil
}

func cmdEvents(args []string) {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	kind := fs.String("kind", "logs", "event kind")
	source := fs.String("source", "all", "event source")
	limit := fs.Int("limit", 200, "event limit")

	if err := fs.Parse(args); err != nil {
		printErrCode("INVALID_ARGUMENT", err.Error())
		os.Exit(2)
	}

	eventKind := strings.ToLower(strings.TrimSpace(*kind))
	switch eventKind {
	case "", "logs", "linkage":
		if eventKind == "" {
			eventKind = "logs"
		}
	default:
		printErrCode("INVALID_ARGUMENT", fmt.Sprintf("invalid kind %q", *kind))
		os.Exit(2)
	}

	eventSource := strings.ToLower(strings.TrimSpace(*source))
	switch eventSource {
	case "", "all", "nft", "syslog", "watch":
		if eventSource == "" {
			eventSource = "all"
		}
	default:
		printErrCode("INVALID_ARGUMENT", fmt.Sprintf("invalid source %q", *source))
		os.Exit(2)
	}

	if *limit < 1 || *limit > 500 {
		printErrCode("INVALID_ARGUMENT", "limit must be between 1 and 500")
		os.Exit(2)
	}

	if eventKind == "linkage" {
		watchBans, watchErr := fetchWatchBans()
		errs := map[string]string{}
		ipcErrStr := ""
		watchErrStr := ""
		if watchErr != nil {
			ipcErrStr = watchErr.Error()
			watchErrStr = watchErr.Error()
			errs["watch"] = watchErr.Error()
		}

		if len(watchBans) > *limit {
			watchBans = watchBans[:*limit]
		}

		records := make([]queryLinkageRecord, 0, len(watchBans))
		mmdbErrStr := ""
		if len(watchBans) > 0 {
			db, mmdbErr := openGeoDB()
			if mmdbErr != nil {
				mmdbErrStr = mmdbErr.Error()
			}
			for _, wb := range watchBans {
				country := "未知"
				if db != nil {
					country = db.LookupLabel(wb.IP)
				}
				records = append(records, queryLinkageRecord{
					IP:        wb.IP,
					Country:   country,
					Site:      wb.Site,
					Host:      wb.Host,
					Port:      wb.Port,
					Reason:    wb.Reason,
					Time:      wb.Time,
					ExpiresAt: wb.ExpiresAt,
					Outcome:   wb.Outcome,
				})
			}
		}

		writeJSON(map[string]any{
			"ok":          watchErr == nil,
			"records":     records,
			"total":       len(records),
			"ipc_error":   ipcErrStr,
			"watch_error": watchErrStr,
			"mmdb_error":  mmdbErrStr,
			"errors":      errs,
		})
		return
	}

	// kind == "logs"
	nowStr := time.Now().UTC().Format(time.RFC3339)
	errs := map[string]string{}
	includeNFT := eventSource == "all" || eventSource == "nft"
	includeSyslog := eventSource == "all" || eventSource == "syslog"
	includeWatch := eventSource == "all" || eventSource == "watch"

	var countersSummary any
	if includeNFT {
		active, counters, cntErr := readCounters()
		if cntErr != nil {
			errs["nft"] = cntErr.Error()
		} else if active {
			state, _ := apply.LoadState(statePath())
			allowPkts, allowBytes := querySumCounters(counters, "cnt_allow_v4", "cnt_allow_v6")
			blockPkts, blockBytes := querySumCounters(counters, "cnt_block_v4", "cnt_block_v6")
			dynPkts, dynBytes := querySumCounters(counters, "cnt_dynamic_v4", "cnt_dynamic_v6")
			nginxPkts, nginxBytes := querySumCounters(counters, "cnt_nginx_v4", "cnt_nginx_v6")
			feedPkts, feedBytes := querySumCounters(counters, "cnt_feed_v4", "cnt_feed_v6")
			geoPkts, geoBytes := querySumCounters(counters, "cnt_geo_v4", "cnt_geo_v6")
			scanPkts, scanBytes := querySumCounters(counters, "cnt_scan_v4", "cnt_scan_v6")
			countersSummary = map[string]any{
				"active":                true,
				"counters_since":        state.Firewall.CountersSince,
				"allow_packets":         allowPkts,
				"allow_bytes":           allowBytes,
				"block_packets":         blockPkts,
				"block_bytes":           blockBytes,
				"dynamic_packets":       dynPkts,
				"dynamic_bytes":         dynBytes,
				"nginx_packets":         nginxPkts,
				"nginx_bytes":           nginxBytes,
				"feed_packets":          feedPkts,
				"feed_bytes":            feedBytes,
				"geo_packets":           geoPkts,
				"geo_bytes":             geoBytes,
				"scan_packets":          scanPkts,
				"scan_bytes":            scanBytes,
				"total_dropped_packets": blockPkts + dynPkts + nginxPkts + feedPkts + geoPkts + scanPkts,
				"total_dropped_bytes":   blockBytes + dynBytes + nginxBytes + feedBytes + geoBytes + scanBytes,
			}
		} else {
			countersSummary = map[string]any{
				"active": false,
			}
		}
	}

	var syslogEvents any
	if includeSyslog {
		db, _ := openGeoDB()
		summary, sysErr := queryReadSyslogSummary(*limit, db)
		if sysErr != nil {
			errs["syslog"] = sysErr.Error()
		} else {
			syslogEvents = summary
		}
	}

	watchEvents := []watch.SecEvent{}
	if includeWatch {
		evs, watchErr := fetchWatchEvents(*limit)
		if watchErr != nil {
			errs["watch"] = watchErr.Error()
		} else if evs != nil {
			watchEvents = evs
		}
	}

	ok := true
	if eventSource != "all" {
		if _, failed := errs[eventSource]; failed {
			ok = false
		}
	} else if len(errs) == 3 {
		ok = false
	}

	writeJSON(map[string]any{
		"ok":           ok,
		"source":       eventSource,
		"collected_at": nowStr,
		"retention": map[string]string{
			"nft":    "表创建起累计",
			"syslog": "系统环形缓冲区采样（限速）",
			"watch":  "内存最近 500 条",
		},
		"counters_summary": countersSummary,
		"syslog_events":    syslogEvents,
		"watch_events":     watchEvents,
		"errors":           errs,
	})
}
