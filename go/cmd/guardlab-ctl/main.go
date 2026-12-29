package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardlab/internal/cidr"
	"guardlab/internal/config"
	"guardlab/internal/feeds"
	"guardlab/internal/geoip"
	"guardlab/internal/nft"
)

const appVersion = "0.1.3"

var (
	uciPath   = envOr("GUARDLAB_UCI_PATH", "/etc/config/guardlab")
	dataDir   = envOr("GUARDLAB_DATA_DIR", "/etc/guardlab")
	runDir    = envOr("GUARDLAB_RUN_DIR", "/var/run/guardlab")
	proxyAddr = envOr("GUARDLAB_PROXY_ADDR", "127.0.0.1:7890")
)

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) < 2 {
		printErr("usage: guardlab-ctl <version|sync|render|apply|stop|status|dynamic-list|unban|ban|logs|detect-wan>")
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "version":
		writeJSON(map[string]any{"ok": true, "version": appVersion})
	case "detect-wan":
		ifaces := detectWanIfaces()
		writeJSON(map[string]any{"ok": true, "wan_ifaces": ifaces})
	case "sync":
		cmdSync()
	case "render":
		cmdRender(false)
	case "apply":
		cmdRender(true)
	case "stop":
		cmdStop()
	case "status":
		cmdStatus()
	case "dynamic-list":
		cmdDynamicList()
	case "unban":
		if len(os.Args) < 3 {
			printErr("usage: guardlab-ctl unban <ip>")
			os.Exit(2)
		}
		cmdUnban(os.Args[2])
	case "ban":
		if len(os.Args) < 3 {
			printErr("usage: guardlab-ctl ban <ip> [timeout_sec]")
			os.Exit(2)
		}
		timeout := 3600
		if len(os.Args) >= 4 {
			if n, err := strconv.Atoi(os.Args[3]); err == nil && n >= 60 {
				timeout = n
			}
		}
		cmdBan(os.Args[2], timeout)
	case "logs":
		limit := 80
		if len(os.Args) >= 3 {
			if n, err := strconv.Atoi(os.Args[2]); err == nil && n > 0 && n <= 500 {
				limit = n
			}
		}
		cmdLogs(limit)
	default:
		printErr("unknown command: " + cmd)
		os.Exit(2)
	}
}

func mustLoadConfig() config.Config {
	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		printErr("read GuardLab config failed")
		os.Exit(1)
	}
	return cfg
}

func resolveWanIfaces(cfg config.Config) []string {
	if len(cfg.WanIfaces) > 0 {
		return cfg.WanIfaces
	}
	return detectWanIfaces()
}

func detectWanIfaces() []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && s != "lo" && !strings.HasPrefix(s, "tun") && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}

	// Prefer OpenWrt's authoritative wan/wan6 l3_device via ubus (avoids grabbing IPTV VLANs)
	for _, netName := range []string{"wan", "wan6"} {
		raw, err := exec.Command("ubus", "call", "network.interface."+netName, "status").Output()
		if err != nil {
			continue
		}
		var st struct {
			Up       bool   `json:"up"`
			L3Device string `json:"l3_device"`
			Device   string `json:"device"`
		}
		if json.Unmarshal(raw, &st) == nil && st.Up {
			if st.L3Device != "" {
				add(st.L3Device)
			} else if st.Device != "" {
				add(st.Device)
			}
		}
	}
	if len(out) > 0 {
		sort.Strings(out)
		return out
	}

	// Fallback: primary (lowest-metric) default route device for IPv4 / IPv6
	for _, args := range [][]string{{"-4", "route", "show", "default"}, {"-6", "route", "show", "default"}} {
		raw, err := exec.Command("ip", args...).Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "dev" {
					add(fields[i+1])
					break
				}
			}
			if len(out) > 0 {
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func parseUserList(items []string) (v4 []netip.Prefix, v6 []netip.Prefix) {
	joined := strings.Join(items, "\n")
	raw4, raw6, _ := cidr.ParseLines(strings.NewReader(joined), false)
	return cidr.MergeV4(raw4), cidr.MergeV6(raw6)
}

func openGeoDB() *geoip.DB {
	db, err := geoip.Open(filepath.Join(dataDir, "Country.mmdb"))
	if err != nil {
		return nil
	}
	return db
}

func cmdSync() {
	unlock := acquireLock(runDir)
	defer unlock()
	cfg := mustLoadConfig()
	cacheDir := filepath.Join(dataDir, "feeds")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	rep := feeds.SyncAll(ctx, cacheDir, cfg.Feeds, cfg.CustomFeeds, cfg.GeoIPMode, cfg.GeoIPCountries, proxyAddr)
	dbErr := feeds.SyncGeoIPDB(ctx, filepath.Join(dataDir, "Country.mmdb"), proxyAddr)
	writeJSON(finishSync(dataDir, rep, dbErr))
}

func finishSync(dir string, rep feeds.SyncReport, dbErr error) feeds.SyncReport {
	// A fresh file may have skipped download. Verify it before reporting success
	// or offering it as a fallback. Never expose the underlying request URL.
	_, openErr := geoip.Open(filepath.Join(dir, "Country.mmdb"))
	db := feeds.SourceResult{ID: "mmdb", OK: dbErr == nil && openErr == nil}
	if !db.OK {
		db.Cached = openErr == nil
		db.Error = "MMDB update or validation failed"
		rep.OK = rep.OK && db.Cached
	}
	rep.Sources = append(rep.Sources, db)
	if err := feeds.SaveSyncReport(filepath.Join(dir, "feeds"), rep); err != nil {
		rep.OK = false
		rep.Sources = append(rep.Sources, feeds.SourceResult{ID: "sync_report", Error: "cannot save sync report"})
	}
	return rep
}

func renderConfig(path string, apply bool) (config.Config, error) {
	cfg, err := config.LoadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config failed: %w", err)
	}
	if apply && !cfg.Enabled {
		return cfg, fmt.Errorf("GuardLab is disabled")
	}
	return cfg, nil
}

func cmdRender(apply bool) {
	unlock := acquireLock(runDir)
	defer unlock()
	// A scheduled sync may have finished after the user disabled GuardLab.
	cfg, err := renderConfig(uciPath, apply)
	if err != nil {
		printErr(err.Error())
		os.Exit(1)
	}
	ifaces := resolveWanIfaces(cfg)
	if len(ifaces) == 0 {
		printErr("no WAN interface detected; configure wan_ifaces manually")
		os.Exit(1)
	}
	cacheDir := filepath.Join(dataDir, "feeds")
	allowV4, allowV6 := parseUserList(cfg.Allowlist)
	blockV4, blockV6 := parseUserList(cfg.Blocklist)
	feedV4, feedV6 := feeds.LoadMergedFeeds(cacheDir, cfg.Feeds, cfg.CustomFeeds)
	var geoV4, geoV6 []netip.Prefix
	if cfg.GeoIPMode == "allow" || cfg.GeoIPMode == "block" {
		geoV4, geoV6 = feeds.LoadGeoIPForPolicy(cacheDir, cfg.GeoIPCountries, cfg.GeoIPMode)
	}

	var dyn4, dyn6 []nft.DynamicEntry
	if apply {
		for _, e := range listDynamicEntries() {
			if e.Family == "ipv4" {
				dyn4 = append(dyn4, e)
			} else {
				dyn6 = append(dyn6, e)
			}
		}
	}

	plan, err := nft.RenderPlan(nft.RenderInput{
		Config:    cfg,
		WanIfaces: ifaces,
		AllowV4:   allowV4,
		AllowV6:   allowV6,
		BlockV4:   blockV4,
		BlockV6:   blockV6,
		FeedV4:    feedV4,
		FeedV6:    feedV6,
		GeoV4:     geoV4,
		GeoV6:     geoV6,
		DynamicV4: dyn4,
		DynamicV6: dyn6,
	}, nft.DefaultSetChunkSize)
	if err != nil {
		printErr("render failed: " + err.Error())
		os.Exit(1)
	}

	rulesPath := filepath.Join(runDir, "rules.nft")
	if err := feeds.WriteAtomic(rulesPath, []byte(plan.CheckScript)); err != nil {
		printErr("write rules.nft failed: " + err.Error())
		os.Exit(1)
	}

	if err := applyPlan(plan, apply, runNFT); err != nil {
		printErr(err.Error())
		os.Exit(1)
	}

	if apply {
		if b, err := json.Marshal(map[string]int{
			"feed_v4": len(feedV4),
			"feed_v6": len(feedV6),
			"geo_v4":  len(geoV4),
			"geo_v6":  len(geoV6),
		}); err == nil {
			_ = feeds.WriteAtomic(filepath.Join(runDir, "applied_counts.json"), b)
		}
	}

	writeJSON(map[string]any{
		"ok":          true,
		"applied":     apply,
		"rules_path":  rulesPath,
		"wan_ifaces":  ifaces,
		"allow_count": len(allowV4) + len(allowV6),
		"block_count": len(blockV4) + len(blockV6),
		"feed_v4":     len(feedV4),
		"feed_v6":     len(feedV6),
		"geo_v4":      len(geoV4),
		"geo_v6":      len(geoV6),
	})
}

func runNFT(check bool, script string) error {
	args := []string{"-f", "-"}
	if check {
		args = []string{"-c", "-f", "-"}
	}
	cmd := exec.Command("nft", args...)
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func applyPlan(plan nft.ApplyPlan, apply bool, execNFT func(check bool, script string) error) error {
	if err := execNFT(true, plan.CheckScript); err != nil {
		return fmt.Errorf("nft check failed: %w", err)
	}
	if !apply {
		return nil
	}
	if err := execNFT(false, plan.SetupScript); err != nil {
		return fmt.Errorf("nft apply setup failed: %w", err)
	}
	cleanup := func() {
		_ = execNFT(false, "table inet guardlab\ndelete table inet guardlab\n")
	}
	for i, chunk := range plan.ElementChunks {
		if err := execNFT(false, chunk); err != nil {
			cleanup()
			return fmt.Errorf("nft apply batch %d/%d failed: %w", i+1, len(plan.ElementChunks), err)
		}
	}
	if err := execNFT(false, plan.ChainsScript); err != nil {
		cleanup()
		return fmt.Errorf("nft apply chains failed: %w", err)
	}
	return nil
}

func cmdStop() {
	unlock := acquireLock(runDir)
	defer unlock()
	if err := stopRules(runDir, exec.Command("nft", "-f", "-")); err != nil {
		printErr(err.Error())
		os.Exit(1)
	}
	writeJSON(map[string]any{"ok": true, "stopped": true})
}

func stopRules(dir string, cmd *exec.Cmd) error {
	// As in nft.Render, ensure and delete in one transaction. An absent
	// table is a successful stop without matching localized error text.
	cmd.Stdin = strings.NewReader("table inet guardlab\ndelete table inet guardlab\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft stop failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.Remove(filepath.Join(dir, "applied_counts.json")); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove applied counts: %w", err)
	}
	return nil
}

type counterStat struct {
	Packets int64 `json:"packets"`
	Bytes   int64 `json:"bytes"`
}

func readCounters() (bool, map[string]counterStat) {
	raw, err := exec.Command("nft", "-j", "list", "counters", "table", "inet", "guardlab").Output()
	if err != nil {
		return false, nil
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets int64  `json:"packets"`
				Bytes   int64  `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return true, map[string]counterStat{}
	}
	out := map[string]counterStat{}
	for _, item := range doc.Nftables {
		if item.Counter != nil {
			out[item.Counter.Name] = counterStat{
				Packets: item.Counter.Packets,
				Bytes:   item.Counter.Bytes,
			}
		}
	}
	return true, out
}

func cmdStatus() {
	cfg := mustLoadConfig()
	active, counters := readCounters()
	ifaces := resolveWanIfaces(cfg)
	cacheDir := filepath.Join(dataDir, "feeds")
	allowV4, allowV6 := parseUserList(cfg.Allowlist)
	blockV4, blockV6 := parseUserList(cfg.Blocklist)
	dyn := listDynamicEntries()

	var lastSync map[string]any
	if b, err := os.ReadFile(filepath.Join(dataDir, "last_sync.json")); err == nil {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			lastSync = m
		}
	}

	var appliedCounts map[string]any
	if b, err := os.ReadFile(filepath.Join(runDir, "applied_counts.json")); err == nil {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			appliedCounts = m
		}
	}

	jsonInt := func(m map[string]any, key string) (int, bool) {
		if m == nil {
			return 0, false
		}
		v, ok := m[key].(float64)
		return int(v), ok
	}

	feedV4Count, okFV4 := jsonInt(appliedCounts, "feed_v4")
	feedV6Count, okFV6 := jsonInt(appliedCounts, "feed_v6")
	if !okFV4 || !okFV6 {
		feedV4Count, okFV4 = jsonInt(lastSync, "feed_v4_total")
		feedV6Count, okFV6 = jsonInt(lastSync, "feed_v6_total")
	}
	if !okFV4 || !okFV6 {
		fv4, fv6 := feeds.LoadMergedFeeds(cacheDir, cfg.Feeds, cfg.CustomFeeds)
		feedV4Count, feedV6Count = len(fv4), len(fv6)
	}

	geoV4Count, geoV6Count := 0, 0
	if cfg.GeoIPMode == "allow" || cfg.GeoIPMode == "block" {
		v4c, okGV4 := jsonInt(appliedCounts, "geo_v4")
		v6c, okGV6 := jsonInt(appliedCounts, "geo_v6")
		if !okGV4 || !okGV6 {
			v4c, okGV4 = jsonInt(lastSync, "geo_v4_total")
			v6c, okGV6 = jsonInt(lastSync, "geo_v6_total")
		}
		if okGV4 && okGV6 {
			geoV4Count, geoV6Count = v4c, v6c
		} else {
			gv4, gv6 := feeds.LoadMergedGeoIP(cacheDir, cfg.GeoIPCountries)
			geoV4Count, geoV6Count = len(gv4), len(gv6)
		}
	}

	sumPkts := func(names ...string) int64 {
		var t int64
		for _, n := range names {
			t += counters[n].Packets
		}
		return t
	}
	sumBytes := func(names ...string) int64 {
		var t int64
		for _, n := range names {
			t += counters[n].Bytes
		}
		return t
	}

	writeJSON(map[string]any{
		"ok":            true,
		"version":       appVersion,
		"enabled":       cfg.Enabled,
		"active":        active,
		"wan_ifaces":    ifaces,
		"geoip_mode":    cfg.GeoIPMode,
		"antiscan":      cfg.AntiScanEnabled,
		"allow_v4":      len(allowV4),
		"allow_v6":      len(allowV6),
		"block_v4":      len(blockV4),
		"block_v6":      len(blockV6),
		"feed_v4":       feedV4Count,
		"feed_v6":       feedV6Count,
		"geo_v4":        geoV4Count,
		"geo_v6":        geoV6Count,
		"dynamic_count": len(dyn),
		"stats": map[string]any{
			"allow_packets":   sumPkts("cnt_allow_v4", "cnt_allow_v6"),
			"block_packets":   sumPkts("cnt_block_v4", "cnt_block_v6"),
			"dynamic_packets": sumPkts("cnt_dynamic_v4", "cnt_dynamic_v6"),
			"feed_packets":    sumPkts("cnt_feed_v4", "cnt_feed_v6"),
			"geo_packets":     sumPkts("cnt_geo_v4", "cnt_geo_v6"),
			"scan_packets":    sumPkts("cnt_scan_v4", "cnt_scan_v6"),
			"total_dropped_packets": sumPkts(
				"cnt_block_v4", "cnt_block_v6",
				"cnt_dynamic_v4", "cnt_dynamic_v6",
				"cnt_feed_v4", "cnt_feed_v6",
				"cnt_geo_v4", "cnt_geo_v6",
				"cnt_scan_v4", "cnt_scan_v6",
			),
			"total_dropped_bytes": sumBytes(
				"cnt_block_v4", "cnt_block_v6",
				"cnt_dynamic_v4", "cnt_dynamic_v6",
				"cnt_feed_v4", "cnt_feed_v6",
				"cnt_geo_v4", "cnt_geo_v6",
				"cnt_scan_v4", "cnt_scan_v6",
			),
		},
		"last_sync": lastSync,
	})
}

func listDynamicEntries() []nft.DynamicEntry {
	var out []nft.DynamicEntry
	for _, spec := range []struct {
		setName string
		family  string
	}{
		{"dynamic_v4", "ipv4"},
		{"dynamic_v6", "ipv6"},
	} {
		raw, err := exec.Command("nft", "-j", "list", "set", "inet", "guardlab", spec.setName).Output()
		if err != nil {
			continue
		}
		var doc struct {
			Nftables []struct {
				Set *struct {
					Elem []json.RawMessage `json:"elem"`
				} `json:"set"`
			} `json:"nftables"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		for _, item := range doc.Nftables {
			if item.Set == nil {
				continue
			}
			for _, el := range item.Set.Elem {
				var obj struct {
					Elem struct {
						Val     string  `json:"val"`
						Expires float64 `json:"expires"`
						Timeout float64 `json:"timeout"`
					} `json:"elem"`
				}
				if json.Unmarshal(el, &obj) == nil && obj.Elem.Val != "" {
					exp := int64(obj.Elem.Expires)
					if exp == 0 {
						exp = int64(obj.Elem.Timeout)
					}
					out = append(out, nft.DynamicEntry{
						IP:         obj.Elem.Val,
						Family:     spec.family,
						ExpiresSec: exp,
					})
					continue
				}
				var plain string
				if json.Unmarshal(el, &plain) == nil && plain != "" {
					out = append(out, nft.DynamicEntry{
						IP:     plain,
						Family: spec.family,
					})
				}
			}
		}
	}
	return out
}

func cmdDynamicList() {
	entries := listDynamicEntries()
	if entries == nil {
		entries = []nft.DynamicEntry{}
	}
	db := openGeoDB()
	for i := range entries {
		entries[i].Country = db.LookupLabel(entries[i].IP)
	}
	writeJSON(map[string]any{"ok": true, "entries": entries})
}

func cmdUnban(rawIP string) {
	unlock := acquireLock(runDir)
	defer unlock()
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		printErr("invalid IP address: " + rawIP)
		os.Exit(1)
	}
	addr = addr.Unmap()
	setName := "dynamic_v4"
	if addr.Is6() {
		setName = "dynamic_v6"
	}
	out, err := exec.Command("nft", "delete", "element", "inet", "guardlab", setName, fmt.Sprintf("{ %s }", addr.String())).CombinedOutput()
	if err != nil {
		printErr("unban failed: " + strings.TrimSpace(string(out)))
		os.Exit(1)
	}
	writeJSON(map[string]any{"ok": true, "ip": addr.String()})
}

func cmdBan(rawIP string, timeoutSec int) {
	unlock := acquireLock(runDir)
	defer unlock()
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		printErr("invalid IP address: " + rawIP)
		os.Exit(1)
	}
	addr = addr.Unmap()
	setName := "dynamic_v4"
	if addr.Is6() {
		setName = "dynamic_v6"
	}
	elem := fmt.Sprintf("{ %s timeout %ds }", addr.String(), timeoutSec)
	out, err := exec.Command("nft", "add", "element", "inet", "guardlab", setName, elem).CombinedOutput()
	if err != nil {
		printErr("ban failed: " + strings.TrimSpace(string(out)))
		os.Exit(1)
	}
	writeJSON(map[string]any{"ok": true, "ip": addr.String(), "timeout": timeoutSec})
}

var (
	reTag   = regexp.MustCompile(`guardlab:([a-z]+)`)
	reKV    = regexp.MustCompile(`\b(IN|SRC|DST|PROTO|SPT|DPT)=([^\s]+)`)
	reStamp = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+)?([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)`)
)

func cmdLogs(limit int) {
	type reasonRow struct {
		Reason    string `json:"reason"`
		Count     int    `json:"count"`
		UniqueIPs int    `json:"unique_ips"`
		LastTime  string `json:"last_time"`
	}
	type countryRow struct {
		Country   string `json:"country"`
		Count     int    `json:"count"`
		UniqueIPs int    `json:"unique_ips"`
		LastTime  string `json:"last_time"`
	}
	type portRow struct {
		Proto     string `json:"proto"`
		Port      string `json:"port"`
		Count     int    `json:"count"`
		UniqueIPs int    `json:"unique_ips"`
		LastTime  string `json:"last_time"`
	}

	emptyResp := func() {
		writeJSON(map[string]any{
			"ok":           true,
			"total_events": 0,
			"unique_ips":   0,
			"by_reason":    []reasonRow{},
			"by_country":   []countryRow{},
			"by_port":      []portRow{},
		})
	}

	raw, err := exec.Command("logread", "-e", "guardlab:").Output()
	if err != nil {
		emptyResp()
		return
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	const maxScan = 2000
	startIdx := 0
	if len(lines) > maxScan {
		startIdx = len(lines) - maxScan
	}

	db := openGeoDB()
	ipCountryCache := map[string]string{}
	lookupCountry := func(ip string) string {
		if c, ok := ipCountryCache[ip]; ok {
			return c
		}
		c := db.LookupLabel(ip)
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

	totalEvents := 0
	allIPs := map[string]struct{}{}
	reasonAgg := map[string]*agg{}
	countryAgg := map[string]*agg{}
	portAgg := map[string]*agg{}

	formatLogTimestamp := func(raw string) string {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return ""
		}
		for _, layout := range []string{
			"Jan _2 15:04:05 2006",
			"Jan _2 15:04:05",
		} {
			if t, err := time.Parse(layout, raw); err == nil {
				return t.Format("01-02 15:04:05")
			}
		}
		return raw
	}

	for i := startIdx; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var ts, reason, src, proto, dpt string
		if m := reStamp.FindStringSubmatch(line); len(m) == 2 {
			ts = formatLogTimestamp(m[1])
		}
		if m := reTag.FindStringSubmatch(line); len(m) == 2 {
			reason = m[1]
		}
		for _, m := range reKV.FindAllStringSubmatch(line, -1) {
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
		totalEvents++
		allIPs[src] = struct{}{}
		if reason == "" {
			reason = "other"
		}
		addAgg(reasonAgg, reason, src, ts)
		addAgg(countryAgg, lookupCountry(src), src, ts)
		if dpt != "" {
			p := proto
			if p == "" {
				p = "-"
			}
			addAgg(portAgg, p+"/"+dpt, src, ts)
		}
	}

	byReason := make([]reasonRow, 0, len(reasonAgg))
	for k, a := range reasonAgg {
		byReason = append(byReason, reasonRow{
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

	byCountry := make([]countryRow, 0, len(countryAgg))
	for k, a := range countryAgg {
		byCountry = append(byCountry, countryRow{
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

	byPort := make([]portRow, 0, len(portAgg))
	for k, a := range portAgg {
		parts := strings.SplitN(k, "/", 2)
		proto, port := "-", k
		if len(parts) == 2 {
			proto, port = parts[0], parts[1]
		}
		byPort = append(byPort, portRow{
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

	_ = limit
	writeJSON(map[string]any{
		"ok":           true,
		"total_events": totalEvents,
		"unique_ips":   len(allIPs),
		"by_reason":    byReason,
		"by_country":   byCountry,
		"by_port":      byPort,
	})
}

func writeJSON(v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	_, _ = os.Stdout.Write(buf.Bytes())
}

func printErr(msg string) {
	writeJSON(map[string]any{"ok": false, "error": msg})
}
