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
	"guardlab/internal/nft"
)

const appVersion = "0.1.0"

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

func loadConfig() config.Config {
	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		return config.Default()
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

func cmdSync() {
	cfg := loadConfig()
	cacheDir := filepath.Join(dataDir, "feeds")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	rep := feeds.SyncAll(ctx, cacheDir, cfg.Feeds, cfg.CustomFeeds, cfg.GeoIPMode, cfg.GeoIPCountries, proxyAddr)
	writeJSON(rep)
}

func cmdRender(apply bool) {
	cfg := loadConfig()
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
		geoV4, geoV6 = feeds.LoadMergedGeoIP(cacheDir, cfg.GeoIPCountries)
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

	rules, err := nft.Render(nft.RenderInput{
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
	})
	if err != nil {
		printErr("render failed: " + err.Error())
		os.Exit(1)
	}

	rulesPath := filepath.Join(runDir, "rules.nft")
	if err := feeds.WriteAtomic(rulesPath, []byte(rules)); err != nil {
		printErr("write rules.nft failed: " + err.Error())
		os.Exit(1)
	}

	if out, err := exec.Command("nft", "-c", "-f", rulesPath).CombinedOutput(); err != nil {
		printErr("nft check failed: " + strings.TrimSpace(string(out)))
		os.Exit(1)
	}

	if apply {
		if out, err := exec.Command("nft", "-f", rulesPath).CombinedOutput(); err != nil {
			printErr("nft apply failed: " + strings.TrimSpace(string(out)))
			os.Exit(1)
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

func cmdStop() {
	_ = exec.Command("nft", "delete", "table", "inet", "guardlab").Run()
	writeJSON(map[string]any{"ok": true, "stopped": true})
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
	cfg := loadConfig()
	active, counters := readCounters()
	ifaces := resolveWanIfaces(cfg)
	cacheDir := filepath.Join(dataDir, "feeds")
	allowV4, allowV6 := parseUserList(cfg.Allowlist)
	blockV4, blockV6 := parseUserList(cfg.Blocklist)
	feedV4, feedV6 := feeds.LoadMergedFeeds(cacheDir, cfg.Feeds, cfg.CustomFeeds)
	var geoV4, geoV6 []netip.Prefix
	if cfg.GeoIPMode == "allow" || cfg.GeoIPMode == "block" {
		geoV4, geoV6 = feeds.LoadMergedGeoIP(cacheDir, cfg.GeoIPCountries)
	}
	dyn := listDynamicEntries()

	var lastSync any
	if b, err := os.ReadFile(filepath.Join(dataDir, "last_sync.json")); err == nil {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			lastSync = m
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
		"feed_v4":       len(feedV4),
		"feed_v6":       len(feedV6),
		"geo_v4":        len(geoV4),
		"geo_v6":        len(geoV6),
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
						Val     string `json:"val"`
						Expires int64  `json:"expires"`
						Timeout int64  `json:"timeout"`
					} `json:"elem"`
				}
				if json.Unmarshal(el, &obj) == nil && obj.Elem.Val != "" {
					exp := obj.Elem.Expires
					if exp == 0 {
						exp = obj.Elem.Timeout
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
	writeJSON(map[string]any{"ok": true, "entries": entries})
}

func cmdUnban(rawIP string) {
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
	reStamp = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)`)
)

func cmdLogs(limit int) {
	raw, err := exec.Command("logread", "-e", "guardlab:").Output()
	if err != nil {
		writeJSON(map[string]any{"ok": true, "entries": []any{}})
		return
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	type logEntry struct {
		Time   string `json:"time"`
		Reason string `json:"reason"`
		In     string `json:"in"`
		Src    string `json:"src"`
		Dst    string `json:"dst"`
		Proto  string `json:"proto"`
		Dpt    string `json:"dpt"`
	}
	var out []logEntry
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		e := logEntry{}
		if m := reStamp.FindStringSubmatch(line); len(m) == 2 {
			e.Time = m[1]
		}
		if m := reTag.FindStringSubmatch(line); len(m) == 2 {
			e.Reason = m[1]
		}
		for _, m := range reKV.FindAllStringSubmatch(line, -1) {
			switch m[1] {
			case "IN":
				e.In = m[2]
			case "SRC":
				e.Src = m[2]
			case "DST":
				e.Dst = m[2]
			case "PROTO":
				e.Proto = m[2]
			case "DPT":
				e.Dpt = m[2]
			}
		}
		if e.Src != "" {
			out = append(out, e)
		}
	}
	if out == nil {
		out = []logEntry{}
	}
	writeJSON(map[string]any{"ok": true, "entries": out})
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
