package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardlab/internal/banmeta"
	"guardlab/internal/certs"
	"guardlab/internal/cidr"
	"guardlab/internal/config"
	"guardlab/internal/feeds"
	"guardlab/internal/geoip"
	"guardlab/internal/nft"
	"guardlab/internal/nginxgen"
	"guardlab/internal/watch"
)

const (
	appVersion          = "2.0.0"
	firewallLockName    = "guardlab.lock"
	nginxLockName       = "nginx.lock"
	maxLuciPayloadBytes = 64 * 1024
)

var (
	uciPath      = envOr("GUARDLAB_UCI_PATH", "/etc/config/guardlab")
	dataDir      = envOr("GUARDLAB_DATA_DIR", "/etc/guardlab")
	runDir       = envOr("GUARDLAB_RUN_DIR", "/var/run/guardlab")
	proxyAddr    = envOr("GUARDLAB_PROXY_ADDR", "127.0.0.1:7890")
	nginxUCIPath = envOr("GUARDLAB_NGINX_UCI_PATH", "/etc/config/nginx")
	nginxConfDir = envOr("GUARDLAB_NGINX_CONF_DIR", "/etc/nginx/conf.d")
	certDir      = envOr("GUARDLAB_CERT_DIR", "/etc/ssl/acme")
)

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func nginxSockPath() string          { return filepath.Join(runDir, "nginx.sock") }
func watchSockPath() string          { return filepath.Join(runDir, "watch.sock") }
func nginxBakDir() string            { return filepath.Join(runDir, "nginx-bak") }
func nginxErrorPath() string         { return filepath.Join(runDir, "nginx_last_error.json") }
func autoExemptSnapshotPath() string { return filepath.Join(runDir, "auto_exempt_ports.json") }
func manualBansPath() string         { return filepath.Join(runDir, "manual_bans.json") }

func main() {
	if len(os.Args) < 2 {
		printErr("usage: guardlab-ctl <version|sync|render|apply|stop|status|dynamic-list|unban|ban|logs|detect-wan|nginx-render|nginx-apply|nginx-status|certs|luci-entry-get|luci-entry-set|watch|watch-reload>")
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
			printErr("usage: guardlab-ctl ban <ip> [timeout_sec] [source]")
			os.Exit(2)
		}
		timeout := 3600
		if len(os.Args) >= 4 {
			if n, err := strconv.Atoi(os.Args[3]); err == nil && n >= 60 {
				if n > 604800 {
					n = 604800
				}
				timeout = n
			}
		}
		source := "manual"
		if len(os.Args) >= 5 {
			source = strings.TrimSpace(strings.ToLower(os.Args[4]))
			if source != "manual" && source != "nginx" {
				printErr("invalid ban source: " + os.Args[4])
				os.Exit(2)
			}
		}
		cmdBan(os.Args[2], timeout, source)
	case "logs":
		limit := 80
		if len(os.Args) >= 3 {
			if n, err := strconv.Atoi(os.Args[2]); err == nil && n > 0 && n <= 500 {
				limit = n
			}
		}
		source := "all"
		if len(os.Args) >= 4 {
			source = normalizeLogSource(os.Args[3])
		}
		cmdLogs(limit, source)
	case "nginx-render":
		cmdNginxRender()
	case "nginx-apply":
		bootSafe := false
		for _, arg := range os.Args[2:] {
			if arg == "--boot-safe" {
				bootSafe = true
			} else {
				printErr("usage: guardlab-ctl nginx-apply [--boot-safe]")
				os.Exit(2)
			}
		}
		cmdNginxApply(bootSafe)
	case "nginx-status":
		cmdNginxStatus()
	case "certs":
		cmdCerts()
	case "luci-entry-get":
		cmdLuciEntryGet()
	case "luci-entry-set":
		cmdLuciEntrySet()
	case "watch":
		cmdWatch()
	case "watch-reload":
		cmdWatchReload()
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

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func detectWanPublicIPs() []netip.Addr {
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	add := func(addrs []netip.Addr) {
		for _, a := range addrs {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}

	var ubusIfaces []string
	seenIface := make(map[string]bool)
	addIface := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && s != "lo" && !strings.HasPrefix(s, "tun") && !seenIface[s] {
			seenIface[s] = true
			ubusIfaces = append(ubusIfaces, s)
		}
	}

	for _, netName := range []string{"wan", "wan6"} {
		raw, err := exec.Command("ubus", "call", "network.interface."+netName, "status").Output()
		if err != nil {
			continue
		}
		add(parseUbusInterfacePublicIPs(raw))
		var st struct {
			Up       bool   `json:"up"`
			L3Device string `json:"l3_device"`
			Device   string `json:"device"`
		}
		if json.Unmarshal(raw, &st) == nil && st.Up {
			if st.L3Device != "" {
				addIface(st.L3Device)
			} else if st.Device != "" {
				addIface(st.Device)
			}
		}
	}

	var ifaces []string
	if cfg, err := config.LoadFile(uciPath); err == nil && len(cfg.WanIfaces) > 0 {
		ifaces = cfg.WanIfaces
	} else if len(ubusIfaces) > 0 {
		sort.Strings(ubusIfaces)
		ifaces = ubusIfaces
	} else {
		ifaces = detectWanIfaces()
	}

	for _, ifc := range ifaces {
		if raw, err := exec.Command("ip", "-j", "addr", "show", "dev", ifc).Output(); err == nil && json.Valid(raw) {
			add(parsePublicIPsFromJSON(raw))
			continue
		}
		if raw, err := exec.Command("ip", "addr", "show", "dev", ifc).Output(); err == nil {
			add(parsePlainIPAddrShow(raw))
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Compare(out[j]) < 0
	})
	return out
}

func parseUbusInterfacePublicIPs(raw []byte) []netip.Addr {
	var st struct {
		Up          *bool `json:"up"`
		IPv4Address []struct {
			Address string `json:"address"`
		} `json:"ipv4-address"`
		IPv6Address []struct {
			Address string `json:"address"`
		} `json:"ipv6-address"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil
	}
	if st.Up != nil && !*st.Up {
		return nil
	}
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	addAddr := func(rawAddr string) {
		addr, err := parseCleanIP(rawAddr)
		if err != nil || isNonPublicAddr(addr) {
			return
		}
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	for _, item := range st.IPv4Address {
		addAddr(item.Address)
	}
	for _, item := range st.IPv6Address {
		addAddr(item.Address)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Compare(out[j]) < 0
	})
	return out
}

func parsePlainIPAddrShow(raw []byte) []netip.Addr {
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || (fields[0] != "inet" && fields[0] != "inet6") {
			continue
		}
		scope := ""
		for i := 2; i < len(fields)-1; i++ {
			if fields[i] == "scope" {
				scope = fields[i+1]
				break
			}
		}
		if scope == "host" || scope == "link" {
			continue
		}
		rawAddr := fields[1]
		if slash := strings.IndexByte(rawAddr, '/'); slash >= 0 {
			rawAddr = rawAddr[:slash]
		}
		addr, err := parseCleanIP(rawAddr)
		if err != nil || isNonPublicAddr(addr) {
			continue
		}
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Compare(out[j]) < 0
	})
	return out
}

func parsePublicIPsFromJSON(raw []byte) []netip.Addr {
	var ifaces []struct {
		AddrInfo []struct {
			Local string `json:"local"`
			Scope string `json:"scope"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(raw, &ifaces); err != nil {
		return nil
	}
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	for _, ifc := range ifaces {
		for _, ai := range ifc.AddrInfo {
			if ai.Scope == "host" || ai.Scope == "link" {
				continue
			}
			addr, err := parseCleanIP(ai.Local)
			if err != nil {
				continue
			}
			if isNonPublicAddr(addr) {
				continue
			}
			if !seen[addr] {
				seen[addr] = true
				out = append(out, addr)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Compare(out[j]) < 0
	})
	return out
}

func isNonPublicAddr(addr netip.Addr) bool {
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		cgnatPrefix.Contains(addr) ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

func parseCleanIP(rawIP string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP address: %s", rawIP)
	}
	return addr.Unmap(), nil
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
	unlock := acquireNamedLock(runDir, firewallLockName)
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
	res, err := renderAndApply(apply)
	if err != nil {
		printErr(err.Error())
		os.Exit(1)
	}
	writeJSON(res)
}

func renderAndApply(apply bool) (map[string]any, error) {
	unlock := acquireNamedLock(runDir, firewallLockName)
	defer unlock()
	// A scheduled sync may have finished after the user disabled GuardLab.
	cfg, err := renderConfig(uciPath, apply)
	if err != nil {
		return nil, err
	}
	ifaces := resolveWanIfaces(cfg)
	if len(ifaces) == 0 {
		return nil, fmt.Errorf("no WAN interface detected; configure wan_ifaces manually")
	}
	cacheDir := filepath.Join(dataDir, "feeds")
	allowV4, allowV6 := parseUserList(cfg.Allowlist)
	blockV4, blockV6 := parseUserList(cfg.Blocklist)
	feedV4, feedV6 := feeds.LoadMergedFeeds(cacheDir, cfg.Feeds, cfg.CustomFeeds)
	var geoV4, geoV6 []netip.Prefix
	if cfg.GeoIPMode == "allow" || cfg.GeoIPMode == "block" {
		geoV4, geoV6 = feeds.LoadGeoIPForPolicy(cacheDir, cfg.GeoIPCountries, cfg.GeoIPMode)
	}

	var dyn4, dyn6, nginx4, nginx6 []nft.DynamicEntry
	if apply {
		dyn4, dyn6, nginx4, nginx6 = listFirewallDynamicEntries()
	}
	autoPorts := nonNilStrings(cfg.AutoExemptTCPPorts())

	plan, err := nft.RenderPlan(nft.RenderInput{
		Config:             cfg,
		WanIfaces:          ifaces,
		AllowV4:            allowV4,
		AllowV6:            allowV6,
		BlockV4:            blockV4,
		BlockV6:            blockV6,
		FeedV4:             feedV4,
		FeedV6:             feedV6,
		GeoV4:              geoV4,
		GeoV6:              geoV6,
		DynamicV4:          dyn4,
		DynamicV6:          dyn6,
		NginxBanV4:         nginx4,
		NginxBanV6:         nginx6,
		AutoExemptTCPPorts: autoPorts,
	}, nft.DefaultSetChunkSize)
	if err != nil {
		return nil, fmt.Errorf("render failed: %w", err)
	}

	rulesPath := filepath.Join(runDir, "rules.nft")
	if err := feeds.WriteAtomic(rulesPath, []byte(plan.CheckScript)); err != nil {
		return nil, fmt.Errorf("write rules.nft failed: %w", err)
	}

	if err := applyPlan(plan, apply, runNFT); err != nil {
		return nil, err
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
		_ = saveAutoExemptPorts(autoExemptSnapshotPath(), autoPorts)
	}

	return map[string]any{
		"ok":                true,
		"applied":           apply,
		"rules_path":        rulesPath,
		"wan_ifaces":        ifaces,
		"allow_count":       len(allowV4) + len(allowV6),
		"block_count":       len(blockV4) + len(blockV6),
		"feed_v4":           len(feedV4),
		"feed_v6":           len(feedV6),
		"geo_v4":            len(geoV4),
		"geo_v6":            len(geoV6),
		"auto_exempt_ports": autoPorts,
	}, nil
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
	unlock := acquireNamedLock(runDir, firewallLockName)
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

type statusInput struct {
	Config       config.Config
	Active       bool
	Counters     map[string]counterStat
	WanIfaces    []string
	AllowV4      int
	AllowV6      int
	BlockV4      int
	BlockV6      int
	FeedV4       int
	FeedV6       int
	GeoV4        int
	GeoV6        int
	DynamicCount int
	LastSync     map[string]any
	NginxRunning bool
	LuciEntry    *config.LuciEntryConfig
	LastError    *nginxgen.LastError
	WatchStats   watch.Stats
}

func countSites(sites []config.SiteConfig) (enabled, total int) {
	total = len(sites)
	for _, s := range sites {
		if s.Enabled {
			enabled++
		}
	}
	return enabled, total
}

func luciEntryToMap(e config.LuciEntryConfig) map[string]any {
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

func buildLinkageMap(cfg config.Config, wStats watch.Stats) map[string]any {
	wanIPs := wStats.WanIPs
	if wanIPs == nil {
		wanIPs = []string{}
	}
	monitorOnly := wStats.MonitorOnly
	if !wStats.Running {
		monitorOnly = !cfg.Enabled
	}
	return map[string]any{
		"enabled":       cfg.Linkage.Enabled,
		"running":       wStats.Running,
		"monitor_only":  monitorOnly,
		"received":      wStats.Received,
		"dropped_parse": wStats.DroppedParse,
		"exempted":      wStats.Exempted,
		"triggered":     wStats.Triggered,
		"monitor_bans":  wStats.MonitorBans,
		"tracked_ips":   wStats.TrackedIPs,
		"wan_ips":       wanIPs,
	}
}

func buildStatusResponse(in statusInput) map[string]any {
	sumPkts := func(names ...string) int64 {
		var t int64
		for _, n := range names {
			t += in.Counters[n].Packets
		}
		return t
	}
	sumBytes := func(names ...string) int64 {
		var t int64
		for _, n := range names {
			t += in.Counters[n].Bytes
		}
		return t
	}
	autoPorts := nonNilStrings(in.Config.AutoExemptTCPPorts())
	enabledSites, totalSites := countSites(in.Config.Sites)
	var luciMap map[string]any
	if in.LuciEntry != nil {
		luciMap = luciEntryToMap(*in.LuciEntry)
	}
	return map[string]any{
		"ok":                true,
		"version":           appVersion,
		"enabled":           in.Config.Enabled,
		"active":            in.Active,
		"wan_ifaces":        in.WanIfaces,
		"geoip_mode":        in.Config.GeoIPMode,
		"antiscan":          in.Config.AntiScanEnabled,
		"allow_v4":          in.AllowV4,
		"allow_v6":          in.AllowV6,
		"block_v4":          in.BlockV4,
		"block_v6":          in.BlockV6,
		"feed_v4":           in.FeedV4,
		"feed_v6":           in.FeedV6,
		"geo_v4":            in.GeoV4,
		"geo_v6":            in.GeoV6,
		"dynamic_count":     in.DynamicCount,
		"auto_exempt_ports": autoPorts,
		"nginx_last_error":  in.LastError,
		"nginx": map[string]any{
			"running":           in.NginxRunning,
			"enabled_sites":     enabledSites,
			"total_sites":       totalSites,
			"luci_entry":        luciMap,
			"auto_exempt_ports": autoPorts,
			"last_error":        in.LastError,
		},
		"linkage": buildLinkageMap(in.Config, in.WatchStats),
		"stats": map[string]any{
			"allow_packets":   sumPkts("cnt_allow_v4", "cnt_allow_v6"),
			"block_packets":   sumPkts("cnt_block_v4", "cnt_block_v6"),
			"dynamic_packets": sumPkts("cnt_dynamic_v4", "cnt_dynamic_v6"),
			"nginx_packets":   sumPkts("cnt_nginx_v4", "cnt_nginx_v6"),
			"feed_packets":    sumPkts("cnt_feed_v4", "cnt_feed_v6"),
			"geo_packets":     sumPkts("cnt_geo_v4", "cnt_geo_v6"),
			"scan_packets":    sumPkts("cnt_scan_v4", "cnt_scan_v6"),
			"total_dropped_packets": sumPkts(
				"cnt_block_v4", "cnt_block_v6",
				"cnt_dynamic_v4", "cnt_dynamic_v6",
				"cnt_nginx_v4", "cnt_nginx_v6",
				"cnt_feed_v4", "cnt_feed_v6",
				"cnt_geo_v4", "cnt_geo_v6",
				"cnt_scan_v4", "cnt_scan_v6",
			),
			"total_dropped_bytes": sumBytes(
				"cnt_block_v4", "cnt_block_v6",
				"cnt_dynamic_v4", "cnt_dynamic_v6",
				"cnt_nginx_v4", "cnt_nginx_v6",
				"cnt_feed_v4", "cnt_feed_v6",
				"cnt_geo_v4", "cnt_geo_v6",
				"cnt_scan_v4", "cnt_scan_v6",
			),
		},
		"last_sync": in.LastSync,
	}
}

func cmdStatus() {
	cfg := mustLoadConfig()
	active, counters := readCounters()
	ifaces := resolveWanIfaces(cfg)
	cacheDir := filepath.Join(dataDir, "feeds")
	allowV4, allowV6 := parseUserList(cfg.Allowlist)
	blockV4, blockV6 := parseUserList(cfg.Blocklist)
	mergedDyn := collectMergedDynamicEntries()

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

	var luciPtr *config.LuciEntryConfig
	if luci, err := config.LoadNginxFile(nginxUCIPath); err == nil {
		luciPtr = &luci
	}

	writeJSON(buildStatusResponse(statusInput{
		Config:       cfg,
		Active:       active,
		Counters:     counters,
		WanIfaces:    ifaces,
		AllowV4:      len(allowV4),
		AllowV6:      len(allowV6),
		BlockV4:      len(blockV4),
		BlockV6:      len(blockV6),
		FeedV4:       feedV4Count,
		FeedV6:       feedV6Count,
		GeoV4:        geoV4Count,
		GeoV6:        geoV6Count,
		DynamicCount: len(mergedDyn),
		LastSync:     lastSync,
		NginxRunning: isNginxRunning(),
		LuciEntry:    luciPtr,
		LastError:    nginxgen.ReadLastError(nginxErrorPath()),
		WatchStats:   fetchWatchStats(),
	}))
}

func listSetEntries(setName, family string) []nft.DynamicEntry {
	var out []nft.DynamicEntry
	raw, err := exec.Command("nft", "-j", "list", "set", "inet", "guardlab", setName).Output()
	if err != nil {
		return out
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return out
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
					Family:     family,
					ExpiresSec: exp,
				})
				continue
			}
			var plain string
			if json.Unmarshal(el, &plain) == nil && plain != "" {
				out = append(out, nft.DynamicEntry{
					IP:     plain,
					Family: family,
				})
			}
		}
	}
	return out
}

func listFirewallDynamicEntries() (scanV4, scanV6, nginxV4, nginxV6 []nft.DynamicEntry) {
	return listSetEntries("dynamic_v4", "ipv4"),
		listSetEntries("dynamic_v6", "ipv6"),
		listSetEntries("nginx_ban_v4", "ipv4"),
		listSetEntries("nginx_ban_v6", "ipv6")
}

func mergeDynamicEntries(scanEntries, nginxEntries []nft.DynamicEntry, manualMeta map[string]banmeta.Entry, watchBans []watch.BanRecord) []nft.DynamicEntry {
	watchByIP := make(map[string]watch.BanRecord, len(watchBans))
	for _, wb := range watchBans {
		if wb.MonitorOnly {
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

	merged := make(map[string]nft.DynamicEntry, len(scanEntries)+len(nginxEntries))

	// Process nginx_ban_* first so higher-priority bans take precedence on overlap.
	for _, e := range nginxEntries {
		addr, err := parseCleanIP(e.IP)
		if err != nil {
			continue
		}
		key := addr.String()
		e.IP = key
		if addr.Is6() {
			e.Family = "ipv6"
		} else {
			e.Family = "ipv4"
		}
		if me, ok := manualByIP[key]; ok {
			src := me.Source
			if src == "" {
				src = "manual"
			}
			e.Source = src
			e.Reason = me.Reason
		} else if wb, ok := watchByIP[key]; ok {
			e.Source = "nginx"
			e.Reason = wb.Reason
			e.Site = wb.Host
			e.Port = wb.Port
		} else {
			e.Source = "nginx"
		}
		if prev, exists := merged[key]; exists {
			if prev.ExpiresSec > e.ExpiresSec {
				e.ExpiresSec = prev.ExpiresSec
			}
		}
		merged[key] = e
	}

	for _, e := range scanEntries {
		addr, err := parseCleanIP(e.IP)
		if err != nil {
			continue
		}
		key := addr.String()
		if prev, exists := merged[key]; exists {
			if e.ExpiresSec > prev.ExpiresSec {
				prev.ExpiresSec = e.ExpiresSec
				merged[key] = prev
			}
			continue
		}
		e.IP = key
		if addr.Is6() {
			e.Family = "ipv6"
		} else {
			e.Family = "ipv4"
		}
		e.Source = "scan"
		merged[key] = e
	}

	out := make([]nft.DynamicEntry, 0, len(merged))
	for _, e := range merged {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExpiresSec != out[j].ExpiresSec {
			return out[i].ExpiresSec > out[j].ExpiresSec
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func collectMergedDynamicEntries() []nft.DynamicEntry {
	scan4, scan6, nginx4, nginx6 := listFirewallDynamicEntries()
	scanAll := append(scan4, scan6...)
	nginxAll := append(nginx4, nginx6...)
	manualMeta := banmeta.Load(manualBansPath(), time.Now().Unix())
	watchBans := fetchWatchBans()
	return mergeDynamicEntries(scanAll, nginxAll, manualMeta, watchBans)
}

func cmdDynamicList() {
	entries := collectMergedDynamicEntries()
	db := openGeoDB()
	for i := range entries {
		entries[i].Country = db.LookupLabel(entries[i].IP)
	}
	writeJSON(map[string]any{"ok": true, "entries": entries})
}

func banSourceSet(source string) string {
	return banSetForFamily(source, false)
}

func banSetForFamily(source string, isV6 bool) string {
	if source == "scan" {
		if isV6 {
			return "dynamic_v6"
		}
		return "dynamic_v4"
	}
	if isV6 {
		return "nginx_ban_v6"
	}
	return "nginx_ban_v4"
}

func unbanTargets(rawIP string) ([]string, error) {
	addr, err := parseCleanIP(rawIP)
	if err != nil {
		return nil, err
	}
	if addr.Is6() {
		return []string{"dynamic_v6", "nginx_ban_v6"}, nil
	}
	return []string{"dynamic_v4", "nginx_ban_v4"}, nil
}

func isNFTNotFoundError(msg string) bool {
	low := strings.ToLower(msg)
	return strings.Contains(low, "no such file or directory") ||
		strings.Contains(low, "does not exist") ||
		strings.Contains(low, "not found") ||
		strings.Contains(low, "no such element")
}

func unbanWithDeps(rawIP string, execDelete func(setName, ip string) error, hasTable func() bool, removeMeta func(ip string) error, notifyWatch func(ip string)) error {
	addr, err := parseCleanIP(rawIP)
	if err != nil {
		return err
	}
	normIP := addr.String()
	targets, err := unbanTargets(normIP)
	if err != nil {
		return err
	}
	checkedTable := false
	for _, setName := range targets {
		if delErr := execDelete(setName, normIP); delErr != nil {
			if !isNFTNotFoundError(delErr.Error()) {
				return fmt.Errorf("unban failed (%s): %w", setName, delErr)
			}
			if !checkedTable {
				if !hasTable() {
					return fmt.Errorf("unban failed: %w", delErr)
				}
				checkedTable = true
			}
		}
	}
	if removeMeta != nil {
		_ = removeMeta(normIP)
	}
	if notifyWatch != nil {
		notifyWatch(normIP)
	}
	return nil
}

func cmdUnban(rawIP string) {
	unlock := acquireNamedLock(runDir, firewallLockName)
	defer unlock()
	addr, err := parseCleanIP(rawIP)
	if err != nil {
		printErr(err.Error())
		os.Exit(1)
	}
	normIP := addr.String()
	err = unbanWithDeps(
		normIP,
		func(setName, ip string) error {
			out, delErr := exec.Command("nft", "delete", "element", "inet", "guardlab", setName, fmt.Sprintf("{ %s }", ip)).CombinedOutput()
			if delErr != nil {
				msg := strings.TrimSpace(string(out))
				if msg == "" {
					return delErr
				}
				return fmt.Errorf("%s", msg)
			}
			return nil
		},
		func() bool {
			active, _ := readCounters()
			return active
		},
		func(ip string) error {
			return banmeta.Remove(manualBansPath(), ip, time.Now().Unix())
		},
		func(ip string) {
			var resp struct {
				OK bool `json:"ok"`
			}
			_ = queryWatchIPC(watchSockPath(), map[string]any{"op": "unban", "ip": ip}, &resp)
		},
	)
	if err != nil {
		printErr(err.Error())
		os.Exit(1)
	}
	writeJSON(map[string]any{"ok": true, "ip": normIP})
}

func cmdBan(rawIP string, timeoutSec int, source string) {
	unlock := acquireNamedLock(runDir, firewallLockName)
	defer unlock()
	addr, err := parseCleanIP(rawIP)
	if err != nil {
		printErr(err.Error())
		os.Exit(1)
	}
	setName := banSetForFamily(source, addr.Is6())
	elem := fmt.Sprintf("{ %s timeout %ds }", addr.String(), timeoutSec)
	out, err := exec.Command("nft", "add", "element", "inet", "guardlab", setName, elem).CombinedOutput()
	if err != nil {
		printErr("ban failed: " + strings.TrimSpace(string(out)))
		os.Exit(1)
	}
	resp := map[string]any{
		"ok":      true,
		"ip":      addr.String(),
		"timeout": timeoutSec,
		"source":  source,
		"set":     setName,
	}
	if source == "manual" {
		now := time.Now().Unix()
		if metaErr := banmeta.Upsert(manualBansPath(), banmeta.Entry{
			IP:        addr.String(),
			Source:    "manual",
			Reason:    "manual",
			CreatedAt: now,
			ExpiresAt: now + int64(timeoutSec),
		}, now); metaErr != nil {
			resp["warning"] = "ban metadata write failed: " + metaErr.Error()
		}
	}
	writeJSON(resp)
}

func readAutoExemptPorts(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return []string{}
	}
	var ports []string
	if err := json.Unmarshal(b, &ports); err != nil {
		return []string{}
	}
	return normalizePorts(ports)
}

func saveAutoExemptPorts(path string, ports []string) error {
	norm := normalizePorts(ports)
	b, err := json.Marshal(norm)
	if err != nil {
		return err
	}
	return feeds.WriteAtomic(path, append(b, '\n'))
}

func normalizePorts(ports []string) []string {
	seen := make(map[string]bool, len(ports))
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		s := strings.TrimSpace(p)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func portsEqual(a, b []string) bool {
	na, nb := normalizePorts(a), normalizePorts(b)
	if len(na) != len(nb) {
		return false
	}
	for i := range na {
		if na[i] != nb[i] {
			return false
		}
	}
	return true
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func writeNginxLastError(path, stage, msg string) {
	if path == "" {
		return
	}
	if len(msg) > 4096 {
		msg = msg[:4096]
	}
	le := nginxgen.LastError{
		Time:    time.Now().UTC().Format(time.RFC3339),
		Stage:   stage,
		Message: msg,
	}
	b, err := json.Marshal(le)
	if err != nil {
		return
	}
	_ = feeds.WriteAtomic(path, append(b, '\n'))
}

func runNginxReload() error {
	out, err := exec.Command("/etc/init.d/nginx", "reload").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

func runNginxInitLan() error {
	out, err := exec.Command("nginx-util", "init_lan").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

func isNginxRunning() bool {
	return exec.Command("pidof", "nginx").Run() == nil
}

func cmdNginxRender() {
	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		printErr("read GuardLab config failed")
		os.Exit(1)
	}
	luci, err := config.LoadNginxFile(nginxUCIPath)
	if err != nil {
		printErr("read Nginx config failed: " + err.Error())
		os.Exit(1)
	}
	files, err := nginxgen.ValidateAndRender(cfg, luci, nginxSockPath(), nil)
	if err != nil {
		printErr(err.Error())
		os.Exit(1)
	}
	writeJSON(map[string]any{
		"ok":         true,
		"http_conf":  files.HTTPConf,
		"sites_conf": files.SitesConf,
	})
}

func cmdNginxApply(bootSafe bool) {
	unlock := acquireNamedLock(runDir, nginxLockName)
	released := false
	release := func() {
		if !released {
			released = true
			unlock()
		}
	}
	defer release()

	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		writeNginxLastError(nginxErrorPath(), "load", "read GuardLab config failed")
		if bootSafe {
			writeJSON(map[string]any{"ok": true, "boot_safe": true, "applied": false, "error": "read GuardLab config failed"})
			return
		}
		printErr("read GuardLab config failed")
		os.Exit(1)
	}
	luci, err := config.LoadNginxFile(nginxUCIPath)
	if err != nil {
		msg := "read Nginx config failed: " + err.Error()
		writeNginxLastError(nginxErrorPath(), "load", msg)
		if bootSafe {
			writeJSON(map[string]any{"ok": true, "boot_safe": true, "applied": false, "error": msg})
			return
		}
		printErr(msg)
		os.Exit(1)
	}

	prevPorts := readAutoExemptPorts(autoExemptSnapshotPath())
	newPorts := nonNilStrings(cfg.AutoExemptTCPPorts())

	applyErr := nginxgen.ApplySites(cfg, luci, nginxgen.ApplyOptions{
		ConfDir:   nginxConfDir,
		BackupDir: nginxBakDir(),
		ErrorPath: nginxErrorPath(),
		SockPath:  nginxSockPath(),
		BootSafe:  bootSafe,
		RunReload: runNginxReload,
	})
	lastErr := nginxgen.ReadLastError(nginxErrorPath())
	// Release nginx.lock before touching firewall guardlab.lock to prevent lock inversion/deadlock.
	release()

	if applyErr != nil {
		printErr(applyErr.Error())
		os.Exit(1)
	}
	if bootSafe && lastErr != nil {
		writeJSON(map[string]any{
			"ok":                true,
			"boot_safe":         true,
			"applied":           false,
			"auto_exempt_ports": newPorts,
			"last_error":        lastErr,
		})
		return
	}

	portsChanged := !portsEqual(prevPorts, newPorts)
	resp := map[string]any{
		"ok":                true,
		"applied":           true,
		"boot_safe":         bootSafe,
		"ports_changed":     portsChanged,
		"auto_exempt_ports": newPorts,
		"firewall_applied":  false,
	}
	if portsChanged && cfg.Enabled {
		if _, fwErr := renderAndApply(true); fwErr != nil {
			resp["firewall_error"] = fwErr.Error()
		} else {
			resp["firewall_applied"] = true
		}
	} else {
		_ = saveAutoExemptPorts(autoExemptSnapshotPath(), newPorts)
	}
	writeJSON(resp)
}

func cmdNginxStatus() {
	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		printErr("read GuardLab config failed")
		os.Exit(1)
	}
	var luciMap map[string]any
	var luciErr string
	if luci, err := config.LoadNginxFile(nginxUCIPath); err == nil {
		luciMap = luciEntryToMap(luci)
	} else {
		luciErr = err.Error()
	}
	enabledSites, totalSites := countSites(cfg.Sites)
	resp := map[string]any{
		"ok":                true,
		"running":           isNginxRunning(),
		"luci_entry":        luciMap,
		"enabled_sites":     enabledSites,
		"total_sites":       totalSites,
		"auto_exempt_ports": nonNilStrings(cfg.AutoExemptTCPPorts()),
		"last_error":        nginxgen.ReadLastError(nginxErrorPath()),
		"linkage":           buildLinkageMap(cfg, fetchWatchStats()),
	}
	if luciErr != "" {
		resp["luci_entry_error"] = luciErr
	}
	writeJSON(resp)
}

func cmdCerts() {
	list, err := certs.ScanDir(certDir)
	if err != nil {
		printErr("scan certificates failed: " + err.Error())
		os.Exit(1)
	}
	if list == nil {
		list = []certs.CertInfo{}
	}
	writeJSON(map[string]any{"ok": true, "certs": list})
}

func cmdLuciEntryGet() {
	luci, err := config.LoadNginxFile(nginxUCIPath)
	if err != nil {
		printErr("read Nginx config failed: " + err.Error())
		os.Exit(1)
	}
	resp := luciEntryToMap(luci)
	resp["ok"] = true
	writeJSON(resp)
}

func cmdLuciEntrySet() {
	unlock := acquireNamedLock(runDir, nginxLockName)
	defer unlock()
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxLuciPayloadBytes+1))
	if err != nil {
		printErr("read LuCI entry payload failed: " + err.Error())
		os.Exit(1)
	}
	if len(raw) > maxLuciPayloadBytes {
		printErr("LuCI entry payload too large")
		os.Exit(1)
	}
	var payload struct {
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
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		printErr("invalid LuCI entry JSON: " + err.Error())
		os.Exit(1)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		printErr("invalid trailing data in LuCI entry JSON")
		os.Exit(1)
	}
	entry := config.LuciEntryConfig{
		ListenIP:      strings.TrimSpace(payload.ListenIP),
		IPv6:          payload.IPv6,
		HTTPEnabled:   payload.HTTPEnabled,
		HTTPPort:      payload.HTTPPort,
		HTTPSEnabled:  payload.HTTPSEnabled,
		HTTPSPort:     payload.HTTPSPort,
		CertPath:      strings.TrimSpace(payload.CertPath),
		KeyPath:       strings.TrimSpace(payload.KeyPath),
		RedirectHTTPS: payload.RedirectHTTPS,
		LanOnly:       payload.LanOnly,
	}
	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		printErr("read GuardLab config failed")
		os.Exit(1)
	}
	if err := nginxgen.ApplyLuciEntry(entry, cfg.Sites, nginxgen.ApplyOptions{
		NginxUCIPath: nginxUCIPath,
		BackupDir:    nginxBakDir(),
		ErrorPath:    nginxErrorPath(),
		RunInitLan:   runNginxInitLan,
		RunReload:    runNginxReload,
	}); err != nil {
		printErr(err.Error())
		os.Exit(1)
	}
	resp := luciEntryToMap(entry)
	resp["ok"] = true
	resp["applied"] = true
	writeJSON(resp)
}

func cmdWatch() {
	cfg := mustLoadConfig()
	eng := watch.NewEngine(cfg, watch.Options{
		UCIPath:       uciPath,
		NginxSockPath: nginxSockPath(),
		WatchSockPath: watchSockPath(),
		LoadWanIPs:    detectWanPublicIPs,
		FirewallEnabled: func() bool {
			c, err := config.LoadFile(uciPath)
			return err == nil && c.Enabled
		},
		BanFunc: func(rawIP string, timeoutSec int) error {
			addr, err := parseCleanIP(rawIP)
			if err != nil {
				return err
			}
			if timeoutSec < 60 {
				timeoutSec = 60
			}
			if timeoutSec > 604800 {
				timeoutSec = 604800
			}
			setName := banSetForFamily("nginx", addr.Is6())
			elem := fmt.Sprintf("{ %s timeout %ds }", addr.String(), timeoutSec)
			out, err := exec.Command("nft", "add", "element", "inet", "guardlab", setName, elem).CombinedOutput()
			if err != nil {
				return fmt.Errorf("nft ban failed: %s", strings.TrimSpace(string(out)))
			}
			return nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stopCh, reloadCh, cleanup := setupWatchSignals()
	defer cleanup()

	errCh := make(chan error, 1)
	go func() {
		errCh <- eng.Run(ctx)
	}()

	for {
		select {
		case <-stopCh:
			cancel()
			if err := <-errCh; err != nil {
				fmt.Fprintf(os.Stderr, "guardlab-ctl watch: %v\n", err)
				os.Exit(1)
			}
			return
		case <-reloadCh:
			newCfg, err := config.LoadFile(uciPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "guardlab-ctl watch: reload config failed: %v\n", err)
				continue
			}
			eng.ReloadConfig(newCfg, detectWanPublicIPs())
		case err := <-errCh:
			if err != nil {
				fmt.Fprintf(os.Stderr, "guardlab-ctl watch: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}
}

func cmdWatchReload() {
	var resp struct {
		OK    bool        `json:"ok"`
		Error string      `json:"error"`
		Stats watch.Stats `json:"stats"`
	}
	if !queryWatchIPC(watchSockPath(), map[string]any{"op": "reload"}, &resp) {
		writeJSON(map[string]any{"ok": true, "notified": false})
		return
	}
	if !resp.OK {
		writeJSON(map[string]any{"ok": false, "notified": false, "error": resp.Error})
		os.Exit(1)
	}
	writeJSON(map[string]any{"ok": true, "notified": true, "stats": resp.Stats})
}

func queryWatchIPC(sockPath string, req any, resp any) bool {
	conn, err := net.DialTimeout("unix", sockPath, 800*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	b, err := json.Marshal(req)
	if err != nil {
		return false
	}
	b = append(b, '\n')
	if _, err := conn.Write(b); err != nil {
		return false
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	if !scanner.Scan() {
		return false
	}
	return json.Unmarshal(scanner.Bytes(), resp) == nil
}

func fetchWatchStats() watch.Stats {
	var resp struct {
		OK    bool        `json:"ok"`
		Stats watch.Stats `json:"stats"`
	}
	if !queryWatchIPC(watchSockPath(), map[string]any{"op": "stats"}, &resp) || !resp.OK {
		return watch.Stats{WanIPs: []string{}}
	}
	if resp.Stats.WanIPs == nil {
		resp.Stats.WanIPs = []string{}
	}
	return resp.Stats
}

func fetchWatchEvents(limit int) []watch.SecEvent {
	var resp struct {
		OK     bool             `json:"ok"`
		Events []watch.SecEvent `json:"events"`
	}
	if !queryWatchIPC(watchSockPath(), map[string]any{"op": "events", "limit": limit}, &resp) || !resp.OK || resp.Events == nil {
		return []watch.SecEvent{}
	}
	return resp.Events
}

func fetchWatchBans() []watch.BanRecord {
	var resp struct {
		OK   bool              `json:"ok"`
		Bans []watch.BanRecord `json:"bans"`
	}
	if !queryWatchIPC(watchSockPath(), map[string]any{"op": "bans"}, &resp) || !resp.OK || resp.Bans == nil {
		return []watch.BanRecord{}
	}
	return resp.Bans
}

var (
	reTag   = regexp.MustCompile(`guardlab:([a-z]+)`)
	reKV    = regexp.MustCompile(`\b(IN|SRC|DST|PROTO|SPT|DPT)=([^\s]+)`)
	reStamp = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+)?([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)`)
)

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

type firewallLogs struct {
	TotalEvents int
	UniqueIPs   int
	ByReason    []reasonRow
	ByCountry   []countryRow
	ByPort      []portRow
}

func normalizeLogSource(raw string) string {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case "firewall", "nginx", "linkage":
		return strings.TrimSpace(strings.ToLower(raw))
	default:
		return "all"
	}
}

func buildLogsResponse(fw firewallLogs, nginxEvents []watch.SecEvent, linkageBans []watch.BanRecord, limit int, source string) map[string]any {
	src := normalizeLogSource(source)
	includeFW := src == "all" || src == "firewall"
	includeNginx := src == "all" || src == "nginx"
	includeLink := src == "all" || src == "linkage"

	totalEvents, uniqueIPs := 0, 0
	byReason := []reasonRow{}
	byCountry := []countryRow{}
	byPort := []portRow{}
	if includeFW {
		totalEvents = fw.TotalEvents
		uniqueIPs = fw.UniqueIPs
		if fw.ByReason != nil {
			byReason = fw.ByReason
		}
		if fw.ByCountry != nil {
			byCountry = fw.ByCountry
		}
		if fw.ByPort != nil {
			byPort = fw.ByPort
		}
	}

	outEvents := []watch.SecEvent{}
	if includeNginx && len(nginxEvents) > 0 {
		if limit > 0 && len(nginxEvents) > limit {
			outEvents = nginxEvents[:limit]
		} else {
			outEvents = nginxEvents
		}
	}

	outBans := []watch.BanRecord{}
	if includeLink && len(linkageBans) > 0 {
		if limit > 0 && len(linkageBans) > limit {
			outBans = linkageBans[:limit]
		} else {
			outBans = linkageBans
		}
	}

	return map[string]any{
		"ok":           true,
		"source":       src,
		"total_events": totalEvents,
		"unique_ips":   uniqueIPs,
		"by_reason":    byReason,
		"by_country":   byCountry,
		"by_port":      byPort,
		"nginx_events": outEvents,
		"linkage_bans": outBans,
	}
}

func readFirewallLogs() firewallLogs {
	empty := firewallLogs{
		ByReason:  []reasonRow{},
		ByCountry: []countryRow{},
		ByPort:    []portRow{},
	}
	raw, err := exec.Command("logread", "-e", "guardlab:").Output()
	if err != nil {
		return empty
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

	return firewallLogs{
		TotalEvents: totalEvents,
		UniqueIPs:   len(allIPs),
		ByReason:    byReason,
		ByCountry:   byCountry,
		ByPort:      byPort,
	}
}

func cmdLogs(limit int, source string) {
	src := normalizeLogSource(source)
	var fw firewallLogs
	if src == "all" || src == "firewall" {
		fw = readFirewallLogs()
	}
	var events []watch.SecEvent
	if src == "all" || src == "nginx" {
		events = fetchWatchEvents(limit)
	}
	var bans []watch.BanRecord
	if src == "all" || src == "linkage" {
		bans = fetchWatchBans()
	}
	writeJSON(buildLogsResponse(fw, events, bans, limit, src))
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
