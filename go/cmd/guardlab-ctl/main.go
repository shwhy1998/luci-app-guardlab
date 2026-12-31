package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardlab/internal/apply"
	"guardlab/internal/certs"
	"guardlab/internal/cidr"
	"guardlab/internal/config"
	"guardlab/internal/entry"
	"guardlab/internal/geoip"
	"guardlab/internal/nft"
	"guardlab/internal/watch"
)

const (
	appVersion          = "2.0.6"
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
	cronPath     = envOr("GUARDLAB_CRON_PATH", "/etc/crontabs/root")

	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	ulaPrefix   = netip.MustParsePrefix("fc00::/7")
)

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func nginxSockPath() string      { return filepath.Join(runDir, "nginx.sock") }
func watchSockPath() string      { return filepath.Join(runDir, "watch.sock") }
func nginxBakDir() string        { return filepath.Join(runDir, "nginx-bak") }
func nginxErrorPath() string     { return filepath.Join(runDir, "nginx_last_error.json") }
func manualBansPath() string     { return filepath.Join(runDir, "manual_bans.json") }
func statePath() string          { return filepath.Join(runDir, "state.json") }
func entryPendingPath() string   { return filepath.Join(dataDir, "entry_pending.json") }
func entryResultPath() string    { return filepath.Join(runDir, "entry_tx_result.json") }
func entryProofPath() string     { return filepath.Join(runDir, "entry_proof.json") }
func entryLocationsPath() string { return filepath.Join(nginxConfDir, "guardlab-entry.locations") }
func cronFilePath() string       { return cronPath }

type counterStat struct {
	Packets int64 `json:"packets"`
	Bytes   int64 `json:"bytes"`
}

func main() {
	if len(os.Args) < 2 {
		printErrCode("INVALID_ARGS", "usage: guardlab-ctl <version|reconcile|sync|stop|status|feeds|sites|certs|bans|events|ban|unban|ban-permanent|entry-get|entry-apply|entry-proof|entry-confirm|entry-rollback|entry-watchdog|entry-recover|watch|watch-reload>")
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	switch cmd {
	case "version":
		writeJSON(map[string]any{"ok": true, "version": appVersion})
	case "reconcile":
		cmdReconcile(args)
	case "sync":
		cmdSync()
	case "stop":
		cmdStop()
	case "status":
		cmdStatus()
	case "feeds":
		cmdFeeds()
	case "sites":
		cmdSites()
	case "certs":
		cmdCerts()
	case "bans":
		cmdBans(args)
	case "events":
		cmdEvents(args)
	case "ban":
		cmdBan(args)
	case "unban":
		cmdUnban(args)
	case "ban-permanent":
		cmdBanPermanent(args)
	case "entry-get":
		cmdEntryGet()
	case "entry-apply":
		cmdEntryApply()
	case "entry-proof":
		cmdEntryProof()
	case "entry-confirm":
		cmdEntryConfirm()
	case "entry-rollback":
		cmdEntryRollback()
	case "entry-watchdog":
		cmdEntryWatchdog(args)
	case "entry-recover":
		cmdEntryRecover()
	case "watch":
		cmdWatch()
	case "watch-reload":
		cmdWatchReload()
	default:
		printErrCode("UNKNOWN_COMMAND", "unknown command: "+cmd)
		os.Exit(2)
	}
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

func printErrCode(code, msg string) {
	writeJSON(map[string]any{
		"ok":      false,
		"error":   code,
		"message": msg,
	})
}

func printStructuredErr(code, field, msg string) {
	out := map[string]any{
		"ok":      false,
		"error":   code,
		"message": msg,
	}
	if field != "" {
		out["field"] = field
	}
	writeJSON(out)
}

func tryLockFunc(dir, name string) func() (func(), error) {
	return func() (func(), error) {
		return acquireNamedLock(dir, name), nil
	}
}

func readConfigWithVersion(path string) (config.Config, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return config.Default(), "", err
	}
	sum := sha256.Sum256(raw)
	ver := hex.EncodeToString(sum[:])
	cfg, err := config.ParseUCI(bytes.NewReader(raw))
	if err != nil {
		return config.Default(), "", err
	}
	return cfg, ver, nil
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

	// Prefer OpenWrt's authoritative wan/wan6 l3_device via ubus (avoids grabbing IPTV VLANs).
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

	// Fallback: primary default route device for IPv4 / IPv6.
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

func resolveWanIfaces(cfg config.Config) []string {
	if len(cfg.WanIfaces) > 0 {
		return cfg.WanIfaces
	}
	return detectWanIfaces()
}

func detectWanPublicIPs() (ips []netip.Addr, verified bool) {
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
	ubusOKIfaces := make(map[string]bool)
	addIface := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && s != "lo" && !strings.HasPrefix(s, "tun") && !ubusOKIfaces[s] {
			ubusOKIfaces[s] = true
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

	if len(ifaces) == 0 {
		return nil, false
	}

	verifiedCount := 0
	for _, ifc := range ifaces {
		if raw, err := exec.Command("ip", "-j", "addr", "show", "dev", ifc).Output(); err == nil && json.Valid(raw) {
			add(parsePublicIPsFromJSON(raw))
			verifiedCount++
			continue
		}
		if raw, err := exec.Command("ip", "addr", "show", "dev", ifc).Output(); err == nil {
			add(parsePlainIPAddrShow(raw))
			verifiedCount++
			continue
		}
		if ubusOKIfaces[ifc] {
			verifiedCount++
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Compare(out[j]) < 0
	})
	return out, verifiedCount > 0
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
			if err != nil || isNonPublicAddr(addr) {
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
		ulaPrefix.Contains(addr) ||
		cgnatPrefix.Contains(addr) ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

func isProtectedAddr(addr netip.Addr, wanIPs []netip.Addr, allowPrefixes []netip.Prefix) (bool, string) {
	if !addr.IsValid() {
		return true, "invalid"
	}
	a := addr.WithZone("").Unmap()
	for _, p := range allowPrefixes {
		if p.Contains(a) {
			return true, "allowlist"
		}
	}
	if a.IsLoopback() {
		return true, "loopback"
	}
	if a.IsUnspecified() {
		return true, "unspecified"
	}
	if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return true, "link_local"
	}
	if a.IsMulticast() {
		return true, "multicast"
	}
	if ulaPrefix.Contains(a) {
		return true, "ula"
	}
	if a.IsPrivate() {
		return true, "private"
	}
	for _, w := range wanIPs {
		if w.IsValid() && w.WithZone("").Unmap() == a {
			return true, "wan_ip"
		}
	}
	return false, ""
}

func openGeoDB() (*geoip.DB, error) {
	return geoip.Open(filepath.Join(dataDir, "Country.mmdb"))
}

func isNginxRunning() bool {
	if len(listNginxWorkerPIDs()) > 0 {
		return true
	}
	return exec.Command("pidof", "nginx").Run() == nil
}

func listNginxWorkerPIDs() []int {
	var pids []int
	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(ent.Name())
			if err != nil || pid <= 0 {
				continue
			}
			raw, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
			if err != nil || len(raw) == 0 {
				continue
			}
			cmdline := string(bytes.ReplaceAll(raw, []byte{0}, []byte{' '}))
			if strings.Contains(cmdline, "nginx: worker process") {
				pids = append(pids, pid)
			}
		}
	}
	if len(pids) == 0 {
		if raw, err := exec.Command("pidof", "nginx").Output(); err == nil {
			for _, tok := range strings.Fields(string(raw)) {
				if pid, err := strconv.Atoi(tok); err == nil && pid > 0 {
					pids = append(pids, pid)
				}
			}
		}
	}
	sort.Ints(pids)
	return pids
}

func msgOrErr(msg string, err error) string {
	msg = strings.TrimSpace(msg)
	if msg != "" {
		return msg
	}
	return err.Error()
}

func isNFTNotFoundError(msg string) bool {
	low := strings.ToLower(msg)
	return strings.Contains(low, "no such file or directory") ||
		strings.Contains(low, "does not exist") ||
		strings.Contains(low, "not found") ||
		strings.Contains(low, "no such element")
}

func readCounters() (bool, map[string]counterStat, error) {
	cmd := exec.Command("nft", "-j", "list", "counters", "table", "inet", "guardlab")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = strings.TrimSpace(stdout.String())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && isNFTNotFoundError(errText) {
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("nft list counters failed: %s", msgOrErr(errText, err))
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
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		return false, nil, fmt.Errorf("parse nft counters JSON: %w", err)
	}
	out := make(map[string]counterStat)
	for _, item := range doc.Nftables {
		if item.Counter != nil {
			out[item.Counter.Name] = counterStat{
				Packets: item.Counter.Packets,
				Bytes:   item.Counter.Bytes,
			}
		}
	}
	return true, out, nil
}

func hasGuardlabTable() bool {
	active, _, err := readCounters()
	return err == nil && active
}

func readActiveStaticSets() (map[string]string, map[string]bool, error) {
	cmd := exec.Command("nft", "-t", "list", "table", "inet", "guardlab")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = strings.TrimSpace(stdout.String())
		}
		return nil, nil, fmt.Errorf("nft -t list table inet guardlab failed: %s", msgOrErr(errText, err))
	}
	active, existing := nft.ParseTerseActiveSets(stdout.String())
	return active, existing, nil
}

func listSetEntries(setName, family string) ([]nft.DynamicEntry, error) {
	cmd := exec.Command("nft", "-j", "list", "set", "inet", "guardlab", setName)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = strings.TrimSpace(stdout.String())
		}
		return nil, fmt.Errorf("nft list set %s failed: %s", setName, msgOrErr(errText, err))
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		return nil, fmt.Errorf("parse nft set %s JSON: %w", setName, err)
	}
	var out []nft.DynamicEntry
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
	return out, nil
}

func listFirewallDynamicEntries() (scanV4, scanV6, nginxV4, nginxV6 []nft.DynamicEntry, err error) {
	active, _, err := readCounters()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if !active {
		return nil, nil, nil, nil, nil
	}
	if scanV4, err = listSetEntries("dynamic_v4", "ipv4"); err != nil {
		return nil, nil, nil, nil, err
	}
	if scanV6, err = listSetEntries("dynamic_v6", "ipv6"); err != nil {
		return nil, nil, nil, nil, err
	}
	if nginxV4, err = listSetEntries("nginx_ban_v4", "ipv4"); err != nil {
		return nil, nil, nil, nil, err
	}
	if nginxV6, err = listSetEntries("nginx_ban_v6", "ipv6"); err != nil {
		return nil, nil, nil, nil, err
	}
	return scanV4, scanV6, nginxV4, nginxV6, nil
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

func fetchWatchStats() (watch.Stats, error) {
	var resp struct {
		OK    bool        `json:"ok"`
		Error string      `json:"error"`
		Stats watch.Stats `json:"stats"`
	}
	if !queryWatchIPC(watchSockPath(), map[string]any{"op": "stats"}, &resp) {
		return watch.Stats{WanIPs: []string{}}, fmt.Errorf("watch daemon unreachable")
	}
	if !resp.OK {
		msg := resp.Error
		if msg == "" {
			msg = "watch stats query failed"
		}
		return watch.Stats{WanIPs: []string{}}, errors.New(msg)
	}
	if resp.Stats.WanIPs == nil {
		resp.Stats.WanIPs = []string{}
	}
	return resp.Stats, nil
}

func fetchWatchEvents(limit int) ([]watch.SecEvent, error) {
	var resp struct {
		OK     bool             `json:"ok"`
		Error  string           `json:"error"`
		Events []watch.SecEvent `json:"events"`
	}
	if !queryWatchIPC(watchSockPath(), map[string]any{"op": "events", "limit": limit}, &resp) {
		return []watch.SecEvent{}, fmt.Errorf("watch daemon unreachable")
	}
	if !resp.OK {
		msg := resp.Error
		if msg == "" {
			msg = "watch events query failed"
		}
		return []watch.SecEvent{}, errors.New(msg)
	}
	if resp.Events == nil {
		return []watch.SecEvent{}, nil
	}
	return resp.Events, nil
}

func fetchWatchBans() ([]watch.BanRecord, error) {
	var resp struct {
		OK    bool              `json:"ok"`
		Error string            `json:"error"`
		Bans  []watch.BanRecord `json:"bans"`
	}
	if !queryWatchIPC(watchSockPath(), map[string]any{"op": "bans"}, &resp) {
		return []watch.BanRecord{}, fmt.Errorf("watch daemon unreachable")
	}
	if !resp.OK {
		msg := resp.Error
		if msg == "" {
			msg = "watch bans query failed"
		}
		return []watch.BanRecord{}, errors.New(msg)
	}
	if resp.Bans == nil {
		return []watch.BanRecord{}, nil
	}
	return resp.Bans, nil
}

func runNFT(check bool, script string) error {
	args := []string{"-f", "-"}
	if check {
		args = []string{"-c", "-f", "-"}
	}
	cmd := exec.Command("nft", args...)
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s", msgOrErr(string(out), err))
	}
	return nil
}

func runNginxTest() error {
	out, err := exec.Command("nginx", "-t", "-c", "/etc/nginx/uci.conf", "-g", "daemon off;").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", msgOrErr(string(out), err))
	}
	return nil
}

func runNginxReload() error {
	out, err := exec.Command("/etc/init.d/nginx", "reload").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", msgOrErr(string(out), err))
	}
	return nil
}

func runNginxInitLan() error {
	out, err := exec.Command("nginx-util", "init_lan").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", msgOrErr(string(out), err))
	}
	return nil
}

func buildEntryDeps() entry.Deps {
	var configuredPorts []int
	if cfg, err := config.LoadFile(uciPath); err == nil {
		for _, s := range cfg.Sites {
			if s.Enabled && s.ListenPort > 0 {
				configuredPorts = append(configuredPorts, s.ListenPort)
			}
		}
	}
	var appliedPorts []int
	if st, err := apply.LoadState(statePath()); err == nil {
		for _, s := range st.Nginx.AppliedSites {
			if s.State == apply.SiteStateApplied && s.ListenPort > 0 {
				appliedPorts = append(appliedPorts, s.ListenPort)
			}
		}
		for _, pStr := range st.Nginx.AppliedAutoExemptPorts {
			if p, err := strconv.Atoi(strings.TrimSpace(pStr)); err == nil && p > 0 {
				appliedPorts = append(appliedPorts, p)
			}
		}
	}
	return entry.Deps{
		NginxUCIPath:    nginxUCIPath,
		PendingPath:     entryPendingPath(),
		ResultPath:      entryResultPath(),
		ProofPath:       entryProofPath(),
		LocationsPath:   entryLocationsPath(),
		TimeoutSec:      entry.DefaultTimeoutSec,
		ConfiguredPorts: configuredPorts,
		AppliedPorts:    appliedPorts,
		ValidateCert: func(certPath, keyPath string) error {
			info, err := certs.ValidatePairUsable(certPath, keyPath)
			if err != nil {
				code := "INVALID_CERT"
				if info.Expired {
					code = "CERT_EXPIRED"
				} else if info.NotYetValid {
					code = "CERT_NOT_YET_VALID"
				}
				return &entry.EntryError{
					Code:    code,
					Field:   "cert_path",
					Message: err.Error(),
				}
			}
			return nil
		},
		Lock:       tryLockFunc(runDir, nginxLockName),
		RunInitLan: runNginxInitLan,
		RunTest:    runNginxTest,
		RunReload:  runNginxReload,
		VerifyListeners: func(e config.LuciEntryConfig) error {
			return retryUntil(3*time.Second, 100*time.Millisecond, func() error {
				return entry.VerifyProcListeners(e, "/proc/net/tcp", "/proc/net/tcp6")
			})
		},
		StartWatchdog: startEntryWatchdog,
	}
}

func startEntryWatchdog(txID string, deadlineUnix int64) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return fmt.Errorf("create run dir: %w", err)
	}
	readyPath := filepath.Join(runDir, fmt.Sprintf(".entry-watchdog-%s.ready", txID))
	_ = os.Remove(readyPath)
	defer func() { _ = os.Remove(readyPath) }()

	cmd := exec.Command(
		exe,
		"entry-watchdog",
		"--tx", txID,
		"--deadline", strconv.FormatInt(deadlineUnix, 10),
		"--ready-file", readyPath,
	)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	detachCmd(cmd)

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start watchdog: %w", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(readyPath); err == nil && strings.TrimSpace(string(b)) == txID {
			_ = cmd.Process.Release()
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	return fmt.Errorf("watchdog did not become ready within 3s")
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

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
