package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"guardlab/internal/banmeta"
	"guardlab/internal/config"
	"guardlab/internal/feeds"
	"guardlab/internal/nft"
	"guardlab/internal/nginxgen"
	"guardlab/internal/watch"
)

func TestReadConfigFailure(t *testing.T) {
	if mode := os.Getenv("GUARDLAB_TEST_BAD_UCI"); mode != "" {
		os.Args = []string{"guardlab-ctl", mode}
		main()
		return
	}
	for _, mode := range []string{"status", "sync"} {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestReadConfigFailure$")
		cmd.Env = append(os.Environ(), "GUARDLAB_TEST_BAD_UCI="+mode,
			"GUARDLAB_UCI_PATH="+filepath.Join(dir, "missing"),
			"GUARDLAB_RUN_DIR="+dir, "GUARDLAB_DATA_DIR="+dir)
		out, err := cmd.Output()
		var res map[string]any
		if err == nil || json.Unmarshal(out, &res) != nil || res["ok"] != false || res["error"] != "read GuardLab config failed" {
			t.Fatalf("%s should report failed config read, got %s (%v)", mode, out, err)
		}
	}
}

func TestSyncMMDBReport(t *testing.T) {
	// Minimal MMDB tree, separator and metadata for a usable old database.
	valid := append(make([]byte, 22), "\xab\xcd\xefMaxMind.com\xe3\x4anode_count\xc1\x01\x4brecord_size\xa1\x18\x4aip_version\xa1\x04"...)
	for _, tt := range []struct {
		name               string
		old                []byte
		failed, cached, ok bool
	}{
		{"success", valid, false, false, true},
		{"usable fallback", valid, true, true, true},
		{"missing", nil, true, false, false},
		{"broken", []byte("invalid"), true, false, false},
		{"invalid fresh cache", []byte("invalid"), false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.old != nil {
				if err := os.WriteFile(filepath.Join(dir, "Country.mmdb"), tt.old, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var failure error
			if tt.failed {
				failure = fmt.Errorf("https://private.invalid/?secret")
			}
			rep := finishSync(dir, feeds.SyncReport{OK: true, FeedV4Total: 17}, failure)
			if rep.OK != tt.ok || len(rep.Sources) != 1 || rep.FeedV4Total != 17 {
				t.Fatalf("unexpected report: %+v", rep)
			}
			src := rep.Sources[0]
			if src.ID != "mmdb" || src.Cached != tt.cached || src.OK != (tt.ok && !tt.cached) || src.OK != (src.Error == "") {
				t.Fatalf("unexpected MMDB result: %+v", src)
			}
			data, err := os.ReadFile(filepath.Join(dir, "last_sync.json"))
			var saved feeds.SyncReport
			if err != nil || strings.Contains(string(data), "secret") || json.Unmarshal(data, &saved) != nil ||
				saved.OK != rep.OK || len(saved.Sources) != 1 || saved.Sources[0] != src {
				t.Fatalf("persisted report mismatch: %v", err)
			}
		})
	}
}

func TestSyncReportWriteFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "last_sync.json"), 0700); err != nil {
		t.Fatal(err)
	}
	rep := finishSync(dir, feeds.SyncReport{OK: true}, nil)
	if rep.OK || len(rep.Sources) != 2 || rep.Sources[1].ID != "sync_report" || rep.Sources[1].Error == "" {
		t.Fatalf("missing write error: %+v", rep)
	}
}

func TestRenderConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guardlab")
	if _, err := renderConfig(path, true); err == nil {
		t.Fatal("apply accepted missing configuration")
	}
	for _, enabled := range []string{"1", "0"} {
		data := "config guardlab 'main'\n option enabled '" + enabled + "'\n"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := renderConfig(path, false); err != nil {
			t.Fatalf("preview failed: %v", err)
		}
		if _, err := renderConfig(path, true); (err == nil) != (enabled == "1") {
			t.Fatalf("apply with enabled=%s: %v", enabled, err)
		}
	}
}

func TestStopRules(t *testing.T) {
	if mode := os.Getenv("GUARDLAB_TEST_NFT_STOP"); mode != "" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil || string(b) != "table inet guardlab\ndelete table inet guardlab\n" {
			t.Fatalf("unexpected nft input %q: %v", b, err)
		}
		if mode == "fail" {
			fmt.Fprintln(os.Stderr, "simulated nft error")
			os.Exit(1)
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "applied_counts.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	stop := func(mode string) error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStopRules$")
		cmd.Env = append(os.Environ(), "GUARDLAB_TEST_NFT_STOP="+mode)
		return stopRules(dir, cmd)
	}
	if err := stop("fail"); err == nil || !strings.Contains(err.Error(), "simulated nft error") {
		t.Fatalf("expected nft error, got %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("failed stop lost counts: %v", err)
	}
	for range 2 {
		if err := stop("ok"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("expected removed counts: %v", err)
		}
	}
}

func TestApplyPlanOrderAndCleanup(t *testing.T) {
	plan := nft.ApplyPlan{
		CheckScript:   "CHECK",
		SetupScript:   "SETUP",
		ElementChunks: []string{"CHUNK1", "CHUNK2"},
		ChainsScript:  "CHAINS",
	}

	var calls []string
	err := applyPlan(plan, true, func(check bool, script string) error {
		prefix := "apply:"
		if check {
			prefix = "check:"
		}
		calls = append(calls, prefix+script)
		return nil
	})
	if err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	want := []string{"check:CHECK", "apply:SETUP", "apply:CHUNK1", "apply:CHUNK2", "apply:CHAINS"}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatalf("unexpected call order: got %v, want %v", calls, want)
	}

	// Failure in batch 2 must trigger cleanup delete table
	calls = nil
	err = applyPlan(plan, true, func(check bool, script string) error {
		calls = append(calls, script)
		if script == "CHUNK2" {
			return fmt.Errorf("oom")
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "batch 2/2") {
		t.Fatalf("expected batch 2 error, got %v", err)
	}
	if len(calls) == 0 || !strings.Contains(calls[len(calls)-1], "delete table inet guardlab") {
		t.Fatalf("expected cleanup delete on chunk failure, calls=%v", calls)
	}
}

func TestCmdBanUnbanAndDynamicList(t *testing.T) {
	if got := banSourceSet("manual"); got != "nginx_ban_v4" {
		t.Fatalf("banSourceSet(manual) = %q, want nginx_ban_v4", got)
	}
	if got := banSourceSet("nginx"); got != "nginx_ban_v4" {
		t.Fatalf("banSourceSet(nginx) = %q, want nginx_ban_v4", got)
	}
	if got := banSetForFamily("manual", true); got != "nginx_ban_v6" {
		t.Fatalf("banSetForFamily(manual, true) = %q, want nginx_ban_v6", got)
	}
	if got := banSetForFamily("nginx", true); got != "nginx_ban_v6" {
		t.Fatalf("banSetForFamily(nginx, true) = %q, want nginx_ban_v6", got)
	}
	if got := banSetForFamily("scan", false); got != "dynamic_v4" {
		t.Fatalf("banSetForFamily(scan, false) = %q, want dynamic_v4", got)
	}
	if got := banSetForFamily("scan", true); got != "dynamic_v6" {
		t.Fatalf("banSetForFamily(scan, true) = %q, want dynamic_v6", got)
	}

	v4Targets, err := unbanTargets("203.0.113.10")
	if err != nil || !reflect.DeepEqual(v4Targets, []string{"dynamic_v4", "nginx_ban_v4"}) {
		t.Fatalf("unbanTargets(v4) = %v, %v", v4Targets, err)
	}
	mappedTargets, err := unbanTargets("::ffff:203.0.113.10")
	if err != nil || !reflect.DeepEqual(mappedTargets, []string{"dynamic_v4", "nginx_ban_v4"}) {
		t.Fatalf("unbanTargets(v4-mapped) = %v, %v", mappedTargets, err)
	}
	v6Targets, err := unbanTargets("2001:db8::1")
	if err != nil || !reflect.DeepEqual(v6Targets, []string{"dynamic_v6", "nginx_ban_v6"}) {
		t.Fatalf("unbanTargets(v6) = %v, %v", v6Targets, err)
	}
	if _, err := unbanTargets("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid unban IP")
	}

	scanEntries := []nft.DynamicEntry{
		{IP: "198.51.100.1", Family: "ipv4", ExpiresSec: 1200},
		{IP: "203.0.113.9", Family: "ipv4", ExpiresSec: 900},
	}
	nginxEntries := []nft.DynamicEntry{
		{IP: "203.0.113.5", Family: "ipv4", ExpiresSec: 3000},
		{IP: "::ffff:203.0.113.9", Family: "ipv4", ExpiresSec: 2500},
		{IP: "2001:db8::42", Family: "ipv6", ExpiresSec: 1800},
	}
	manualMeta := map[string]banmeta.Entry{
		"203.0.113.5": {
			IP:        "203.0.113.5",
			Source:    "manual",
			Reason:    "manual",
			CreatedAt: 1000,
			ExpiresAt: 4000,
		},
	}
	watchBans := []watch.BanRecord{
		{
			IP:          "203.0.113.9",
			Host:        "nas.example.com",
			Port:        8443,
			Reason:      "probe:/.env",
			ExpiresAt:   3500,
			MonitorOnly: false,
		},
		{
			IP:          "203.0.113.9",
			Host:        "ignored.example.com",
			Port:        9443,
			Reason:      "burst:403",
			ExpiresAt:   3000,
			MonitorOnly: true,
		},
		{
			IP:          "203.0.113.5",
			Host:        "old.example.com",
			Port:        8443,
			Reason:      "burst:429",
			ExpiresAt:   2000,
			MonitorOnly: false,
		},
	}

	merged := mergeDynamicEntries(scanEntries, nginxEntries, manualMeta, watchBans)
	byIP := map[string]nft.DynamicEntry{}
	for _, e := range merged {
		if _, dup := byIP[e.IP]; dup {
			t.Fatalf("duplicate IP in merged dynamic list: %s", e.IP)
		}
		byIP[e.IP] = e
	}
	if len(byIP) != 4 {
		t.Fatalf("got %d merged entries, want 4: %+v", len(byIP), merged)
	}
	if e := byIP["198.51.100.1"]; e.Source != "scan" || e.ExpiresSec != 1200 {
		t.Fatalf("unexpected scan entry: %+v", e)
	}
	if e := byIP["203.0.113.5"]; e.Source != "manual" || e.Reason != "manual" || e.ExpiresSec != 3000 {
		t.Fatalf("unexpected manual entry: %+v", e)
	}
	if e := byIP["203.0.113.9"]; e.Source != "nginx" || e.Reason != "probe:/.env" || e.Site != "nas.example.com" || e.Port != 8443 || e.ExpiresSec != 2500 {
		t.Fatalf("unexpected watch entry: %+v", e)
	}
	if e := byIP["2001:db8::42"]; e.Source != "nginx" || e.Family != "ipv6" {
		t.Fatalf("unexpected fallback nginx entry: %+v", e)
	}

	// Test unbanWithDeps: one set not found while table exists succeeds and cleans metadata + watch.
	var deleted []string
	var metaRemoved, watchNotified string
	err = unbanWithDeps("203.0.113.9",
		func(setName, ip string) error {
			deleted = append(deleted, setName+":"+ip)
			if setName == "dynamic_v4" {
				return fmt.Errorf("Error: Could not process rule: No such file or directory")
			}
			return nil
		},
		func() bool { return true },
		func(ip string) error { metaRemoved = ip; return nil },
		func(ip string) { watchNotified = ip },
	)
	if err != nil {
		t.Fatalf("unbanWithDeps partial not-found failed: %v", err)
	}
	wantDel := []string{"dynamic_v4:203.0.113.9", "nginx_ban_v4:203.0.113.9"}
	if !reflect.DeepEqual(deleted, wantDel) {
		t.Fatalf("deleted = %v, want %v", deleted, wantDel)
	}
	if metaRemoved != "203.0.113.9" || watchNotified != "203.0.113.9" {
		t.Fatalf("cleanup mismatch: meta=%q watch=%q", metaRemoved, watchNotified)
	}

	// Test unbanWithDeps: table missing returns error and skips cleanup.
	metaRemoved, watchNotified = "", ""
	err = unbanWithDeps("203.0.113.9",
		func(setName, ip string) error {
			return fmt.Errorf("Error: Could not process rule: No such file or directory")
		},
		func() bool { return false },
		func(ip string) error { metaRemoved = ip; return nil },
		func(ip string) { watchNotified = ip },
	)
	if err == nil {
		t.Fatal("expected error when table does not exist")
	}
	if metaRemoved != "" || watchNotified != "" {
		t.Fatalf("should not clean metadata/watch on missing table: meta=%q watch=%q", metaRemoved, watchNotified)
	}
}

func TestLogsSourceFilter(t *testing.T) {
	fw := firewallLogs{
		TotalEvents: 5,
		UniqueIPs:   2,
		ByReason:    []reasonRow{{Reason: "scan", Count: 5, UniqueIPs: 2, LastTime: "12-29 12:00:00"}},
		ByCountry:   []countryRow{{Country: "US", Count: 5, UniqueIPs: 2, LastTime: "12-29 12:00:00"}},
		ByPort:      []portRow{{Proto: "TCP", Port: "22", Count: 5, UniqueIPs: 2, LastTime: "12-29 12:00:00"}},
	}
	events := []watch.SecEvent{
		{IP: "203.0.113.1", Status: 444, URI: "/.env", Probe: 1},
		{IP: "203.0.113.2", Status: 429, URI: "/api", Limit: "REJECTED"},
	}
	bans := []watch.BanRecord{
		{IP: "203.0.113.1", Host: "nas.example.com", Port: 8443, Reason: "probe:/.env"},
		{IP: "203.0.113.2", Host: "nas.example.com", Port: 8443, Reason: "burst:429"},
	}

	assertSliceLen := func(t *testing.T, resp map[string]any, key string, want int) {
		t.Helper()
		b, err := json.Marshal(resp[key])
		if err != nil {
			t.Fatalf("marshal %s: %v", key, err)
		}
		if string(b) == "null" {
			t.Fatalf("%s must not serialize as null", key)
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(b, &arr); err != nil {
			t.Fatalf("unmarshal %s: %v (%s)", key, err, b)
		}
		if len(arr) != want {
			t.Fatalf("%s len = %d, want %d", key, len(arr), want)
		}
	}

	all := buildLogsResponse(fw, events, bans, 10, "all")
	if all["total_events"] != 5 || all["unique_ips"] != 2 {
		t.Fatalf("all unexpected firewall counts: %+v", all)
	}
	assertSliceLen(t, all, "by_reason", 1)
	assertSliceLen(t, all, "by_country", 1)
	assertSliceLen(t, all, "by_port", 1)
	assertSliceLen(t, all, "nginx_events", 2)
	assertSliceLen(t, all, "linkage_bans", 2)

	onlyFW := buildLogsResponse(fw, events, bans, 10, "firewall")
	if onlyFW["total_events"] != 5 {
		t.Fatalf("firewall source lost total_events: %+v", onlyFW)
	}
	assertSliceLen(t, onlyFW, "by_reason", 1)
	assertSliceLen(t, onlyFW, "nginx_events", 0)
	assertSliceLen(t, onlyFW, "linkage_bans", 0)

	onlyNginx := buildLogsResponse(fw, events, bans, 1, "nginx")
	if onlyNginx["total_events"] != 0 || onlyNginx["unique_ips"] != 0 {
		t.Fatalf("nginx source should zero firewall counts: %+v", onlyNginx)
	}
	assertSliceLen(t, onlyNginx, "by_reason", 0)
	assertSliceLen(t, onlyNginx, "by_country", 0)
	assertSliceLen(t, onlyNginx, "by_port", 0)
	assertSliceLen(t, onlyNginx, "nginx_events", 1)
	assertSliceLen(t, onlyNginx, "linkage_bans", 0)

	onlyLink := buildLogsResponse(fw, events, bans, 1, "linkage")
	if onlyLink["total_events"] != 0 || onlyLink["unique_ips"] != 0 {
		t.Fatalf("linkage source should zero firewall counts: %+v", onlyLink)
	}
	assertSliceLen(t, onlyLink, "by_reason", 0)
	assertSliceLen(t, onlyLink, "nginx_events", 0)
	assertSliceLen(t, onlyLink, "linkage_bans", 1)
}

func TestStatusIncludesV2Fields(t *testing.T) {
	if appVersion != "2.0.0" {
		t.Fatalf("appVersion = %q, want 2.0.0", appVersion)
	}
	cfg := config.Default()
	cfg.Enabled = true
	cfg.AutoExemptNginx = true
	cfg.Sites = []config.SiteConfig{
		{ID: "s1", Enabled: true, ListenPort: 8443, AccessScope: "public"},
		{ID: "s2", Enabled: true, ListenPort: 9443, AccessScope: "lan_only"},
	}
	counters := map[string]counterStat{
		"cnt_allow_v4":   {Packets: 10, Bytes: 1000},
		"cnt_block_v4":   {Packets: 2, Bytes: 200},
		"cnt_dynamic_v4": {Packets: 3, Bytes: 300},
		"cnt_nginx_v4":   {Packets: 4, Bytes: 400},
		"cnt_nginx_v6":   {Packets: 5, Bytes: 500},
		"cnt_feed_v4":    {Packets: 6, Bytes: 600},
		"cnt_geo_v4":     {Packets: 7, Bytes: 700},
		"cnt_scan_v4":    {Packets: 8, Bytes: 800},
	}
	lastErr := &nginxgen.LastError{Time: "2026-12-29T12:00:00Z", Stage: "test", Message: "bad syntax"}
	luci := &config.LuciEntryConfig{ListenIP: "192.168.18.1", HTTPEnabled: true, HTTPPort: 80, LanOnly: true}
	wStats := watch.Stats{Running: true, MonitorOnly: false, Received: 12, Triggered: 3, WanIPs: []string{"203.0.113.1"}}

	resp := buildStatusResponse(statusInput{
		Config:       cfg,
		Active:       true,
		Counters:     counters,
		WanIfaces:    []string{"pppoe-wan"},
		AllowV4:      1,
		AllowV6:      2,
		BlockV4:      3,
		BlockV6:      4,
		FeedV4:       50,
		FeedV6:       10,
		GeoV4:        20,
		GeoV6:        5,
		DynamicCount: 7,
		LastSync:     map[string]any{"ok": true},
		NginxRunning: true,
		LuciEntry:    luci,
		LastError:    lastErr,
		WatchStats:   wStats,
	})

	for _, key := range []string{
		"ok", "version", "enabled", "active", "wan_ifaces", "geoip_mode", "antiscan",
		"allow_v4", "allow_v6", "block_v4", "block_v6", "feed_v4", "feed_v6", "geo_v4", "geo_v6",
		"dynamic_count", "stats", "last_sync",
		"nginx", "linkage", "auto_exempt_ports", "nginx_last_error",
	} {
		if _, ok := resp[key]; !ok {
			t.Fatalf("status missing key %q", key)
		}
	}
	if resp["version"] != "2.0.0" {
		t.Fatalf("version = %v, want 2.0.0", resp["version"])
	}
	ports, ok := resp["auto_exempt_ports"].([]string)
	if !ok || !reflect.DeepEqual(ports, []string{"8443"}) {
		t.Fatalf("auto_exempt_ports = %#v, want [8443]", resp["auto_exempt_ports"])
	}
	stats := resp["stats"].(map[string]any)
	if stats["nginx_packets"] != int64(9) {
		t.Fatalf("stats.nginx_packets = %v, want 9", stats["nginx_packets"])
	}
	if stats["total_dropped_packets"] != int64(35) {
		t.Fatalf("stats.total_dropped_packets = %v, want 35", stats["total_dropped_packets"])
	}
	if stats["total_dropped_bytes"] != int64(3500) {
		t.Fatalf("stats.total_dropped_bytes = %v, want 3500", stats["total_dropped_bytes"])
	}
	if resp["nginx_last_error"] != lastErr {
		t.Fatalf("nginx_last_error mismatch: %#v", resp["nginx_last_error"])
	}
	nginxInfo := resp["nginx"].(map[string]any)
	if nginxInfo["running"] != true || nginxInfo["enabled_sites"] != 2 || nginxInfo["total_sites"] != 2 {
		t.Fatalf("unexpected nginx info: %+v", nginxInfo)
	}
	linkageInfo := resp["linkage"].(map[string]any)
	if linkageInfo["enabled"] != true || linkageInfo["running"] != true || linkageInfo["triggered"] != int64(3) {
		t.Fatalf("unexpected linkage info: %+v", linkageInfo)
	}
}

func TestParsePublicIPsFromJSON(t *testing.T) {
	raw := []byte(`[
		{
			"ifname": "pppoe-wan",
			"addr_info": [
				{"family": "inet", "local": "127.0.0.1", "scope": "host"},
				{"family": "inet", "local": "10.0.0.2", "scope": "global"},
				{"family": "inet", "local": "192.168.18.1", "scope": "global"},
				{"family": "inet", "local": "169.254.1.2", "scope": "link"},
				{"family": "inet", "local": "203.0.113.5", "scope": "global"},
				{"family": "inet", "local": "203.0.113.5", "scope": "global"},
				{"family": "inet6", "local": "::1", "scope": "host"},
				{"family": "inet6", "local": "fe80::1", "scope": "link"},
				{"family": "inet6", "local": "fd00::1", "scope": "global"},
				{"family": "inet6", "local": "::ffff:192.168.18.9", "scope": "global"},
				{"family": "inet6", "local": "::ffff:203.0.113.9", "scope": "global"},
				{"family": "inet6", "local": "2001:db8::10", "scope": "global"}
			]
		}
	]`)
	got := parsePublicIPsFromJSON(raw)
	var strs []string
	for _, a := range got {
		strs = append(strs, a.String())
	}
	want := []string{"203.0.113.5", "203.0.113.9", "2001:db8::10"}
	if !reflect.DeepEqual(strs, want) {
		t.Fatalf("parsePublicIPsFromJSON = %v, want %v", strs, want)
	}
}

func TestAutoExemptSnapshotAndPortsEqual(t *testing.T) {
	p := filepath.Join(t.TempDir(), "auto_exempt_ports.json")
	if got := readAutoExemptPorts(p); len(got) != 0 {
		t.Fatalf("missing snapshot should be empty, got %v", got)
	}
	if err := saveAutoExemptPorts(p, []string{"9443", "8443", "8443"}); err != nil {
		t.Fatal(err)
	}
	got := readAutoExemptPorts(p)
	if !portsEqual(got, []string{"8443", "9443"}) {
		t.Fatalf("round-trip mismatch: %v", got)
	}
	if portsEqual(got, []string{"8443"}) {
		t.Fatal("expected different port slices to compare unequal")
	}
}

func TestParseUbusInterfacePublicIPs(t *testing.T) {
	raw := []byte(`{
		"up": true,
		"l3_device": "pppoe-wan",
		"ipv4-address": [
			{"address": "127.0.0.1", "mask": 8},
			{"address": "10.0.0.2", "mask": 24},
			{"address": "192.168.18.1", "mask": 24},
			{"address": "100.64.1.2", "mask": 32},
			{"address": "169.254.1.2", "mask": 16},
			{"address": "203.0.113.5", "mask": 32},
			{"address": "203.0.113.5", "mask": 32}
		],
		"ipv6-address": [
			{"address": "::1", "mask": 128},
			{"address": "fe80::1", "mask": 64},
			{"address": "fd00::1", "mask": 64},
			{"address": "::ffff:192.168.18.9", "mask": 128},
			{"address": "::ffff:100.64.1.9", "mask": 128},
			{"address": "::ffff:203.0.113.9", "mask": 128},
			{"address": "2001:db8::10", "mask": 128}
		]
	}`)
	got := parseUbusInterfacePublicIPs(raw)
	var strs []string
	for _, a := range got {
		strs = append(strs, a.String())
	}
	want := []string{"203.0.113.5", "203.0.113.9", "2001:db8::10"}
	if !reflect.DeepEqual(strs, want) {
		t.Fatalf("parseUbusInterfacePublicIPs = %v, want %v", strs, want)
	}

	if got := parseUbusInterfacePublicIPs([]byte(`{"up": false, "ipv4-address": [{"address": "203.0.113.5"}]}`)); len(got) != 0 {
		t.Fatalf("down interface should return empty, got %v", got)
	}
	if got := parseUbusInterfacePublicIPs([]byte(`{invalid`)); len(got) != 0 {
		t.Fatalf("invalid json should return empty, got %v", got)
	}
}

func TestParsePlainIPAddrShow(t *testing.T) {
	raw := []byte(`5: pppoe-wan: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1492 qdisc fq_codel state UNKNOWN qlen 3
    link/ppp
    inet 203.0.113.5 peer 10.0.0.1/32 scope global pppoe-wan
       valid_lft forever preferred_lft forever
    inet 203.0.113.5/32 scope global pppoe-wan
    inet 100.64.1.2/32 scope global pppoe-wan
    inet 192.168.18.1/24 scope global br-lan
    inet 127.0.0.1/8 scope host lo
    inet 169.254.1.2/16 scope link eth0
    inet6 2001:db8::10/128 scope global dynamic noprefixroute
       valid_lft 86399sec preferred_lft 14399sec
    inet6 fd00::1/64 scope global
    inet6 fe80::1/64 scope link
    inet6 ::1/128 scope host
    inet6 ::ffff:192.168.18.9/128 scope global
    inet6 ::ffff:203.0.113.9/128 scope global
`)
	got := parsePlainIPAddrShow(raw)
	var strs []string
	for _, a := range got {
		strs = append(strs, a.String())
	}
	want := []string{"203.0.113.5", "203.0.113.9", "2001:db8::10"}
	if !reflect.DeepEqual(strs, want) {
		t.Fatalf("parsePlainIPAddrShow = %v, want %v", strs, want)
	}
	if got := parsePlainIPAddrShow(nil); len(got) != 0 {
		t.Fatalf("empty input should return empty, got %v", got)
	}
}
