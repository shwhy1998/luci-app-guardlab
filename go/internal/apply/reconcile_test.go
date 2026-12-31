package apply

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"guardlab/internal/config"
)

func baseTestConfig() config.Config {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.WanIfaces = []string{"pppoe-wan"}
	cfg.Feeds = []string{"littlejake_all"}
	cfg.Allowlist = []string{"198.51.100.10/32"}
	cfg.Blocklist = []string{"203.0.113.20/32"}
	cfg.AutoExemptNginx = true
	cfg.AutoUpdate = true
	cfg.UpdateHour = 4
	cfg.Sites = []config.SiteConfig{
		{
			ID:          "app1",
			Name:        "App One",
			Enabled:     true,
			Domains:     []string{"app1.example.test"},
			ListenPort:  443,
			IPv6:        true,
			TLS:         true,
			CertPath:    "/etc/nginx/certs/app1.crt",
			KeyPath:     "/etc/nginx/certs/app1.key",
			Upstream:    "http://127.0.0.1:8080",
			AccessScope: "public",
			ProbeBlock:  true,
			LimitMode:   "relaxed",
			LinkageMode: "inherit",
			LimitRate:   20,
			LimitBurst:  60,
			LimitConn:   30,
		},
	}
	return cfg
}

func baseLuciEntry() config.LuciEntryConfig {
	return config.LuciEntryConfig{
		ListenIP:     "0.0.0.0",
		IPv6:         true,
		HTTPEnabled:  true,
		HTTPPort:     80,
		HTTPSEnabled: false,
		HTTPSPort:    8443,
		LanOnly:      true,
	}
}

type fakeEnv struct {
	statePath string
	cfg       config.Config
	cfgVer    string
	luci      config.LuciEntryConfig
	certFP    string
	dataVer   string
	wanIfaces []string
	wanIPs    []string
	wanVer    bool
	now       time.Time

	entryPending bool
	recoverErr   error
	nginxErr     error
	fwErr        error
	stopErr      error
	watchErr     error
	cronErr      error

	nginxCalls int
	fwCalls    int
	stopCalls  int
	watchCalls int
	cronCalls  int

	order          []string
	lastFWIfaces   []string
	lastFWAutoPort []string
	lastFWPrevHash map[string]string
	lastFWActive   *bool
	lastWatchIPs   []string
	lastWatchVer   bool
	lastWatchFW    bool
	lastCronOn     bool
	lastCronHour   int

	heldLocks    atomic.Int32
	maxHeldLocks atomic.Int32
	nginxLocks   int
	fwLocks      int
	onLockNginx  func()
	onLockFW     func()
}

func newFakeEnv(t *testing.T) *fakeEnv {
	t.Helper()
	return &fakeEnv{
		statePath: filepath.Join(t.TempDir(), "state.json"),
		cfg:       baseTestConfig(),
		cfgVer:    "v1",
		luci:      baseLuciEntry(),
		certFP:    "cert-fp-1",
		dataVer:   "data-1",
		wanIfaces: []string{"pppoe-wan"},
		wanIPs:    []string{"198.51.100.1", "2001:db8::1"},
		wanVer:    true,
		now:       time.Date(2026, 12, 30, 3, 30, 0, 0, time.UTC),
	}
}

func (f *fakeEnv) deps() ReconcileDeps {
	return ReconcileDeps{
		ReadConfig: func() (config.Config, string, error) {
			return f.cfg, f.cfgVer, nil
		},
		ReadLuciEntry: func() (config.LuciEntryConfig, error) {
			return f.luci, nil
		},
		IsEntryPending: func() bool {
			return f.entryPending
		},
		RecoverEntryOnBoot: func() error {
			f.order = append(f.order, "recover")
			return f.recoverErr
		},
		DetectWanIfaces: func(cfg config.Config) []string {
			return slices.Clone(f.wanIfaces)
		},
		DetectWanIPs: func() ([]string, bool) {
			return slices.Clone(f.wanIPs), f.wanVer
		},
		CertFingerprint: func(cfg config.Config) string {
			return f.certFP
		},
		DataVersion: func(cfg config.Config) string {
			return f.dataVer
		},
		LockNginx: func() (func(), error) {
			f.nginxLocks++
			cur := f.heldLocks.Add(1)
			for {
				max := f.maxHeldLocks.Load()
				if cur <= max || f.maxHeldLocks.CompareAndSwap(max, cur) {
					break
				}
			}
			if f.onLockNginx != nil {
				f.onLockNginx()
			}
			return func() {
				f.heldLocks.Add(-1)
			}, nil
		},
		LockFirewall: func() (func(), error) {
			f.fwLocks++
			cur := f.heldLocks.Add(1)
			for {
				max := f.maxHeldLocks.Load()
				if cur <= max || f.maxHeldLocks.CompareAndSwap(max, cur) {
					break
				}
			}
			if f.onLockFW != nil {
				f.onLockFW()
			}
			return func() {
				f.heldLocks.Add(-1)
			}, nil
		},
		ApplyNginx: func(cfg config.Config, luci config.LuciEntryConfig) (NginxApplyOutcome, error) {
			f.nginxCalls++
			f.order = append(f.order, "nginx")
			if f.nginxErr != nil {
				return NginxApplyOutcome{}, f.nginxErr
			}
			sites := make(map[string]SiteApplyStatus, len(cfg.Sites))
			enabled := 0
			for _, s := range cfg.Sites {
				st := SiteStateDisabled
				if s.Enabled {
					st = SiteStateApplied
					enabled++
				}
				sites[s.ID] = SiteApplyStatus{
					State:       st,
					ListenPort:  s.ListenPort,
					Domains:     slices.Clone(s.Domains),
					AccessScope: s.AccessScope,
					AppliedAt:   f.now.UTC().Format(time.RFC3339),
				}
			}
			ports := cfg.AutoExemptTCPPorts()
			return NginxApplyOutcome{
				AppliedSites:           sites,
				AppliedAutoExemptPorts: ports,
				EnabledSites:           enabled,
				TotalSites:             len(cfg.Sites),
			}, nil
		},
		ApplyFirewall: func(cfg config.Config, wanIfaces []string, autoExemptPorts []string, prevSetHashes map[string]string) (FirewallApplyOutcome, error) {
			f.fwCalls++
			f.order = append(f.order, "firewall")
			f.lastFWIfaces = slices.Clone(wanIfaces)
			f.lastFWAutoPort = slices.Clone(autoExemptPorts)
			f.lastFWPrevHash = cloneStringMap(prevSetHashes)
			if f.fwErr != nil {
				return FirewallApplyOutcome{}, f.fwErr
			}
			active := true
			f.lastFWActive = &active
			return FirewallApplyOutcome{
				Active: active,
				AppliedCounts: map[string]int{
					"allow_v4": len(cfg.Allowlist),
					"block_v4": len(cfg.Blocklist),
					"feed_v4":  100,
				},
				AppliedSetHashes: map[string]string{
					"allow_v4": "hash-allow",
					"block_v4": "hash-block",
				},
				GeoV4Active:   cfg.GeoIPMode != "off",
				CountersSince: f.now.UTC().Format(time.RFC3339),
			}, nil
		},
		StopFirewall: func() error {
			f.stopCalls++
			f.order = append(f.order, "stop_firewall")
			return f.stopErr
		},
		ReloadWatch: func(cfg config.Config, wanIPs []string, wanVerified bool, fwActive bool) (WatchReloadOutcome, error) {
			f.watchCalls++
			f.order = append(f.order, "watch")
			f.lastWatchIPs = slices.Clone(wanIPs)
			f.lastWatchVer = wanVerified
			f.lastWatchFW = fwActive
			if f.watchErr != nil {
				return WatchReloadOutcome{}, f.watchErr
			}
			eff := cfg.Linkage.Mode
			reason := ""
			if eff == "active" && !fwActive {
				eff = "monitor"
				reason = "firewall_inactive"
			}
			return WatchReloadOutcome{
				ConfiguredMode: cfg.Linkage.Mode,
				EffectiveMode:  eff,
				DegradedReason: reason,
			}, nil
		},
		SyncCron: func(enabled bool, hour int) error {
			f.cronCalls++
			f.order = append(f.order, "cron")
			f.lastCronOn = enabled
			f.lastCronHour = hour
			return f.cronErr
		},
	}
}

func (f *fakeEnv) resetCounts() {
	f.nginxCalls = 0
	f.fwCalls = 0
	f.stopCalls = 0
	f.watchCalls = 0
	f.cronCalls = 0
	f.order = nil
}

func (f *fakeEnv) run(t *testing.T, opts ReconcileOptions) ReconcileReport {
	t.Helper()
	opts.StatePath = f.statePath
	opts.Now = func() time.Time { return f.now }
	f.now = f.now.Add(time.Second)
	rep, err := Reconcile(opts, f.deps())
	if err != nil {
		t.Fatalf("Reconcile(%+v) unexpected error: %v", opts, err)
	}
	return rep
}

func resultFor(t *testing.T, rep ReconcileReport, module string) ModuleResult {
	t.Helper()
	for _, r := range rep.Results {
		if r.Module == module {
			return r
		}
	}
	t.Fatalf("module %q missing from report results: %+v", module, rep.Results)
	return ModuleResult{}
}

func TestStateLoadSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "state.json")

	// Missing file returns zero state with initialized maps and nil error.
	st, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState missing file returned error: %v", err)
	}
	if st.Firewall.AppliedCounts == nil || st.Firewall.AppliedSetHashes == nil || st.Nginx.AppliedSites == nil {
		t.Fatalf("expected non-nil maps on zero state, got %+v", st)
	}

	// Save atomically and round-trip.
	st.UpdatedAt = "2026-12-30T03:30:00Z"
	st.Firewall.Active = true
	st.Firewall.AppliedCounts["allow_v4"] = 3
	st.Firewall.AppliedSetHashes["allow_v4"] = "abc123"
	st.Nginx.AppliedSites["app1"] = SiteApplyStatus{
		State:       SiteStateApplied,
		ListenPort:  443,
		Domains:     []string{"app1.example.test"},
		AccessScope: "public",
	}
	if err := SaveState(path, st); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState round-trip failed: %v", err)
	}
	if loaded.Firewall.AppliedCounts["allow_v4"] != 3 || loaded.Nginx.AppliedSites["app1"].ListenPort != 443 {
		t.Fatalf("round-trip mismatch: %+v", loaded)
	}

	// Corrupt JSON returns zero state + error.
	if err := os.WriteFile(path, []byte("{broken json"), 0o644); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	bad, err := LoadState(path)
	if err == nil {
		t.Fatal("expected error for corrupt JSON")
	}
	if bad.Firewall.Active || bad.Firewall.AppliedCounts == nil || bad.Nginx.AppliedSites == nil {
		t.Fatalf("expected zero state with initialized maps on corrupt JSON, got %+v", bad)
	}
}

func TestTargetHashDeterminismAndIsolation(t *testing.T) {
	cfgA := baseTestConfig()
	cfgB := baseTestConfig()
	cfgB.Allowlist = []string{"203.0.113.5/32", "198.51.100.10/32"}
	cfgA.Allowlist = []string{"198.51.100.10/32", "203.0.113.5/32"}
	cfgA.WanIfaces = []string{"pppoe-wan", "eth2"}
	cfgB.WanIfaces = []string{"eth2", "pppoe-wan"}

	if FirewallTargetHash(cfgA, []string{"eth2", "pppoe-wan"}, []string{"8443", "443"}, "d1") !=
		FirewallTargetHash(cfgB, []string{"pppoe-wan", "eth2"}, []string{"443", "8443"}, "d1") {
		t.Fatal("FirewallTargetHash must ignore order within interface, allowlist and port sets")
	}

	// nil vs empty slice equality.
	cfgNil := baseTestConfig()
	cfgNil.CustomFeeds = nil
	cfgEmpty := baseTestConfig()
	cfgEmpty.CustomFeeds = []string{}
	if FirewallTargetHash(cfgNil, nil, nil, "") != FirewallTargetHash(cfgEmpty, []string{}, []string{}, "") {
		t.Fatal("FirewallTargetHash must treat nil and empty slices identically")
	}

	// Firewall hash ignores linkage thresholds, upstream, and cron.
	fwBase := FirewallTargetHash(cfgA, []string{"pppoe-wan"}, []string{"443"}, "d1")
	cfgMod := cfgA
	cfgMod.Linkage.ProbeThreshold = 9
	cfgMod.UpdateHour = 12
	cfgMod.Sites = slices.Clone(cfgA.Sites)
	cfgMod.Sites[0].Upstream = "http://127.0.0.1:9999"
	if FirewallTargetHash(cfgMod, []string{"pppoe-wan"}, []string{"443"}, "d1") != fwBase {
		t.Fatal("FirewallTargetHash must ignore linkage, cron, and site upstream")
	}
	if FirewallTargetHash(cfgA, []string{"pppoe-wan"}, []string{"8443"}, "d1") == fwBase {
		t.Fatal("FirewallTargetHash must react to appliedAutoPorts")
	}
	if FirewallTargetHash(cfgA, []string{"pppoe-wan"}, []string{"443"}, "d2") == fwBase {
		t.Fatal("FirewallTargetHash must react to dataVersion")
	}

	// Nginx hash ignores firewall-only fields and linkage thresholds; reacts to luci ports and certFP.
	luci := baseLuciEntry()
	nxBase := NginxTargetHash(cfgA, luci, "fp1")
	cfgFWOnly := cfgA
	cfgFWOnly.Blocklist = []string{"203.0.113.99/32"}
	cfgFWOnly.AntiScanThreshold = 50
	cfgFWOnly.LogEnabled = false
	cfgFWOnly.Linkage.BurstThreshold = 99
	cfgFWOnly.UpdateHour = 23
	if NginxTargetHash(cfgFWOnly, luci, "fp1") != nxBase {
		t.Fatal("NginxTargetHash must ignore firewall toggles and linkage thresholds")
	}
	luciPortChanged := luci
	luciPortChanged.HTTPPort = 8081
	if NginxTargetHash(cfgA, luciPortChanged, "fp1") == nxBase {
		t.Fatal("NginxTargetHash must react to luci port change")
	}
	if NginxTargetHash(cfgA, luci, "fp2") == nxBase {
		t.Fatal("NginxTargetHash must react to certFingerprint")
	}

	// Watch hash ignores upstream, cert, listen port, blocklist, cron.
	wBase := WatchTargetHash(cfgA, []string{"198.51.100.1", "2001:db8::1"}, true, true)
	cfgNoWatch := cfgA
	cfgNoWatch.Blocklist = []string{"203.0.113.77/32"}
	cfgNoWatch.UpdateHour = 19
	cfgNoWatch.Sites = slices.Clone(cfgA.Sites)
	cfgNoWatch.Sites[0].Upstream = "http://127.0.0.1:9001"
	cfgNoWatch.Sites[0].ListenPort = 9443
	if WatchTargetHash(cfgNoWatch, []string{"2001:db8::1", "198.51.100.1"}, true, true) != wBase {
		t.Fatal("WatchTargetHash must ignore unrelated fields and WAN IP order")
	}
	if WatchTargetHash(cfgA, []string{"198.51.100.1", "2001:db8::1"}, false, true) == wBase {
		t.Fatal("WatchTargetHash must react to wanVerified")
	}
	if WatchTargetHash(cfgA, []string{"198.51.100.1", "2001:db8::1"}, true, false) == wBase {
		t.Fatal("WatchTargetHash must react to fwActive")
	}
}

func TestFirewallHashPreservesGeoRulePriority(t *testing.T) {
	cfg := baseTestConfig()
	cfg.GeoRules = []config.GeoRuleConfig{
		{ID: "web", Enabled: true, Mode: "allow", Ports: []string{"tcp/443"}, Countries: []string{"HK", "CN"}},
		{ID: "fallback", Enabled: true, Mode: "block", Ports: []string{"both/443"}, Countries: []string{"US"}},
	}
	first := FirewallTargetHash(cfg, nil, nil, "")
	slices.Reverse(cfg.GeoRules[0].Countries)
	if FirewallTargetHash(cfg, nil, nil, "") != first {
		t.Fatal("country order within a GeoIP rule changed the firewall hash")
	}
	slices.Reverse(cfg.GeoRules)
	if FirewallTargetHash(cfg, nil, nil, "") == first {
		t.Fatal("reordering overlapping GeoIP rules must invalidate the firewall hash")
	}
}

func TestFirewallAntiScanRenderUpgrade(t *testing.T) {
	f := newFakeEnv(t)
	f.cfg = config.Config{Enabled: true, AntiScanThreshold: 20, AntiScanWindow: 10, AntiScanBanSec: 600}
	// Captured with the packet-counting renderer for the same inputs.
	const oldDisabled = "a2f7f6bfbc2daeecaf9ab1d617165933e2213487cf90066a4aefa1001e56885a"
	const oldEnabled = "ce960fc0b0d2ef66d1b6f701d356af9406cb1c9fde415b771b00a3eab255f622"
	if FirewallTargetHash(f.cfg, f.wanIfaces, nil, f.dataVer) != oldDisabled {
		t.Fatal("disabled anti-scan should preserve the previous hash")
	}
	f.cfg.AntiScanEnabled = true
	want := FirewallTargetHash(f.cfg, f.wanIfaces, nil, f.dataVer)
	st := NewRuntimeState()
	st.Firewall = FirewallState{Active: true, AppliedHash: oldEnabled, TargetHash: oldEnabled, WanIfaces: f.wanIfaces}
	if err := SaveState(f.statePath, st); err != nil {
		t.Fatal(err)
	}
	opts := ReconcileOptions{Module: ModuleFirewall}
	f.fwErr = errors.New("reload failed")
	if rep := f.run(t, opts); rep.OK || rep.State.Firewall.AppliedHash != oldEnabled || f.fwCalls != 1 {
		t.Fatalf("failed upgrade must preserve the previous hash: %+v", rep)
	}
	f.fwErr = nil
	if rep := f.run(t, opts); !rep.OK || rep.State.Firewall.AppliedHash != want || f.fwCalls != 2 {
		t.Fatalf("retry did not apply the upgraded rules: %+v", rep)
	}
	if rep := f.run(t, opts); !rep.OK || !resultFor(t, rep, ModuleFirewall).Skipped || f.fwCalls != 2 {
		t.Fatalf("unchanged rules should be skipped after upgrade: %+v", rep)
	}
}

func TestNginxRedirectRenderUpgrade(t *testing.T) {
	// Hashes captured with the previous renderer for the same config and certs.
	const oldRedirectHash = "56d714464af57d21ac15f65c0d1555ce65d66eb4843ee71a0f0108cef8b87a9c"
	f := newFakeEnv(t)
	for _, tc := range []struct {
		enabled, tls, force bool
		previous            string
	}{
		{true, true, false, "3272cedba2311cd210cbe32cfd702f1b06ad73f6cf5bdb86e6dd63499460832d"},
		{true, false, true, "8600eddf7138b25c041d3db2e3505bdb146256825dce4191727e9ebb0a9d99fa"},
		{false, true, true, "51a2e413cc70718519c5ccb121edcef17465722376924d388614be9b8caf9c38"},
	} {
		cfg := baseTestConfig()
		s := &cfg.Sites[0]
		s.Enabled, s.TLS, s.ForceHTTPS = tc.enabled, tc.tls, tc.force
		if got := NginxTargetHash(cfg, f.luci, f.certFP); got != tc.previous {
			t.Errorf("unaffected site would reload: enabled=%v tls=%v force=%v", tc.enabled, tc.tls, tc.force)
		}
	}

	f.cfg.Sites[0].ForceHTTPS = true
	want := NginxTargetHash(f.cfg, f.luci, f.certFP)
	if want == oldRedirectHash {
		t.Fatal("old HTTPS redirect render still considered current")
	}
	st := NewRuntimeState()
	st.Nginx.AppliedHash = oldRedirectHash
	st.Nginx.TargetHash = oldRedirectHash
	st.Nginx.AppliedAutoExemptPorts = f.cfg.AutoExemptTCPPorts()
	if err := SaveState(f.statePath, st); err != nil {
		t.Fatal(err)
	}
	opts := ReconcileOptions{Module: ModuleNginx}
	f.nginxErr = errors.New("reload failed")
	if rep := f.run(t, opts); rep.OK || rep.State.Nginx.AppliedHash != oldRedirectHash || f.nginxCalls != 1 {
		t.Fatalf("failed reload must retain the previous hash: %+v", rep)
	}
	f.nginxErr = nil
	if rep := f.run(t, opts); !rep.OK || rep.State.Nginx.AppliedHash != want || f.nginxCalls != 2 {
		t.Fatalf("ordinary retry did not apply the new redirect: %+v", rep)
	}
	if rep := f.run(t, opts); !rep.OK || !resultFor(t, rep, ModuleNginx).Skipped || f.nginxCalls != 2 || f.fwCalls != 0 {
		t.Fatalf("unchanged config should be stable after successful retry: %+v", rep)
	}
}

func TestImpactMatrix(t *testing.T) {
	f := newFakeEnv(t)

	// Initial full apply.
	rep := f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK {
		t.Fatalf("initial apply failed: %+v", rep)
	}
	wantOrder := []string{"nginx", "firewall", "watch", "cron"}
	if !slices.Equal(f.order, wantOrder) {
		t.Fatalf("expected order %v, got %v", wantOrder, f.order)
	}
	if f.maxHeldLocks.Load() > 1 {
		t.Fatalf("locks must never be nested, maxHeld=%d", f.maxHeldLocks.Load())
	}
	if f.nginxLocks != 1 || f.fwLocks != 1 {
		t.Fatalf("expected 1 nginx lock and 1 fw lock, got nginx=%d fw=%d", f.nginxLocks, f.fwLocks)
	}

	// 1. Duplicate no-op trigger -> zero reloads.
	f.resetCounts()
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 0 || f.watchCalls != 0 || f.cronCalls != 0 {
		t.Fatalf("no-op trigger reloaded modules: calls=(%d,%d,%d,%d) rep=%+v",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls, rep)
	}
	for _, r := range rep.Results {
		if !r.Skipped || !r.OK {
			t.Fatalf("expected skipped ok result, got %+v", r)
		}
	}

	// 2. Allowlist change -> firewall + watch, zero nginx/cron.
	f.resetCounts()
	f.cfg.Allowlist = append(f.cfg.Allowlist, "198.51.100.25/32")
	f.cfgVer = "v2"
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 1 || f.watchCalls != 1 || f.cronCalls != 0 {
		t.Fatalf("allowlist change unexpected calls=(nginx:%d fw:%d watch:%d cron:%d)",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls)
	}

	// 3. Blocklist / antiscan / log change -> firewall only.
	f.resetCounts()
	f.cfg.Blocklist = append(f.cfg.Blocklist, "203.0.113.55/32")
	f.cfg.AntiScanThreshold = 25
	f.cfg.LogEnabled = false
	f.cfgVer = "v3"
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 1 || f.watchCalls != 0 || f.cronCalls != 0 {
		t.Fatalf("blocklist/antiscan/log unexpected calls=(nginx:%d fw:%d watch:%d cron:%d)",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls)
	}

	// 4. Upstream/cert change (same port, same scope) -> nginx only.
	f.resetCounts()
	f.cfg.Sites[0].Upstream = "http://127.0.0.1:8088"
	f.certFP = "cert-fp-2"
	f.cfgVer = "v4"
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || f.nginxCalls != 1 || f.fwCalls != 0 || f.watchCalls != 0 || f.cronCalls != 0 {
		t.Fatalf("upstream/cert unexpected calls=(nginx:%d fw:%d watch:%d cron:%d)",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls)
	}

	// 5. Site port/scope change -> nginx first, then firewall using confirmed AppliedAutoExemptPorts.
	f.resetCounts()
	f.cfg.Sites[0].ListenPort = 8443
	f.cfg.Sites[0].AccessScope = "allowlist_only"
	f.cfgVer = "v5"
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || !slices.Equal(f.order, []string{"nginx", "firewall"}) {
		t.Fatalf("site port change expected [nginx firewall], got ok=%v order=%v", rep.OK, f.order)
	}
	if !slices.Equal(f.lastFWAutoPort, []string{"8443"}) {
		t.Fatalf("expected firewall to receive [8443], got %v", f.lastFWAutoPort)
	}

	// 5b. ModuleNginx also triggers firewall when AppliedAutoExemptPorts changes and cfg.Enabled is true.
	f.resetCounts()
	f.cfg.Sites[0].ListenPort = 9443
	f.cfgVer = "v6"
	rep = f.run(t, ReconcileOptions{Module: ModuleNginx})
	if !rep.OK || !slices.Equal(f.order, []string{"nginx", "firewall"}) || !slices.Equal(f.lastFWAutoPort, []string{"9443"}) {
		t.Fatalf("ModuleNginx port change expected [nginx firewall] with [9443], got order=%v ports=%v", f.order, f.lastFWAutoPort)
	}

	// 6. Linkage threshold change -> watch only.
	f.resetCounts()
	f.cfg.Linkage.ProbeThreshold = 5
	f.cfg.Linkage.BurstThreshold = 40
	f.cfgVer = "v7"
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 0 || f.watchCalls != 1 || f.cronCalls != 0 {
		t.Fatalf("linkage threshold unexpected calls=(nginx:%d fw:%d watch:%d cron:%d)",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls)
	}

	// 7. Linkage mode active -> off -> nginx + watch reload.
	f.resetCounts()
	f.cfg.Linkage.Mode = "off"
	f.cfgVer = "v8"
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || !slices.Equal(f.order, []string{"nginx", "watch"}) {
		t.Fatalf("linkage active->off expected [nginx watch], got ok=%v order=%v", rep.OK, f.order)
	}

	// 8a. ModuleWAN with unchanged iface & changed IP -> watch only, firewall skipped, zero nginx.
	f.resetCounts()
	f.wanIPs = []string{"203.0.113.10"}
	rep = f.run(t, ReconcileOptions{Module: ModuleWAN})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 0 || f.watchCalls != 1 || f.cronCalls != 0 {
		t.Fatalf("ModuleWAN IP-only unexpected calls=(nginx:%d fw:%d watch:%d cron:%d)",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls)
	}
	if !resultFor(t, rep, ModuleFirewall).Skipped {
		t.Fatalf("expected firewall skipped when WAN iface unchanged")
	}
	if !slices.Equal(f.lastWatchIPs, []string{"203.0.113.10"}) {
		t.Fatalf("expected watch refreshed with new WAN IP, got %v", f.lastWatchIPs)
	}

	// 8b. ModuleWAN with changed iface -> firewall + watch, zero nginx.
	f.resetCounts()
	f.wanIfaces = []string{"pppoe-wan", "wan2"}
	rep = f.run(t, ReconcileOptions{Module: ModuleWAN})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 1 || f.watchCalls != 1 || f.cronCalls != 0 {
		t.Fatalf("ModuleWAN iface change unexpected calls=(nginx:%d fw:%d watch:%d cron:%d)",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls)
	}
	if !slices.Equal(f.lastFWIfaces, []string{"pppoe-wan", "wan2"}) {
		t.Fatalf("expected firewall updated with new WAN ifaces, got %v", f.lastFWIfaces)
	}

	// 9. Cron hour/toggle change -> cron only.
	f.resetCounts()
	f.cfg.UpdateHour = 6
	f.cfgVer = "v9"
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 0 || f.watchCalls != 0 || f.cronCalls != 1 {
		t.Fatalf("cron hour change unexpected calls=(nginx:%d fw:%d watch:%d cron:%d)",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls)
	}
	if !f.lastCronOn || f.lastCronHour != 6 {
		t.Fatalf("unexpected cron args: on=%v hour=%d", f.lastCronOn, f.lastCronHour)
	}

	f.resetCounts()
	f.cfg.AutoUpdate = false
	f.cfgVer = "v10"
	rep = f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 0 || f.watchCalls != 0 || f.cronCalls != 1 || f.lastCronOn {
		t.Fatalf("cron toggle unexpected calls=(nginx:%d fw:%d watch:%d cron:%d) on=%v",
			f.nginxCalls, f.fwCalls, f.watchCalls, f.cronCalls, f.lastCronOn)
	}
}

func TestPartialFailureAndRetry(t *testing.T) {
	f := newFakeEnv(t)
	if rep := f.run(t, ReconcileOptions{Module: ModuleAll}); !rep.OK {
		t.Fatalf("initial apply failed: %+v", rep)
	}

	// Change site port; nginx succeeds, firewall fails.
	f.resetCounts()
	f.cfg.Sites[0].ListenPort = 8443
	f.cfgVer = "v2"
	f.fwErr = errors.New("nft commit failed")

	rep := f.run(t, ReconcileOptions{Module: ModuleNginx})
	if rep.OK {
		t.Fatal("expected partial failure report.OK=false")
	}
	if nx := resultFor(t, rep, ModuleNginx); !nx.OK || !nx.Changed {
		t.Fatalf("expected nginx ok & changed, got %+v", nx)
	}
	if fw := resultFor(t, rep, ModuleFirewall); fw.OK || fw.ErrorCode != "FIREWALL_APPLY_FAILED" {
		t.Fatalf("expected firewall failed, got %+v", fw)
	}
	if !slices.Equal(rep.State.Nginx.AppliedAutoExemptPorts, []string{"8443"}) {
		t.Fatalf("expected persisted nginx ports [8443], got %v", rep.State.Nginx.AppliedAutoExemptPorts)
	}
	if !slices.Equal(rep.State.Firewall.AppliedAutoExemptPorts, []string{"443"}) {
		t.Fatalf("expected firewall previous ports [443] preserved, got %v", rep.State.Firewall.AppliedAutoExemptPorts)
	}

	// Subsequent ModuleFirewall retry applies [8443] without reloading nginx.
	f.resetCounts()
	f.fwErr = nil
	rep = f.run(t, ReconcileOptions{Module: ModuleFirewall})
	if !rep.OK {
		t.Fatalf("firewall retry failed: %+v", rep)
	}
	if f.nginxCalls != 0 || f.fwCalls != 1 {
		t.Fatalf("expected nginx=0 fw=1 on retry, got nginx=%d fw=%d", f.nginxCalls, f.fwCalls)
	}
	if !slices.Equal(f.lastFWAutoPort, []string{"8443"}) {
		t.Fatalf("expected firewall retry ports [8443], got %v", f.lastFWAutoPort)
	}
	if !slices.Equal(rep.State.Firewall.AppliedAutoExemptPorts, []string{"8443"}) || rep.State.Firewall.LastError != "" {
		t.Fatalf("unexpected firewall state after retry: %+v", rep.State.Firewall)
	}
}

func TestNginxFailureIsolationAndDraftPortIsolation(t *testing.T) {
	f := newFakeEnv(t)
	initRep := f.run(t, ReconcileOptions{Module: ModuleAll})
	if !initRep.OK {
		t.Fatalf("initial apply failed: %+v", initRep)
	}
	origNginxHash := initRep.State.Nginx.AppliedHash

	// Draft port changes to 9443, but nginx apply fails.
	f.resetCounts()
	f.cfg.Sites[0].ListenPort = 9443
	f.cfgVer = "v2"
	f.nginxErr = errors.New("nginx -t failed")

	rep := f.run(t, ReconcileOptions{Module: ModuleAll})
	if rep.OK {
		t.Fatal("expected report.OK=false when nginx fails")
	}
	if rep.State.Nginx.AppliedHash != origNginxHash {
		t.Fatalf("nginx AppliedHash must be preserved on failure: got %s want %s", rep.State.Nginx.AppliedHash, origNginxHash)
	}
	if !slices.Equal(rep.State.Nginx.AppliedAutoExemptPorts, []string{"443"}) {
		t.Fatalf("nginx AppliedAutoExemptPorts must stay [443], got %v", rep.State.Nginx.AppliedAutoExemptPorts)
	}
	if rep.State.Nginx.AppliedSites["app1"].ListenPort != 443 {
		t.Fatalf("nginx AppliedSites must preserve live port 443, got %+v", rep.State.Nginx.AppliedSites)
	}
	if rep.State.Nginx.LastError == "" || rep.State.Nginx.LastAttemptAt == "" {
		t.Fatalf("expected nginx LastError and LastAttemptAt populated: %+v", rep.State.Nginx)
	}
	// Firewall must keep protecting confirmed port 443 (skipped because unchanged).
	if fw := resultFor(t, rep, ModuleFirewall); !fw.OK || !fw.Skipped {
		t.Fatalf("expected firewall skipped when confirmed nginx ports unchanged, got %+v", fw)
	}

	// ModuleFirewall with an unrelated firewall change still uses confirmed [443], never draft 9443.
	f.resetCounts()
	f.cfg.Blocklist = append(f.cfg.Blocklist, "203.0.113.88/32")
	f.cfgVer = "v3"
	rep = f.run(t, ReconcileOptions{Module: ModuleFirewall})
	if !rep.OK || f.nginxCalls != 0 || f.fwCalls != 1 {
		t.Fatalf("expected firewall-only apply, got ok=%v nginx=%d fw=%d", rep.OK, f.nginxCalls, f.fwCalls)
	}
	if !slices.Equal(f.lastFWAutoPort, []string{"443"}) {
		t.Fatalf("firewall must use confirmed nginx ports [443], got draft ports %v", f.lastFWAutoPort)
	}
}

func TestEntryPendingBlocksOnlyNginx(t *testing.T) {
	f := newFakeEnv(t)
	f.entryPending = true

	rep := f.run(t, ReconcileOptions{Module: ModuleAll})
	if rep.OK {
		t.Fatal("expected report.OK=false when entry tx is pending")
	}
	if f.nginxCalls != 0 {
		t.Fatalf("ApplyNginx must not be called when ENTRY_PENDING, got %d", f.nginxCalls)
	}
	if nx := resultFor(t, rep, ModuleNginx); nx.OK || nx.ErrorCode != "ENTRY_PENDING" {
		t.Fatalf("expected ENTRY_PENDING for nginx, got %+v", nx)
	}
	for _, mod := range []string{ModuleFirewall, ModuleWatch, ModuleCron} {
		if r := resultFor(t, rep, mod); !r.OK || !r.Changed {
			t.Fatalf("expected %s to proceed cleanly while ENTRY_PENDING, got %+v", mod, r)
		}
	}
}

func TestF13MidFlightUCIRollback(t *testing.T) {
	// Case A: Rollback inside LockFirewall swaps v2 -> restored v3; restored v3 wins.
	f := newFakeEnv(t)
	if rep := f.run(t, ReconcileOptions{Module: ModuleAll}); !rep.OK {
		t.Fatalf("initial apply failed: %+v", rep)
	}
	f.resetCounts()
	f.cfg.Blocklist = []string{"203.0.113.200/32"} // stale draft v2
	f.cfgVer = "v2"
	f.onLockFW = func() {
		// Simulate concurrent native UCI rollback before firewall commit.
		f.cfg.Blocklist = []string{"203.0.113.100/32"}
		f.cfgVer = "v3"
		f.onLockFW = nil
	}
	var seenBlocklist []string
	deps := f.deps()
	origFW := deps.ApplyFirewall
	deps.ApplyFirewall = func(cfg config.Config, wanIfaces, autoExemptPorts []string, prevSetHashes map[string]string) (FirewallApplyOutcome, error) {
		seenBlocklist = slices.Clone(cfg.Blocklist)
		return origFW(cfg, wanIfaces, autoExemptPorts, prevSetHashes)
	}
	rep, err := Reconcile(ReconcileOptions{Module: ModuleFirewall, StatePath: f.statePath, Now: func() time.Time { return f.now }}, deps)
	if err != nil || !rep.OK {
		t.Fatalf("expected success with rolled-back config, err=%v rep=%+v", err, rep)
	}
	if !slices.Equal(seenBlocklist, []string{"203.0.113.100/32"}) {
		t.Fatalf("expected restored config blocklist [203.0.113.100/32], got %v", seenBlocklist)
	}

	// Case B: Rollback inside LockNginx swaps to already-applied config -> skips cleanly.
	origSitePort := f.cfg.Sites[0].ListenPort
	origNginxVer := "v3"
	f.cfgVer = "v4"
	f.cfg.Sites[0].ListenPort = 8888
	f.nginxCalls = 0
	f.onLockNginx = func() {
		f.cfg.Sites[0].ListenPort = origSitePort
		f.cfgVer = origNginxVer
		f.onLockNginx = nil
	}
	rep = f.run(t, ReconcileOptions{Module: ModuleNginx})
	if !rep.OK || f.nginxCalls != 0 || !resultFor(t, rep, ModuleNginx).Skipped {
		t.Fatalf("expected nginx skip after rollback to live state, calls=%d rep=%+v", f.nginxCalls, rep)
	}

	// Case C: Continuously changing config aborts after 1 retry with CONFIG_CHANGED.
	var seq atomic.Int32
	deps = f.deps()
	f.cfg.Blocklist = []string{"203.0.113.222/32"}
	f.fwCalls = 0
	deps.ReadConfig = func() (config.Config, string, error) {
		n := seq.Add(1)
		return f.cfg, "ver-" + string(rune('0'+n)), nil
	}
	rep, err = Reconcile(ReconcileOptions{Module: ModuleFirewall, StatePath: f.statePath, Now: func() time.Time { return f.now }}, deps)
	if err != nil {
		t.Fatalf("unexpected fatal error: %v", err)
	}
	if rep.OK || f.fwCalls != 0 || resultFor(t, rep, ModuleFirewall).ErrorCode != "CONFIG_CHANGED" {
		t.Fatalf("expected CONFIG_CHANGED without applying, fwCalls=%d rep=%+v", f.fwCalls, rep)
	}
}

func TestBootRecoveryOrderAndErrorIsolation(t *testing.T) {
	f := newFakeEnv(t)
	f.recoverErr = errors.New("recovery failed")

	rep := f.run(t, ReconcileOptions{Module: ModuleAll, Boot: true})
	if !rep.Boot {
		t.Fatal("expected report.Boot=true")
	}
	if rep.EntryRecoveryError != "recovery failed" {
		t.Fatalf("expected EntryRecoveryError populated, got %q", rep.EntryRecoveryError)
	}
	wantOrder := []string{"recover", "nginx", "firewall", "watch", "cron"}
	if !slices.Equal(f.order, wantOrder) {
		t.Fatalf("expected order %v, got %v", wantOrder, f.order)
	}
	if !rep.OK {
		t.Fatalf("recovery error must not block modules: %+v", rep)
	}
}

func TestWatchDegradedWhenFirewallDisabledOrFailed(t *testing.T) {
	// Case A: cfg.Enabled == false -> StopFirewall called, watch gets fwActive=false.
	f := newFakeEnv(t)
	f.cfg.Enabled = false
	rep := f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK {
		t.Fatalf("expected ok when disabled, got %+v", rep)
	}
	if f.stopCalls != 1 || f.fwCalls != 0 {
		t.Fatalf("expected stop=1 apply=0 when disabled, got stop=%d apply=%d", f.stopCalls, f.fwCalls)
	}
	if f.lastWatchFW || rep.State.Watch.EffectiveMode != "monitor" || rep.State.Watch.DegradedReason == "" {
		t.Fatalf("expected watch degraded to monitor, fwActive=%v watch=%+v", f.lastWatchFW, rep.State.Watch)
	}

	// Case B: cfg.Enabled == true, initial firewall apply fails -> watch gets fwActive=false.
	f2 := newFakeEnv(t)
	f2.fwErr = errors.New("insufficient memory")
	rep2 := f2.run(t, ReconcileOptions{Module: ModuleAll})
	if rep2.OK {
		t.Fatal("expected report.OK=false when firewall failed")
	}
	if f2.lastWatchFW || rep2.State.Watch.EffectiveMode != "monitor" {
		t.Fatalf("expected watch degraded on firewall activation failure, fwActive=%v watch=%+v", f2.lastWatchFW, rep2.State.Watch)
	}
}

func TestNginxPortChangeDisabledFirewallDoesNotRun(t *testing.T) {
	f := newFakeEnv(t)
	f.cfg.Enabled = false
	if rep := f.run(t, ReconcileOptions{Module: ModuleAll}); !rep.OK {
		t.Fatalf("initial disabled apply failed: %+v", rep)
	}
	f.resetCounts()
	f.cfg.Sites[0].ListenPort = 8443
	f.cfgVer = "v2"
	rep := f.run(t, ReconcileOptions{Module: ModuleNginx})
	if !rep.OK || f.nginxCalls != 1 || f.fwCalls != 0 || f.stopCalls != 0 {
		t.Fatalf("expected nginx only when disabled, calls=(nginx:%d fw:%d stop:%d)", f.nginxCalls, f.fwCalls, f.stopCalls)
	}
}

func TestForceReloadSingleModule(t *testing.T) {
	f := newFakeEnv(t)
	if rep := f.run(t, ReconcileOptions{Module: ModuleAll}); !rep.OK {
		t.Fatalf("initial apply failed: %+v", rep)
	}
	f.resetCounts()
	rep := f.run(t, ReconcileOptions{Module: ModuleFirewall, Force: true})
	if !rep.OK || f.fwCalls != 1 || f.nginxCalls != 0 {
		t.Fatalf("expected forced firewall-only reload, ok=%v fw=%d nginx=%d", rep.OK, f.fwCalls, f.nginxCalls)
	}
}

func TestReadConfigFailureAndInvalidModuleDoNotTouchState(t *testing.T) {
	f := newFakeEnv(t)
	if _, err := Reconcile(ReconcileOptions{Module: "bogus", StatePath: f.statePath}, f.deps()); err == nil {
		t.Fatal("expected error for invalid module")
	}

	deps := f.deps()
	deps.ReadConfig = func() (config.Config, string, error) {
		return config.Config{}, "", errors.New("uci parse error")
	}
	rep, err := Reconcile(ReconcileOptions{Module: ModuleAll, StatePath: f.statePath}, deps)
	if err == nil || rep.OK {
		t.Fatalf("expected error on ReadConfig failure, err=%v rep=%+v", err, rep)
	}
	if _, statErr := os.Stat(f.statePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("state file must not be created/touched on ReadConfig failure, err=%v", statErr)
	}
}

func TestConcurrentReconcilePreservesBothWriters(t *testing.T) {
	wan, cron := newFakeEnv(t), newFakeEnv(t)
	first, second := wan.deps(), cron.deps()
	var writer sync.Mutex
	first.LockReconcile = func() (func(), error) {
		writer.Lock()
		return writer.Unlock, nil
	}
	// Pause WAN after the firewall snapshot, before the final watch save.
	// The cron writer must wait here and then load the completed snapshot.
	reloading := make(chan struct{})
	waiting := make(chan struct{})
	resume := sync.OnceFunc(func() { close(waiting) })
	reload := first.ReloadWatch
	first.ReloadWatch = func(cfg config.Config, ips []string, verified, active bool) (WatchReloadOutcome, error) {
		if wan.heldLocks.Load() != 0 {
			t.Error("watch callback called under a module lock")
		}
		close(reloading)
		<-waiting
		return reload(cfg, ips, verified, active)
	}
	second.LockReconcile = func() (func(), error) {
		if writer.TryLock() {
			writer.Unlock()
			t.Error("WAN released the writer lock before saving watch state")
		}
		resume()
		writer.Lock()
		return writer.Unlock, nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		rep, err := Reconcile(ReconcileOptions{Module: ModuleWAN, StatePath: wan.statePath}, first)
		if err != nil || !rep.OK {
			t.Errorf("WAN failed: %v %+v", err, rep.Results)
		}
	}()
	select {
	case <-reloading:
	case <-done:
		t.Fatal("WAN did not reload watch")
	}
	rep, err := Reconcile(ReconcileOptions{Module: ModuleCron, StatePath: wan.statePath}, second)
	resume() // Also unblock WAN if the lock callback was unexpectedly skipped.
	<-done
	if err != nil || !rep.OK || rep.State.Watch.AppliedHash == "" {
		t.Fatalf("cron missed the completed WAN state: %v %+v", err, rep)
	}
	st, err := LoadState(wan.statePath)
	if err != nil || !st.Firewall.Active || st.Watch.AppliedHash == "" || !st.Cron.Scheduled {
		t.Fatalf("lost concurrent state: %v %+v", err, st)
	}
}

func TestReconcileLockFailurePrecedesBootRecovery(t *testing.T) {
	f := newFakeEnv(t)
	deps := f.deps()
	lockErr := errors.New("writer lock unavailable")
	deps.LockReconcile = func() (func(), error) { return nil, lockErr }
	rep, err := Reconcile(ReconcileOptions{Boot: true, StatePath: f.statePath}, deps)
	if !errors.Is(err, lockErr) || rep.OK || len(f.order) != 0 {
		t.Fatalf("expected failure before boot recovery or module changes, err=%v order=%v", err, f.order)
	}
	if _, err := os.Stat(f.statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock failure touched runtime state: %v", err)
	}
}

func TestLockNonNestingCheck(t *testing.T) {
	f := newFakeEnv(t)
	f.cfg.Sites[0].ListenPort = 8443
	rep := f.run(t, ReconcileOptions{Module: ModuleAll})
	if !rep.OK {
		t.Fatalf("apply failed: %+v", rep)
	}
	if f.maxHeldLocks.Load() != 1 || f.heldLocks.Load() != 0 {
		t.Fatalf("expected maxHeld=1 and final held=0, got max=%d held=%d", f.maxHeldLocks.Load(), f.heldLocks.Load())
	}
	if !strings.Contains(rep.State.UpdatedAt, "T") {
		t.Fatalf("expected RFC3339 UpdatedAt, got %q", rep.State.UpdatedAt)
	}
}

func TestModuleAllFlushesStateBeforeReloadWatch(t *testing.T) {
	f := newFakeEnv(t)
	deps := f.deps()
	origReload := deps.ReloadWatch
	var sawActiveOnDisk bool
	deps.ReloadWatch = func(cfg config.Config, wanIPs []string, wanVerified bool, fwActive bool) (WatchReloadOutcome, error) {
		loaded, err := LoadState(f.statePath)
		if err != nil {
			t.Fatalf("LoadState inside ReloadWatch failed: %v", err)
		}
		sawActiveOnDisk = loaded.Firewall.Active
		if !fwActive {
			t.Fatalf("expected fwActive=true passed to ReloadWatch")
		}
		return origReload(cfg, wanIPs, wanVerified, fwActive)
	}

	rep, err := Reconcile(ReconcileOptions{
		Module:    ModuleAll,
		StatePath: f.statePath,
		Now:       func() time.Time { return f.now },
	}, deps)
	if err != nil || !rep.OK {
		t.Fatalf("ModuleAll reconcile failed: err=%v rep=%+v", err, rep)
	}
	if !sawActiveOnDisk {
		t.Fatal("expected state.json Firewall.Active == true before ReloadWatch ran")
	}
	if f.watchCalls != 1 {
		t.Fatalf("expected 1 ReloadWatch call, got %d", f.watchCalls)
	}
}

func TestModuleFirewallFlushesStateAndReloadsWatchOnActiveTransition(t *testing.T) {
	f := newFakeEnv(t)
	var observedDiskStates []bool
	var observedFWActiveArgs []bool

	wrapDeps := func() ReconcileDeps {
		deps := f.deps()
		origReload := deps.ReloadWatch
		deps.ReloadWatch = func(cfg config.Config, wanIPs []string, wanVerified bool, fwActive bool) (WatchReloadOutcome, error) {
			loaded, err := LoadState(f.statePath)
			if err != nil {
				t.Fatalf("LoadState inside ReloadWatch failed: %v", err)
			}
			observedDiskStates = append(observedDiskStates, loaded.Firewall.Active)
			observedFWActiveArgs = append(observedFWActiveArgs, fwActive)
			return origReload(cfg, wanIPs, wanVerified, fwActive)
		}
		return deps
	}

	runFW := func() ReconcileReport {
		f.now = f.now.Add(time.Second)
		rep, err := Reconcile(ReconcileOptions{
			Module:    ModuleFirewall,
			StatePath: f.statePath,
			Now:       func() time.Time { return f.now },
		}, wrapDeps())
		if err != nil || !rep.OK {
			t.Fatalf("ModuleFirewall reconcile failed: err=%v rep=%+v", err, rep)
		}
		return rep
	}

	// 1. false -> true flushes state.json and calls ReloadWatch with fwActive=true.
	rep := runFW()
	if !rep.State.Firewall.Active {
		t.Fatal("expected Firewall.Active=true after enabling")
	}
	if !slices.Equal(observedDiskStates, []bool{true}) || !slices.Equal(observedFWActiveArgs, []bool{true}) {
		t.Fatalf("false->true transition: disk=%v args=%v, want [true] [true]", observedDiskStates, observedFWActiveArgs)
	}

	// 2. true -> true (unrelated blocklist change) must NOT invoke ReloadWatch.
	f.resetCounts()
	f.cfg.Blocklist = append(f.cfg.Blocklist, "203.0.113.99/32")
	f.cfgVer = "v2"
	rep = runFW()
	if f.fwCalls != 1 || f.watchCalls != 0 {
		t.Fatalf("true->true expected fw=1 watch=0, got fw=%d watch=%d", f.fwCalls, f.watchCalls)
	}

	// 3. true -> false flushes state.json and calls ReloadWatch with fwActive=false.
	f.resetCounts()
	f.cfg.Enabled = false
	f.cfgVer = "v3"
	rep = runFW()
	if rep.State.Firewall.Active {
		t.Fatal("expected Firewall.Active=false after disabling")
	}
	if f.stopCalls != 1 || f.watchCalls != 1 {
		t.Fatalf("true->false expected stop=1 watch=1, got stop=%d watch=%d", f.stopCalls, f.watchCalls)
	}
	if !slices.Equal(observedDiskStates, []bool{true, false}) || !slices.Equal(observedFWActiveArgs, []bool{true, false}) {
		t.Fatalf("true->false transition: disk=%v args=%v, want [true false] [true false]", observedDiskStates, observedFWActiveArgs)
	}
}
