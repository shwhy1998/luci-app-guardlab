package watch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"guardlab/internal/config"
)

type banCall struct {
	ip      string
	timeout int
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock {
	return &testClock{now: t}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func testSite(id string, linkageMode string, probeBlock bool) config.SiteConfig {
	return config.SiteConfig{
		ID:          id,
		Enabled:     true,
		AccessScope: "public",
		LinkageMode: linkageMode,
		ProbeBlock:  probeBlock,
	}
}

func testV2Config(mode string, sites ...config.SiteConfig) config.Config {
	cfg := config.Default()
	cfg.Linkage.Mode = mode
	if len(sites) == 0 {
		sites = []config.SiteConfig{testSite("app", "inherit", true)}
	}
	cfg.Sites = sites
	return cfg
}

func drainNow(t *testing.T, eng *Engine) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := eng.DrainBanQueue(ctx); err != nil {
		t.Fatalf("DrainBanQueue failed: %v", err)
	}
}

func TestParseSyslogEdgeCases(t *testing.T) {
	t.Run("rfc3164_prefix_site_uri_cat_string_port", func(t *testing.T) {
		raw := []byte(`<134>Dec 29 22:00:00 guardlab_sec: {"ip":"203.0.113.7","site":"app_main","host":"app.example.test","port":"8443","status":403,"method":"GET","uri_cat":"probe:env","probe":1,"limit":"PASSED"}`)
		ev, ok := ParseSyslogJSON(raw)
		if !ok {
			t.Fatal("expected valid RFC3164 datagram to parse")
		}
		if ev.IP != "203.0.113.7" || ev.Site != "app_main" || ev.Host != "app.example.test" || ev.Port != 8443 || ev.Status != 403 || ev.Method != "GET" || ev.URICat != "probe:env" || ev.Probe != 1 || ev.Limit != "PASSED" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	})

	t.Run("rfc5424_prefix_unmap_ipv4_numeric_port", func(t *testing.T) {
		raw := []byte(`<134>1 2026-12-29T22:00:00Z router nginx 1234 - - {"ip":"::ffff:198.51.100.5","site":"nas","host":"nas.example.test","port":9443,"status":401,"method":"POST","uri_cat":"auth","probe":0,"limit":"REJECTED"}` + "\n\x00")
		ev, ok := ParseSyslogJSON(raw)
		if !ok {
			t.Fatal("expected valid RFC5424 datagram to parse")
		}
		if ev.IP != "198.51.100.5" {
			t.Fatalf("expected unmapped IP 198.51.100.5, got %q", ev.IP)
		}
		if ev.Site != "nas" || ev.URICat != "auth" || ev.Port != 9443 || ev.Status != 401 || ev.Limit != "REJECTED" {
			t.Fatalf("unexpected fields: %+v", ev)
		}
	})

	t.Run("strip_query_and_ignore_raw_uri", func(t *testing.T) {
		raw := []byte(`{"ip":"203.0.113.8","site":"app","status":403,"uri":"/.env?token=supersecret","uri_cat":"probe:env?token=supersecret","probe":1}`)
		ev, ok := ParseSyslogJSON(raw)
		if !ok {
			t.Fatal("expected datagram to parse")
		}
		if ev.URICat != "probe:env" {
			t.Fatalf("expected query stripped from uri_cat, got %q", ev.URICat)
		}

		rawOnlyURI := []byte(`{"ip":"203.0.113.8","site":"app","status":403,"uri":"/.env?token=supersecret","probe":1}`)
		ev2, ok := ParseSyslogJSON(rawOnlyURI)
		if !ok {
			t.Fatal("expected datagram with uri-only field to parse")
		}
		if ev2.URICat != "" {
			t.Fatalf("expected raw uri never stored in uri_cat, got %q", ev2.URICat)
		}
	})

	t.Run("truncated_json", func(t *testing.T) {
		raw := []byte(`<134>Dec 29 22:00:00 guardlab_sec: {"ip":"203.0.113.7","uri_cat":"probe:en`)
		if _, ok := ParseSyslogJSON(raw); ok {
			t.Fatal("expected truncated JSON to be rejected")
		}
	})

	t.Run("oversized_datagram", func(t *testing.T) {
		pad := strings.Repeat("a", MaxDatagramBytes)
		raw := []byte(`{"ip":"203.0.113.7","uri_cat":"` + pad + `"}`)
		if len(raw) <= MaxDatagramBytes {
			t.Fatalf("test setup error: payload len %d <= %d", len(raw), MaxDatagramBytes)
		}
		if _, ok := ParseSyslogJSON(raw); ok {
			t.Fatal("expected oversized datagram (>4 KiB) to be rejected")
		}
	})

	t.Run("missing_and_invalid_ip", func(t *testing.T) {
		cases := []string{
			`{"host":"a.example.test","status":403,"uri_cat":"other"}`,
			`{"ip":"","status":403,"uri_cat":"other"}`,
			`{"ip":"not-an-ip","status":403,"uri_cat":"other"}`,
			`{"ip":"203.0.113.7\n","status":403,"uri_cat":"other"}`,
			`{"ip":"fe80::1%eth0","status":403,"uri_cat":"other"}`,
			`no json here at all`,
			``,
			`{"ip":"203.0.113.7","port":"bad","status":403}`,
			`{"ip":"203.0.113.7","port":70000,"status":403}`,
		}
		for _, tc := range cases {
			if _, ok := ParseSyslogJSON([]byte(tc)); ok {
				t.Errorf("expected %q to be rejected", tc)
			}
		}
	})

	t.Run("truncate_uri_cat_site_host_and_strip_controls", func(t *testing.T) {
		longCat := "probe:" + strings.Repeat("x", 200)
		longSite := strings.Repeat("s", 120)
		longHost := strings.Repeat("h", 200)
		raw := fmt.Sprintf(
			`{"ip":"198.51.100.1","site":"%s\u0007","host":"%s\u001b[31m","port":"8443","status":403,"method":"G\rE\nT","uri_cat":"%s\u0000\u0007\u007f","probe":1,"limit":"REJ\tECT"}`,
			longSite,
			longHost,
			longCat,
		)
		ev, ok := ParseSyslogJSON([]byte(raw))
		if !ok {
			t.Fatal("expected datagram with long fields and escaped control chars to parse")
		}
		if len(ev.URICat) != maxURICatLen {
			t.Fatalf("expected URICat truncated to %d, got %d (%q)", maxURICatLen, len(ev.URICat), ev.URICat)
		}
		if len(ev.Site) != maxSiteLen {
			t.Fatalf("expected Site truncated to %d, got %d", maxSiteLen, len(ev.Site))
		}
		if len(ev.Host) != maxHostLen {
			t.Fatalf("expected Host truncated to %d, got %d", maxHostLen, len(ev.Host))
		}
		for _, field := range []struct {
			name string
			val  string
		}{
			{"uri_cat", ev.URICat},
			{"site", ev.Site},
			{"host", ev.Host},
			{"method", ev.Method},
			{"limit", ev.Limit},
		} {
			for _, r := range field.val {
				if r < 0x20 || r == 0x7f {
					t.Fatalf("field %s still contains control char %q", field.name, r)
				}
			}
		}
		if ev.Method != "GET" || ev.Limit != "REJECT" {
			t.Fatalf("expected control chars stripped, got method=%q limit=%q", ev.Method, ev.Limit)
		}
	})

	t.Run("trailing_garbage_rejected", func(t *testing.T) {
		raw := []byte(`{"ip":"203.0.113.7","status":403,"uri_cat":"other"} trailing`)
		if _, ok := ParseSyslogJSON(raw); ok {
			t.Fatal("expected trailing garbage after JSON object to be rejected")
		}
	})

	t.Run("prefix_at_exact_max_bytes_allowed", func(t *testing.T) {
		base := `{"ip":"203.0.113.7","status":403,"uri_cat":"other"}`
		raw := bytes.Repeat([]byte("x"), MaxDatagramBytes-len(base))
		raw = append(raw, base...)
		if len(raw) != MaxDatagramBytes {
			t.Fatalf("test setup error: len=%d", len(raw))
		}
		if _, ok := ParseSyslogJSON(raw); !ok {
			t.Fatal("expected datagram of exact MaxDatagramBytes to parse")
		}
	})
}

func TestLoadStateCalledOnlyOnStartupAndReload(t *testing.T) {
	var loadCalls atomic.Int32
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 1

	eng := NewEngine(cfg, Options{
		LoadState: func() (bool, []netip.Addr, bool) {
			loadCalls.Add(1)
			return true, []netip.Addr{netip.MustParseAddr("198.51.100.42")}, true
		},
		BanFunc: func(ip string, timeoutSec int) error { return nil },
	})

	if got := loadCalls.Load(); got != 1 {
		t.Fatalf("expected LoadState called once on startup, got %d", got)
	}

	for i := 0; i < 20; i++ {
		eng.ProcessEvent(SecEvent{
			IP:     fmt.Sprintf("203.0.113.%d", i+1),
			Site:   "app",
			Host:   "app.example.test",
			Port:   8443,
			Status: 403,
			URICat: "probe:env",
			Probe:  1,
		})
	}
	drainNow(t, eng)

	if got := loadCalls.Load(); got != 1 {
		t.Fatalf("expected zero per-event LoadState calls, got total %d", got)
	}

	if err := eng.reloadFromSources(); err != nil {
		t.Fatalf("reloadFromSources failed: %v", err)
	}
	if got := loadCalls.Load(); got != 2 {
		t.Fatalf("expected LoadState called once on reload, got total %d", got)
	}
}

func TestDegradeRulesFirewallAndWanVerified(t *testing.T) {
	t.Run("firewall_inactive_degrades_to_monitor", func(t *testing.T) {
		cfg := testV2Config("active")
		cfg.Linkage.ProbeThreshold = 1
		banCalled := false
		eng := NewEngine(cfg, Options{
			LoadState: func() (bool, []netip.Addr, bool) {
				return false, []netip.Addr{netip.MustParseAddr("198.51.100.42")}, false
			},
			BanFunc: func(ip string, timeoutSec int) error {
				banCalled = true
				return nil
			},
		})

		st := eng.Stats()
		if st.ConfiguredMode != "active" || st.EffectiveMode != "monitor" || st.DegradedReason != "firewall_inactive" {
			t.Fatalf("unexpected degraded stats: %+v", st)
		}

		banned, reason := eng.ProcessEvent(SecEvent{
			IP:     "198.51.100.77",
			Site:   "app",
			Status: 403,
			URICat: "probe:env",
			Probe:  1,
		})
		drainNow(t, eng)
		if banned || reason != "probe:env" || banCalled {
			t.Fatalf("expected monitor-only degradation, got banned=%v reason=%q banCalled=%v", banned, reason, banCalled)
		}
		bans := eng.Bans()
		if len(bans) != 1 || bans[0].Outcome != "monitor" || bans[0].Site != "app" || bans[0].Reason != "probe:env" {
			t.Fatalf("unexpected bans: %+v", bans)
		}
		if st := eng.Stats(); st.MonitorBans != 1 || st.Triggered != 0 {
			t.Fatalf("unexpected counters: %+v", st)
		}
	})

	t.Run("wan_unverified_degrades_to_monitor", func(t *testing.T) {
		cfg := testV2Config("active")
		cfg.Linkage.ProbeThreshold = 1
		banCalled := false
		eng := NewEngine(cfg, Options{
			LoadState: func() (bool, []netip.Addr, bool) {
				return true, nil, false
			},
			BanFunc: func(ip string, timeoutSec int) error {
				banCalled = true
				return nil
			},
		})

		st := eng.Stats()
		if st.ConfiguredMode != "active" || st.EffectiveMode != "monitor" || st.DegradedReason != "wan_unverified" || st.WanVerified {
			t.Fatalf("unexpected wan_unverified stats: %+v", st)
		}

		eng.ProcessEvent(SecEvent{
			IP:     "198.51.100.78",
			Site:   "app",
			Status: 403,
			URICat: "probe:env",
			Probe:  1,
		})
		drainNow(t, eng)
		if banCalled || eng.Stats().Triggered != 0 || eng.Stats().MonitorBans != 1 {
			t.Fatalf("expected monitor degrade on wan_unverified, banCalled=%v stats=%+v", banCalled, eng.Stats())
		}
	})

	t.Run("recover_to_active_via_reload_snapshot", func(t *testing.T) {
		cfg := testV2Config("active")
		cfg.Linkage.ProbeThreshold = 1
		var calls []banCall
		eng := NewEngine(cfg, Options{
			LoadState: func() (bool, []netip.Addr, bool) {
				return true, nil, false
			},
			BanFunc: func(ip string, timeoutSec int) error {
				calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
				return nil
			},
		})
		if eng.Stats().EffectiveMode != "monitor" {
			t.Fatalf("expected initial monitor degrade, got %+v", eng.Stats())
		}
		eng.ReloadSnapshot(cfg, []netip.Addr{netip.MustParseAddr("198.51.100.99")}, true, true)
		st := eng.Stats()
		if st.EffectiveMode != "active" || st.DegradedReason != "" || !st.WanVerified {
			t.Fatalf("expected recovered active stats, got %+v", st)
		}
		eng.ProcessEvent(SecEvent{IP: "203.0.113.10", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)
		if len(calls) != 1 || eng.Stats().Triggered != 1 {
			t.Fatalf("expected active ban after recovery, calls=%+v stats=%+v", calls, eng.Stats())
		}
	})
}

func TestDualWindowIsolationMonitorToActive(t *testing.T) {
	clk := newTestClock(time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC))
	cfg := testV2Config("monitor")
	cfg.Linkage.ProbeThreshold = 2

	var calls []banCall
	eng := NewEngine(cfg, Options{
		Now: clk.Now,
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
	})

	// 1 probe hit in monitor mode, then trigger monitor ban cooldown with 2nd hit.
	eng.ProcessEvent(SecEvent{IP: "198.51.100.15", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	eng.ProcessEvent(SecEvent{IP: "198.51.100.15", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	if st := eng.Stats(); st.MonitorBans != 1 || st.Triggered != 0 {
		t.Fatalf("expected 1 monitor ban, got %+v", st)
	}

	// Accumulate 1 more hit in monitor mode on a separate IP (.16) without triggering monitor ban.
	eng.ProcessEvent(SecEvent{IP: "198.51.100.16", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})

	// Switch global mode monitor -> active.
	cfg.Linkage.Mode = "active"
	eng.ReloadSnapshot(cfg, nil, true, true)

	// .16 had 1 hit in monitor; its FIRST hit in active must NOT ban (threshold=2).
	eng.ProcessEvent(SecEvent{IP: "198.51.100.16", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if len(calls) != 0 {
		t.Fatalf("monitor hit leaked into active window for .16: %+v", calls)
	}

	// .15 was in monitor cooldown; switching to active must ignore monitor cooldown
	// and still require 2 fresh active hits to ban.
	eng.ProcessEvent(SecEvent{IP: "198.51.100.15", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if len(calls) != 0 {
		t.Fatalf("single active hit should not ban .15: %+v", calls)
	}
	eng.ProcessEvent(SecEvent{IP: "198.51.100.15", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if len(calls) != 1 || calls[0].ip != "198.51.100.15" {
		t.Fatalf("expected active ban on 2nd active hit for .15, got %+v", calls)
	}

	// Second active hit for .16 now bans.
	eng.ProcessEvent(SecEvent{IP: "198.51.100.16", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if len(calls) != 2 || calls[1].ip != "198.51.100.16" {
		t.Fatalf("expected active ban on 2nd active hit for .16, got %+v", calls)
	}
}

func TestSitePolicyMatrixAndFallback(t *testing.T) {
	sites := []config.SiteConfig{
		testSite("s_inherit", "inherit", true),
		testSite("s_noprobe", "inherit", false),
		testSite("s_monitor", "monitor", true),
		testSite("s_off", "off", true),
	}

	t.Run("global_active", func(t *testing.T) {
		cfg := testV2Config("active", sites...)
		cfg.Linkage.ProbeThreshold = 1
		cfg.Linkage.BurstThreshold = 5
		var calls []banCall
		eng := NewEngine(cfg, Options{
			BanFunc: func(ip string, timeoutSec int) error {
				calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
				return nil
			},
		})

		// Unknown and empty site -> unknown_site, never tracked or banned.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.1", Site: "", Status: 403, URICat: "probe:env", Probe: 1})
		eng.ProcessEvent(SecEvent{IP: "198.51.100.2", Site: "missing_site", Status: 403, URICat: "probe:env", Probe: 1})
		// site linkage_mode=off -> site_off, never tracked or banned.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.3", Site: "s_off", Status: 403, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)
		if eng.Stats().TrackedIPs != 0 || len(calls) != 0 {
			t.Fatalf("unknown/off sites must never track or ban, stats=%+v calls=%+v", eng.Stats(), calls)
		}
		evs := eng.Events(10)
		if evs[0].Action != "site_off" || evs[1].Action != "unknown_site" || evs[2].Action != "unknown_site" {
			t.Fatalf("unexpected diagnostic actions: %+v", evs)
		}

		// site probe_block=false suppresses probe fast-ban, burst still fires.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.4", Site: "s_noprobe", Status: 404, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)
		if len(calls) != 0 {
			t.Fatalf("probe_block=false must suppress probe fast-ban, got %+v", calls)
		}
		for i := 0; i < 5; i++ {
			eng.ProcessEvent(SecEvent{IP: "198.51.100.4", Site: "s_noprobe", Status: 403, URICat: "other"})
		}
		drainNow(t, eng)
		if len(calls) != 1 || calls[0].ip != "198.51.100.4" {
			t.Fatalf("expected burst ban on s_noprobe, got %+v", calls)
		}

		// site linkage_mode=monitor records monitor ban, never invokes BanFunc.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.5", Site: "s_monitor", Status: 403, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)
		if len(calls) != 1 || eng.Stats().MonitorBans != 1 {
			t.Fatalf("expected s_monitor to record monitor ban only, calls=%+v stats=%+v", calls, eng.Stats())
		}

		// site linkage_mode=inherit + probe_block=true triggers active ban with rule ID only.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.6", Site: "s_inherit", Status: 403, URICat: "probe:env?secret=1", Probe: 1})
		drainNow(t, eng)
		if len(calls) != 2 || calls[1].ip != "198.51.100.6" {
			t.Fatalf("expected active ban on s_inherit, got %+v", calls)
		}
		if latest := eng.Bans()[0]; latest.Reason != "probe:env" || latest.Site != "s_inherit" || latest.Outcome != "banned" {
			t.Fatalf("unexpected probe ban record: %+v", latest)
		}

		// __fallback__ suppresses probe fast-ban, allows burst under global active mode.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.7", Site: FallbackSite, Status: 404, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)
		if len(calls) != 2 {
			t.Fatalf("__fallback__ must suppress probe fast-ban, got %+v", calls)
		}
		if latest := eng.Events(1)[0]; latest.Site != FallbackSite || latest.Action != "fallback" {
			t.Fatalf("expected fallback diagnostic event, got %+v", latest)
		}
		for i := 0; i < 5; i++ {
			eng.ProcessEvent(SecEvent{IP: "198.51.100.7", Site: FallbackSite, Status: 403, URICat: "other"})
		}
		drainNow(t, eng)
		if len(calls) != 3 || calls[2].ip != "198.51.100.7" {
			t.Fatalf("expected __fallback__ burst ban under global active mode, got %+v", calls)
		}
		if latest := eng.Bans()[0]; latest.Site != FallbackSite || latest.Reason != "burst:403" || latest.Outcome != "banned" {
			t.Fatalf("unexpected __fallback__ ban record: %+v", latest)
		}
	})

	t.Run("global_monitor_with_inherit_and_off", func(t *testing.T) {
		cfg := testV2Config("monitor", sites...)
		cfg.Linkage.ProbeThreshold = 1
		banCalled := false
		eng := NewEngine(cfg, Options{
			BanFunc: func(ip string, timeoutSec int) error {
				banCalled = true
				return nil
			},
		})
		eng.ProcessEvent(SecEvent{IP: "198.51.100.10", Site: "s_inherit", Status: 403, URICat: "probe:env", Probe: 1})
		eng.ProcessEvent(SecEvent{IP: "198.51.100.11", Site: "s_off", Status: 403, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)
		if banCalled || eng.Stats().MonitorBans != 1 || eng.Stats().TrackedIPs != 1 {
			t.Fatalf("unexpected global_monitor results: banCalled=%v stats=%+v", banCalled, eng.Stats())
		}
	})

	t.Run("global_off_blocks_site_monitor_escalation", func(t *testing.T) {
		cfg := testV2Config("off", sites...)
		cfg.Linkage.ProbeThreshold = 1
		eng := NewEngine(cfg, Options{
			BanFunc: func(ip string, timeoutSec int) error {
				t.Fatal("BanFunc must not be called when global mode is off")
				return nil
			},
		})
		eng.ProcessEvent(SecEvent{IP: "198.51.100.12", Site: "s_inherit", Status: 403, URICat: "probe:env", Probe: 1})
		eng.ProcessEvent(SecEvent{IP: "198.51.100.13", Site: "s_monitor", Status: 403, URICat: "probe:env", Probe: 1})
		eng.ProcessEvent(SecEvent{IP: "198.51.100.14", Site: FallbackSite, Status: 403, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)
		st := eng.Stats()
		if st.TrackedIPs != 0 || st.MonitorBans != 0 || st.Triggered != 0 {
			t.Fatalf("global off must never track or escalate site monitor, got %+v", st)
		}
	})
}

func TestProbeReasonNeverLeaksRawPath(t *testing.T) {
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 1
	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error { return nil },
	})

	cases := []struct {
		ip     string
		uriCat string
		want   string
	}{
		{"198.51.100.21", "probe:env", "probe:env"},
		{"198.51.100.22", "probe:wp_login?user=admin", "probe:wp_login"},
		{"198.51.100.23", "/.env?secret=123", "probe"},
		{"198.51.100.24", "probe:/etc/passwd", "probe"},
		{"198.51.100.25", "probe:", "probe"},
		{"198.51.100.26", "", "probe"},
	}
	for _, tc := range cases {
		_, reason := eng.ProcessEvent(SecEvent{
			IP:     tc.ip,
			Site:   "app",
			Status: 403,
			URICat: tc.uriCat,
			Probe:  1,
		})
		if reason != tc.want {
			t.Errorf("uriCat=%q: expected reason %q, got %q", tc.uriCat, tc.want, reason)
		}
	}
	drainNow(t, eng)
	for _, rec := range eng.Bans() {
		if strings.Contains(rec.Reason, "/") || strings.Contains(rec.Reason, "?") {
			t.Fatalf("ban reason leaked raw path/query: %+v", rec)
		}
	}
}

func TestExemptionsUnmapAndDynamicWAN(t *testing.T) {
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 1
	cfg.Allowlist = []string{"203.0.113.0/24", "2001:db8:cafe::/48"}

	var calls []banCall
	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
		LoadState: func() (bool, []netip.Addr, bool) {
			return true, []netip.Addr{
				netip.MustParseAddr("198.51.100.42"),
				netip.MustParseAddr("2001:db8:1::9"),
			}, true
		},
	})

	exemptIPs := []string{
		"127.0.0.1",
		"::1",
		"192.168.1.5",
		"::ffff:192.168.1.5",
		"10.0.0.2",
		"172.16.0.1",
		"169.254.1.2",
		"fe80::1",
		"fc00::1",
		"198.51.100.42",
		"::ffff:198.51.100.42",
		"2001:db8:1::9",
		"203.0.113.55",
		"2001:db8:cafe::10",
	}

	for _, ip := range exemptIPs {
		_, reason := eng.ProcessEvent(SecEvent{
			IP:     ip,
			Site:   "app",
			Host:   "app.example.test",
			Port:   8443,
			Status: 403,
			URICat: "probe:env",
			Probe:  1,
		})
		if reason != "" {
			t.Errorf("expected exempt IP %s not to trigger, got reason=%q", ip, reason)
		}
	}
	drainNow(t, eng)
	if len(calls) != 0 {
		t.Fatalf("expected 0 BanFunc calls for exempt IPs, got %+v", calls)
	}
	st := eng.Stats()
	if st.Exempted != int64(len(exemptIPs)) || len(st.WanIPs) != 2 || !st.WanVerified {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestIPv4MappedNormalizationAcrossWindowAndDedup(t *testing.T) {
	clk := newTestClock(time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC))
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 2
	cfg.Linkage.ProbeBanSec = 60
	cfg.Linkage.BurstThreshold = 5
	cfg.Linkage.BurstBanSec = 3600

	var calls []banCall
	eng := NewEngine(cfg, Options{
		Now: clk.Now,
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
	})

	// Hit 1 as IPv4-mapped IPv6, hit 2 as IPv4 -> same tracker triggers probe ban (60s).
	eng.ProcessEvent(SecEvent{IP: "::ffff:198.51.100.5", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	eng.ProcessEvent(SecEvent{IP: "198.51.100.5", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})

	// Advance past initial 60s activeBanUntil while queue has NOT drained yet;
	// a new burst (3600s) replaces the expired probe intent, including its reason.
	clk.Advance(61 * time.Second)
	for i := 0; i < 5; i++ {
		eng.ProcessEvent(SecEvent{IP: "::ffff:198.51.100.5", Site: "app", Status: 403, URICat: "other"})
	}

	drainNow(t, eng)
	if len(calls) != 1 {
		t.Fatalf("expected deduplicated single BanFunc call, got %+v", calls)
	}
	if calls[0].ip != "198.51.100.5" || calls[0].timeout != 3600 {
		t.Fatalf("expected normalized IP and max timeout 3600, got %+v", calls[0])
	}
	if eng.Stats().TrackedIPs != 1 {
		t.Fatalf("expected 1 tracked IP after normalization, got %d", eng.Stats().TrackedIPs)
	}
	expectedExp := clk.Now().Unix() + 3600
	if got := eng.Bans()[0].Reason; got != "burst:403" {
		t.Fatalf("expired probe reason carried over: %s", got)
	}
	if got := eng.Bans()[0].ExpiresAt; got != expectedExp {
		t.Fatalf("expected coalesced ExpiresAt=%d, got %d", expectedExp, got)
	}
}

func TestBanQueueOverflowAndNonBlocking(t *testing.T) {
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 1

	blockCh := make(chan struct{})
	var callCount atomic.Int32
	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error {
			callCount.Add(1)
			<-blockCh
			return nil
		},
	})

	// ProcessEvent must never block even though BanFunc blocks forever until blockCh closes.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < BanQueueCap+10; i++ {
			ip := fmt.Sprintf("2001:db8:2::%x", i+1)
			eng.ProcessEvent(SecEvent{
				IP:     ip,
				Site:   "app",
				Status: 403,
				URICat: "probe:env",
				Probe:  1,
			})
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ProcessEvent blocked waiting on BanFunc")
	}

	if callCount.Load() != 0 {
		t.Fatalf("expected BanFunc not invoked synchronously in ProcessEvent, got %d", callCount.Load())
	}
	st := eng.Stats()
	if st.DroppedQueue != 10 {
		t.Fatalf("expected DroppedQueue=10, got %d", st.DroppedQueue)
	}
	queueFullCount := 0
	for _, ev := range eng.Events(500) {
		if ev.Action == "queue_full" {
			queueFullCount++
		}
	}
	if queueFullCount != 10 {
		t.Fatalf("expected 10 queue_full events, got %d", queueFullCount)
	}

	close(blockCh)
	drainNow(t, eng)
	if got := eng.Stats().Triggered; got != BanQueueCap {
		t.Fatalf("expected Triggered=%d after drain, got %d", BanQueueCap, got)
	}
}

func TestClearBanCancelsQueuedAndRacesInFlight(t *testing.T) {
	t.Run("clear_ban_cancels_queued_intent", func(t *testing.T) {
		cfg := testV2Config("active")
		cfg.Linkage.ProbeThreshold = 1
		banCalled := false
		eng := NewEngine(cfg, Options{
			BanFunc: func(ip string, timeoutSec int) error {
				banCalled = true
				return nil
			},
		})

		eng.ProcessEvent(SecEvent{IP: "198.51.100.50", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
		eng.ClearBan("198.51.100.50")
		drainNow(t, eng)

		if banCalled {
			t.Fatal("ClearBan failed to cancel queued ban intent")
		}
		if st := eng.Stats(); st.Triggered != 0 {
			t.Fatalf("expected Triggered=0, got %d", st.Triggered)
		}
		bans := eng.Bans()
		if len(bans) != 1 || bans[0].Outcome != "unbanned" || bans[0].IP != "198.51.100.50" {
			t.Fatalf("expected unbanned record, got %+v", bans)
		}

		// Subsequent violation after ClearBan enqueues and bans cleanly.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.50", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)
		if !banCalled || eng.Stats().Triggered != 1 {
			t.Fatalf("expected fresh violation after ClearBan to ban, banCalled=%v stats=%+v", banCalled, eng.Stats())
		}
	})

	t.Run("clear_ban_during_in_flight_prevents_commit_and_stale_rollback", func(t *testing.T) {
		clk := newTestClock(time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC))
		cfg := testV2Config("active")
		cfg.Linkage.ProbeThreshold = 1

		firstEntered := make(chan struct{})
		releaseFirst := make(chan struct{})
		var mu sync.Mutex
		callNum := 0

		eng := NewEngine(cfg, Options{
			Now: clk.Now,
			BanFunc: func(ip string, timeoutSec int) error {
				mu.Lock()
				callNum++
				n := callNum
				mu.Unlock()
				if n == 1 {
					close(firstEntered)
					<-releaseFirst
					return errors.New("stale failure")
				}
				return nil
			},
		})

		eng.ProcessEvent(SecEvent{IP: "198.51.100.55", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
		drainDone := make(chan error, 1)
		go func() {
			drainDone <- eng.DrainBanQueue(context.Background())
		}()

		<-firstEntered
		eng.ClearBan("198.51.100.55")
		// Enqueue same-second re-ban while first BanFunc is still blocked.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.55", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})

		close(releaseFirst)
		if err := <-drainDone; err != nil {
			t.Fatalf("DrainBanQueue failed: %v", err)
		}

		// Cooldown from the second ban must not be clobbered by stale failure.
		eng.ProcessEvent(SecEvent{IP: "198.51.100.55", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
		drainNow(t, eng)

		st := eng.Stats()
		if st.Triggered != 1 || st.BanErrors != 0 {
			t.Fatalf("expected Triggered=1 BanErrors=0 after stale race, got %+v", st)
		}
		if len(eng.Bans()) != 2 || eng.Bans()[0].Outcome != "banned" || eng.Bans()[1].Outcome != "unbanned" {
			t.Fatalf("unexpected ban records: %+v", eng.Bans())
		}
	})
}

func TestWorkerRevalidatesAfterFirewallLock(t *testing.T) {
	for _, tc := range []struct {
		change string
		action string
	}{
		{"unban_and_requeue", "ban_cleared"},
		{"monitor", "ban_skipped"},
		{"site_monitor", "ban_skipped"},
		{"site_disabled", "ban_skipped"},
		{"site_probe_disabled", "ban_skipped"},
		{"threshold", "ban_skipped"},
		{"burst_status", "ban_skipped"},
		{"allowlist", "ban_skipped"},
		{"wan", "ban_skipped"},
		{"expired", "ban_skipped"},
		{"remaining", "ban"},
	} {
		t.Run(tc.change, func(t *testing.T) {
			clk := newTestClock(time.Unix(1000, 0))
			cfg := testV2Config("active")
			cfg.Linkage.ProbeThreshold = 1
			cfg.Linkage.ProbeBanSec = 60
			ev := SecEvent{IP: "198.51.100.55", Site: "app", Status: 403, Probe: 1}
			if tc.change == "burst_status" {
				ev.Probe = 0
				cfg.Linkage.BurstThreshold = 1
			}

			// Hold the same lock that protects unban until the worker has
			// dequeued its intent and is waiting to perform the actual write.
			var firewall sync.Mutex
			firewall.Lock()
			waiting := make(chan struct{})
			var first sync.Once
			var writes []banCall
			eng := NewEngine(cfg, Options{
				Now: clk.Now,
				AcquireBanLock: func() func() {
					first.Do(func() { close(waiting) })
					firewall.Lock()
					return firewall.Unlock
				},
				BanFunc: func(ip string, timeoutSec int) error {
					if firewall.TryLock() {
						firewall.Unlock()
						t.Error("firewall write outside lock")
					}
					writes = append(writes, banCall{ip, timeoutSec})
					return nil
				},
			})
			eng.ProcessEvent(ev)
			done := make(chan struct{})
			go func() {
				defer close(done)
				eng.executeOneBan()
			}()
			select {
			case <-waiting:
			case <-time.After(2 * time.Second):
				firewall.Unlock()
				t.Fatal("worker never requested firewall lock")
			}
			if !eng.mu.TryLock() {
				firewall.Unlock()
				t.Fatal("worker blocks unban IPC while waiting on firewall lock")
			}
			eng.mu.Unlock()
			var wan []netip.Addr
			switch tc.change {
			case "unban_and_requeue":
				eng.ClearBan(ev.IP)
				eng.ProcessEvent(ev)
			case "monitor":
				cfg.Linkage.Mode = "monitor"
			case "site_monitor":
				cfg.Sites[0].LinkageMode = "monitor"
			case "site_disabled":
				cfg.Sites[0].Enabled = false
			case "site_probe_disabled":
				cfg.Sites[0].ProbeBlock = false
			case "threshold":
				cfg.Linkage.ProbeThreshold++
			case "burst_status":
				cfg.Linkage.BurstStatuses = []int{401}
			case "allowlist":
				cfg.Allowlist = []string{"198.51.100.0/24"}
			case "wan":
				wan = []netip.Addr{netip.MustParseAddr(ev.IP)}
			case "expired":
				clk.Advance(60 * time.Second)
			case "remaining":
				clk.Advance(59 * time.Second)
			}
			eng.ReloadSnapshot(cfg, wan, true, true)
			firewall.Unlock()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("worker did not finish after lock release")
			}
			if got := eng.Events(1); len(got) != 1 || got[0].Action != tc.action {
				t.Fatalf("expected %s, got %+v", tc.action, got)
			}
			if tc.change == "remaining" {
				if len(writes) != 1 || writes[0] != (banCall{ev.IP, 1}) || eng.Bans()[0].ExpiresAt != 1060 {
					t.Fatalf("expected one second left, writes=%v bans=%v", writes, eng.Bans())
				}
				return
			}
			if st := eng.Stats(); len(writes) != 0 || st.Triggered != 0 || st.BanErrors != 0 {
				t.Fatalf("stale intent wrote or counted: writes=%v stats=%+v", writes, st)
			}
			if tc.change == "unban_and_requeue" {
				drainNow(t, eng)
				if len(writes) != 1 || eng.Stats().Triggered != 1 || len(eng.Bans()) != 2 || eng.Bans()[1].Outcome != "unbanned" {
					t.Fatalf("fresh intent lost: writes=%v bans=%v", writes, eng.Bans())
				}
			} else if len(eng.Bans()) != 0 {
				t.Fatalf("unexpected ban records: %+v", eng.Bans())
			}
		})
	}
}

func TestBanFuncErrorRecordsFailedAndAllowsRetry(t *testing.T) {
	clk := newTestClock(time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC))
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 2

	attempts := 0
	eng := NewEngine(cfg, Options{
		Now: clk.Now,
		BanFunc: func(ip string, timeoutSec int) error {
			attempts++
			if attempts == 1 {
				return errors.New("nft unavailable")
			}
			return nil
		},
	})

	eng.ProcessEvent(SecEvent{IP: "198.51.100.12", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	eng.ProcessEvent(SecEvent{IP: "198.51.100.12", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)

	st := eng.Stats()
	if st.Triggered != 0 || st.BanErrors != 1 {
		t.Fatalf("expected Triggered=0 BanErrors=1, got %+v", st)
	}
	bans := eng.Bans()
	if len(bans) != 1 || bans[0].Outcome != "failed" || bans[0].ExpiresAt != 0 || bans[0].Reason != "probe:env" {
		t.Fatalf("unexpected failed ban record: %+v", bans)
	}
	if ev := eng.Events(1)[0]; ev.Action != "ban_error" {
		t.Fatalf("expected ban_error event, got %+v", ev)
	}

	// Cooldown was reset to 0, so a fresh threshold window retries and succeeds.
	eng.ProcessEvent(SecEvent{IP: "198.51.100.12", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	eng.ProcessEvent(SecEvent{IP: "198.51.100.12", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)

	st = eng.Stats()
	if attempts != 2 || st.Triggered != 1 || st.BanErrors != 1 {
		t.Fatalf("unexpected post-retry state: attempts=%d stats=%+v", attempts, st)
	}
	if eng.Bans()[0].Outcome != "banned" {
		t.Fatalf("expected newest ban record outcome=banned, got %+v", eng.Bans()[0])
	}
}

func TestWorkerRechecksSnapshotBeforeBan(t *testing.T) {
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 1
	banCalled := false
	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error {
			banCalled = true
			return nil
		},
	})

	eng.ProcessEvent(SecEvent{IP: "198.51.100.66", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	// Degrade snapshot before worker drains.
	eng.ReloadSnapshot(cfg, nil, false, true)
	drainNow(t, eng)

	if banCalled || eng.Stats().Triggered != 0 {
		t.Fatalf("worker should skip queued ban after degrade, banCalled=%v stats=%+v", banCalled, eng.Stats())
	}
	if ev := eng.Events(1)[0]; ev.Action != "ban_skipped" {
		t.Fatalf("expected ban_skipped event, got %+v", ev)
	}
}

func TestMemoryCaps(t *testing.T) {
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 1

	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error { return nil },
	})

	total := MaxTrackedIPs + 500
	for i := 0; i < total; i++ {
		// Distinct RFC 3849 synthetic IPv6 addresses.
		ip := fmt.Sprintf("2001:db8:10:%x::%x", i>>12, i&0xfff)
		eng.ProcessEvent(SecEvent{
			IP:     ip,
			Site:   "app",
			Host:   "app.example.test",
			Port:   8443,
			Status: 403,
			URICat: "probe:env",
			Probe:  1,
		})
		if i%BanQueueCap == 0 {
			drainNow(t, eng)
		}
	}
	drainNow(t, eng)

	st := eng.Stats()
	if st.TrackedIPs != MaxTrackedIPs {
		t.Fatalf("expected TrackedIPs=%d at saturation, got %d", MaxTrackedIPs, st.TrackedIPs)
	}
	if got := len(eng.Events(1000)); got != EventRingCap {
		t.Fatalf("expected %d events, got %d", EventRingCap, got)
	}
	if got := len(eng.Bans()); got != BanRingCap {
		t.Fatalf("expected %d bans, got %d", BanRingCap, got)
	}
}

func TestProbeAndBurstWindows(t *testing.T) {
	clk := newTestClock(time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC))
	cfg := testV2Config("active")

	var calls []banCall
	eng := NewEngine(cfg, Options{
		Now: clk.Now,
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
	})

	// Probe hit 1 does not trigger.
	eng.ProcessEvent(SecEvent{IP: "198.51.100.10", Site: "app", Host: "a.example.test", Port: 8443, Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if len(calls) != 0 {
		t.Fatal("first probe hit should not ban with threshold=2")
	}
	clk.Advance(30 * time.Second)
	eng.ProcessEvent(SecEvent{IP: "198.51.100.10", Site: "app", Host: "a.example.test", Port: 8443, Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if len(calls) != 1 || calls[0].ip != "198.51.100.10" || calls[0].timeout != cfg.Linkage.ProbeBanSec {
		t.Fatalf("unexpected ban call: %+v", calls)
	}
	if eng.Bans()[0].Reason != "probe:env" {
		t.Fatalf("unexpected reason: %+v", eng.Bans()[0])
	}

	// Cooldown suppresses duplicate ban calls.
	clk.Advance(10 * time.Second)
	for i := 0; i < 5; i++ {
		eng.ProcessEvent(SecEvent{IP: "198.51.100.10", Site: "app", Host: "a.example.test", Port: 8443, Status: 403, URICat: "probe:env", Probe: 1})
	}
	drainNow(t, eng)
	if len(calls) != 1 {
		t.Fatalf("expected cooldown to keep BanFunc count at 1, got %d", len(calls))
	}

	// Probe hit outside window does not pair with expired hit.
	eng.ProcessEvent(SecEvent{IP: "198.51.100.11", Site: "app", Status: 404, URICat: "probe:env", Probe: 1})
	clk.Advance(61 * time.Second)
	eng.ProcessEvent(SecEvent{IP: "198.51.100.11", Site: "app", Status: 404, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if len(calls) != 1 {
		t.Fatalf("probe hit after window expired should not ban, got %+v", calls)
	}

	// Burst: 19 hits of 403 do not ban, 20th bans.
	for i := 0; i < 19; i++ {
		eng.ProcessEvent(SecEvent{IP: "198.51.100.20", Site: "app", Status: 403, URICat: "api"})
	}
	drainNow(t, eng)
	if len(calls) != 1 {
		t.Fatalf("19 hits should not ban, got %+v", calls)
	}
	eng.ProcessEvent(SecEvent{IP: "198.51.100.20", Site: "app", Status: 403, URICat: "api"})
	drainNow(t, eng)
	if len(calls) != 2 || calls[1].ip != "198.51.100.20" || eng.Bans()[0].Reason != "burst:403" {
		t.Fatalf("expected burst:403 ban, calls=%+v ban=%+v", calls, eng.Bans()[0])
	}

	// 404 ignored by default; reloading BurstStatuses enables it.
	for i := 0; i < 25; i++ {
		eng.ProcessEvent(SecEvent{IP: "198.51.100.30", Site: "app", Status: 404, URICat: "missing"})
	}
	drainNow(t, eng)
	if len(calls) != 2 {
		t.Fatalf("404 should be ignored by default, got %+v", calls)
	}
	cfg.Linkage.BurstStatuses = []int{401, 403, 404, 429, 444}
	eng.ReloadSnapshot(cfg, nil, true, true)
	for i := 0; i < 20; i++ {
		eng.ProcessEvent(SecEvent{IP: "198.51.100.30", Site: "app", Status: 404, URICat: "missing"})
	}
	drainNow(t, eng)
	if len(calls) != 3 || eng.Bans()[0].Reason != "burst:404" {
		t.Fatalf("expected burst:404 ban, calls=%+v ban=%+v", calls, eng.Bans()[0])
	}
}

func TestIPCProtocolPipeV2(t *testing.T) {
	dir := t.TempDir()
	uciPath := filepath.Join(dir, "guardlab")
	uciContent := `config guardlab 'main'
	option enabled '1'
	list allowlist '198.51.100.88/32'

config linkage 'linkage'
	option mode 'active'
	option probe_threshold '1'

config site 'app'
	option enabled '1'
	option access_scope 'public'
	option linkage_mode 'inherit'
	option probe_block '1'
`
	if err := os.WriteFile(uciPath, []byte(uciContent), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 1
	var loadStateCalls atomic.Int32
	eng := NewEngine(cfg, Options{
		UCIPath: uciPath,
		BanFunc: func(ip string, timeoutSec int) error { return nil },
		LoadState: func() (bool, []netip.Addr, bool) {
			loadStateCalls.Add(1)
			return true, []netip.Addr{netip.MustParseAddr("198.51.100.90")}, true
		},
	})

	eng.ProcessEvent(SecEvent{IP: "198.51.100.40", Site: "app", Host: "a.example.test", Port: 8443, Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)

	send := func(req string) map[string]any {
		t.Helper()
		server, client := net.Pipe()
		defer client.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			eng.handleIPCConn(server)
		}()
		if _, err := client.Write([]byte(req + "\n")); err != nil {
			t.Fatalf("write failed: %v", err)
		}
		line, err := bufio.NewReader(client).ReadBytes('\n')
		if err != nil {
			t.Fatalf("read failed for %q: %v", req, err)
		}
		_ = client.Close()
		<-done
		var resp map[string]any
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("invalid JSON response %q: %v", string(line), err)
		}
		return resp
	}

	r := send(`{"op":"stats"}`)
	if r["ok"] != true {
		t.Fatalf("stats failed: %+v", r)
	}
	stMap := r["stats"].(map[string]any)
	if stMap["triggered"].(float64) != 1 || stMap["effective_mode"].(string) != "active" || stMap["wan_verified"].(bool) != true {
		t.Fatalf("unexpected V2 stats map: %+v", stMap)
	}
	if stMap["started_at"].(string) == "" {
		t.Fatalf("expected non-empty started_at in stats: %+v", stMap)
	}

	r = send(`{"op":"events","limit":10}`)
	if r["ok"] != true || len(r["events"].([]any)) != 1 {
		t.Fatalf("events unexpected: %+v", r)
	}

	r = send(`{"op":"bans"}`)
	if r["ok"] != true || len(r["bans"].([]any)) != 1 {
		t.Fatalf("bans unexpected: %+v", r)
	}

	r = send(`{"op":"unban","ip":"198.51.100.40"}`)
	if r["ok"] != true {
		t.Fatalf("unban failed: %+v", r)
	}
	eng.ProcessEvent(SecEvent{IP: "198.51.100.40", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if eng.Stats().Triggered != 2 {
		t.Fatalf("expected IP to re-ban after IPC unban, stats=%+v", eng.Stats())
	}

	if r = send(`{"op":"unban","ip":"not-an-ip"}`); r["ok"] != false {
		t.Fatalf("expected invalid unban IP to return ok=false, got %+v", r)
	}

	r = send(`{"op":"reload"}`)
	if r["ok"] != true {
		t.Fatalf("reload failed: %+v", r)
	}
	if loadStateCalls.Load() != 2 {
		t.Fatalf("expected LoadState called on startup and reload only, got %d", loadStateCalls.Load())
	}
	eng.ProcessEvent(SecEvent{IP: "198.51.100.88", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if eng.Stats().Triggered != 2 {
		t.Fatalf("expected reloaded allowlist IP not to ban, stats=%+v", eng.Stats())
	}

	if r = send(`{"op":"bogus"}`); r["ok"] != false {
		t.Fatalf("expected unknown op error, got %+v", r)
	}
	if r = send(`{not-json`); r["ok"] != false {
		t.Fatalf("expected malformed JSON error, got %+v", r)
	}
}

func TestBenignEventsDoNotAllocateOrEvictTrackers(t *testing.T) {
	cfg := testV2Config("active")
	cfg.Linkage.ProbeThreshold = 2

	var calls []banCall
	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
	})

	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("2001:db8:20::%x", i+1)
		eng.ProcessEvent(SecEvent{IP: ip, Site: "app", Status: 404, URICat: "missing"})
		eng.ProcessEvent(SecEvent{IP: ip, Site: "app", Status: 502, URICat: "backend"})
	}
	if got := eng.Stats().TrackedIPs; got != 0 {
		t.Fatalf("expected 0 trackers for benign events, got %d", got)
	}
	if got := len(eng.Events(200)); got != 100 {
		t.Fatalf("expected benign events recorded in ring buffer, got %d", got)
	}

	for i := 0; i < MaxTrackedIPs; i++ {
		ip := fmt.Sprintf("2001:db8:30:%x::%x", i>>12, i&0xfff)
		eng.ProcessEvent(SecEvent{IP: ip, Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	}
	for i := 0; i < 500; i++ {
		ip := fmt.Sprintf("2001:db8:40::%x", i+1)
		eng.ProcessEvent(SecEvent{IP: ip, Site: "app", Status: 404, URICat: "static"})
		eng.ProcessEvent(SecEvent{IP: ip, Site: "app", Status: 500, URICat: "err"})
	}

	eng.ProcessEvent(SecEvent{IP: "2001:db8:30:0::0", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	drainNow(t, eng)
	if len(calls) != 1 || calls[0].ip != "2001:db8:30::" {
		t.Fatalf("expected oldest attacker not evicted by benign events, got %+v", calls)
	}
}

func TestCloseActiveIPCConnsUnblocksHandler(t *testing.T) {
	eng := NewEngine(testV2Config("active"), Options{})
	server, client := net.Pipe()
	defer client.Close()

	eng.ipcMu.Lock()
	eng.ipcConns[server] = struct{}{}
	eng.ipcMu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.handleIPCConn(server)
	}()

	start := time.Now()
	eng.closeActiveIPCConns()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("handleIPCConn took too long to exit after closeActiveIPCConns: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for handleIPCConn to exit after closeActiveIPCConns")
	}
}

func TestNowSampledUnderMutex(t *testing.T) {
	var eng *Engine
	lockHeld := false
	eng = NewEngine(testV2Config("active"), Options{
		Now: func() time.Time {
			if eng != nil {
				if eng.mu.TryLock() {
					eng.mu.Unlock()
					lockHeld = false
				} else {
					lockHeld = true
				}
			}
			return time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
		},
	})

	eng.ProcessEvent(SecEvent{IP: "198.51.100.99", Site: "app", Status: 403, URICat: "probe:env", Probe: 1})
	if !lockHeld {
		t.Fatal("expected e.now() to be called while holding e.mu")
	}
}
