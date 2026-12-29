package watch

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestParseSyslogEdgeCases(t *testing.T) {
	t.Run("rfc3164_prefix_string_port", func(t *testing.T) {
		raw := []byte(`<134>Dec 29 22:00:00 guardlab_sec: {"ip":"203.0.113.7","host":"app.example.com","port":"8443","status":403,"method":"GET","uri":"/.env","probe":1,"limit":"PASSED"}`)
		ev, ok := ParseSyslogJSON(raw)
		if !ok {
			t.Fatal("expected valid RFC3164 datagram to parse")
		}
		if ev.IP != "203.0.113.7" || ev.Host != "app.example.com" || ev.Port != 8443 || ev.Status != 403 || ev.Method != "GET" || ev.URI != "/.env" || ev.Probe != 1 || ev.Limit != "PASSED" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	})

	t.Run("rfc5424_prefix_unmap_ipv4_numeric_port", func(t *testing.T) {
		raw := []byte(`<134>1 2026-12-29T22:00:00Z router nginx 1234 - - {"ip":"::ffff:192.168.18.5","host":"nas.example.com","port":9443,"status":401,"method":"POST","uri":"/login","probe":0,"limit":"REJECTED"}` + "\n\x00")
		ev, ok := ParseSyslogJSON(raw)
		if !ok {
			t.Fatal("expected valid RFC5424 datagram to parse")
		}
		if ev.IP != "192.168.18.5" {
			t.Fatalf("expected unmapped IP 192.168.18.5, got %q", ev.IP)
		}
		if ev.Port != 9443 || ev.Status != 401 || ev.Limit != "REJECTED" {
			t.Fatalf("unexpected fields: %+v", ev)
		}
	})

	t.Run("truncated_json", func(t *testing.T) {
		raw := []byte(`<134>Dec 29 22:00:00 guardlab_sec: {"ip":"203.0.113.7","uri":"/.en`)
		if _, ok := ParseSyslogJSON(raw); ok {
			t.Fatal("expected truncated JSON to be rejected")
		}
	})

	t.Run("oversized_datagram", func(t *testing.T) {
		pad := strings.Repeat("a", MaxDatagramBytes)
		raw := []byte(`{"ip":"203.0.113.7","uri":"/` + pad + `"}`)
		if len(raw) <= MaxDatagramBytes {
			t.Fatalf("test setup error: payload len %d <= %d", len(raw), MaxDatagramBytes)
		}
		if _, ok := ParseSyslogJSON(raw); ok {
			t.Fatal("expected oversized datagram (>4 KiB) to be rejected")
		}
	})

	t.Run("missing_and_invalid_ip", func(t *testing.T) {
		cases := []string{
			`{"host":"a.example.com","status":403,"uri":"/"}`,
			`{"ip":"","status":403,"uri":"/"}`,
			`{"ip":"not-an-ip","status":403,"uri":"/"}`,
			`{"ip":"203.0.113.7\n","status":403,"uri":"/"}`,
			`{"ip":"fe80::1%eth0","status":403,"uri":"/"}`,
			`no json here at all`,
			``,
			`{"ip":"203.0.113.7","port":"bad","status":403,"uri":"/"}`,
			`{"ip":"203.0.113.7","port":70000,"status":403,"uri":"/"}`,
		}
		for _, tc := range cases {
			if _, ok := ParseSyslogJSON([]byte(tc)); ok {
				t.Errorf("expected %q to be rejected", tc)
			}
		}
	})

	t.Run("truncate_uri_host_and_strip_controls", func(t *testing.T) {
		longURI := "/" + strings.Repeat("x", 499)
		longHost := strings.Repeat("h", 200)
		raw := fmt.Sprintf(
			`{"ip":"198.51.100.1","host":"%s\u001b[31m","port":"8443","status":403,"method":"G\rE\nT","uri":"%s\u0000\u0007\u007f","probe":1,"limit":"REJ\tECT"}`,
			longHost,
			longURI,
		)
		ev, ok := ParseSyslogJSON([]byte(raw))
		if !ok {
			t.Fatal("expected datagram with long URI and escaped control chars to parse")
		}
		if len(ev.URI) != 160 {
			t.Fatalf("expected URI truncated to 160, got %d (%q)", len(ev.URI), ev.URI)
		}
		if len(ev.Host) != 128 {
			t.Fatalf("expected Host truncated to 128, got %d", len(ev.Host))
		}
		for _, field := range []struct {
			name string
			val  string
		}{
			{"uri", ev.URI},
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
		raw := []byte(`{"ip":"203.0.113.7","status":403,"uri":"/"} trailing`)
		if _, ok := ParseSyslogJSON(raw); ok {
			t.Fatal("expected trailing garbage after JSON object to be rejected")
		}
	})

	t.Run("prefix_at_exact_max_bytes_allowed", func(t *testing.T) {
		base := `{"ip":"203.0.113.7","status":403,"uri":"/"}`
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

func TestExemptionsUnmapAndDynamicWAN(t *testing.T) {
	cfg := config.Default()
	cfg.Linkage.ProbeThreshold = 1
	cfg.Allowlist = []string{"203.0.113.0/24", "2001:db8:cafe::/48"}

	var calls []banCall
	wanIPs := []netip.Addr{
		netip.MustParseAddr("198.51.100.42"),
		netip.MustParseAddr("2001:db8:1::9"),
	}

	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
		LoadWanIPs: func() []netip.Addr {
			return wanIPs
		},
	})

	exemptIPs := []string{
		"127.0.0.1",
		"::1",
		"192.168.18.5",
		"::ffff:192.168.18.5",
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
		banned, reason := eng.ProcessEvent(SecEvent{
			IP:     ip,
			Host:   "app.example.com",
			Port:   8443,
			Status: 403,
			URI:    "/.env",
			Probe:  1,
		})
		if banned || reason != "" {
			t.Errorf("expected exempt IP %s not to ban, got banned=%v reason=%q", ip, banned, reason)
		}
	}

	if len(calls) != 0 {
		t.Fatalf("expected 0 BanFunc calls for exempt IPs, got %+v", calls)
	}
	st := eng.Stats()
	if st.Exempted != int64(len(exemptIPs)) {
		t.Fatalf("expected Exempted=%d, got %d", len(exemptIPs), st.Exempted)
	}
	if len(st.WanIPs) != 2 {
		t.Fatalf("expected 2 WanIPs in stats, got %v", st.WanIPs)
	}

	// Non-exempt public IP should still ban.
	banned, reason := eng.ProcessEvent(SecEvent{
		IP:     "198.51.100.99",
		Host:   "app.example.com",
		Port:   8443,
		Status: 403,
		URI:    "/.env",
		Probe:  1,
	})
	if !banned || reason != "probe:/.env" {
		t.Fatalf("expected non-exempt IP to ban with probe:/.env, got banned=%v reason=%q", banned, reason)
	}
	if len(calls) != 1 || calls[0].ip != "198.51.100.99" {
		t.Fatalf("unexpected BanFunc calls: %+v", calls)
	}
}

func TestProbeAndBurstWindows(t *testing.T) {
	clk := newTestClock(time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC))
	cfg := config.Default()

	var calls []banCall
	eng := NewEngine(cfg, Options{
		Now: clk.Now,
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
	})

	// Probe hit 1 does not ban.
	if banned, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.10", Host: "a.example.com", Port: 8443, Status: 403, URI: "/.env", Probe: 1}); banned {
		t.Fatal("first probe hit should not ban with threshold=2")
	}
	clk.Advance(30 * time.Second)
	// Probe hit 2 within 60s bans with probe:/.env.
	banned, reason := eng.ProcessEvent(SecEvent{IP: "198.51.100.10", Host: "a.example.com", Port: 8443, Status: 403, URI: "/.env", Probe: 1})
	if !banned || reason != "probe:/.env" {
		t.Fatalf("expected probe:/.env ban, got banned=%v reason=%q", banned, reason)
	}
	if len(calls) != 1 || calls[0].ip != "198.51.100.10" || calls[0].timeout != cfg.Linkage.ProbeBanSec {
		t.Fatalf("unexpected ban call: %+v", calls)
	}

	// Cooldown suppresses duplicate ban calls.
	clk.Advance(10 * time.Second)
	for i := 0; i < 5; i++ {
		if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.10", Host: "a.example.com", Port: 8443, Status: 403, URI: "/.env", Probe: 1}); b {
			t.Fatal("expected cooldown to suppress duplicate ban")
		}
	}
	if len(calls) != 1 {
		t.Fatalf("expected cooldown to keep BanFunc count at 1, got %d", len(calls))
	}

	// Probe hit outside window does not pair with expired hit.
	if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.11", Status: 404, URI: "/.env", Probe: 1}); b {
		t.Fatal("first probe hit for .11 should not ban")
	}
	clk.Advance(61 * time.Second)
	if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.11", Status: 404, URI: "/.env", Probe: 1}); b {
		t.Fatal("probe hit after window expired should not ban")
	}

	// Burst: 19 hits of 403 do not ban, 20th bans.
	for i := 0; i < 19; i++ {
		if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.20", Status: 403, URI: "/api"}); b {
			t.Fatalf("hit %d of 403 should not ban", i+1)
		}
	}
	banned, reason = eng.ProcessEvent(SecEvent{IP: "198.51.100.20", Status: 403, URI: "/api"})
	if !banned || reason != "burst:403" {
		t.Fatalf("expected 20th 403 hit to ban with burst:403, got banned=%v reason=%q", banned, reason)
	}
	if len(calls) != 2 || calls[1].ip != "198.51.100.20" || calls[1].timeout != cfg.Linkage.BurstBanSec {
		t.Fatalf("unexpected second ban call: %+v", calls)
	}

	// 404 is ignored by default.
	for i := 0; i < 25; i++ {
		if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.30", Status: 404, URI: "/missing"}); b {
			t.Fatalf("404 should be ignored by default (hit %d)", i+1)
		}
	}

	// Adding 404 to BurstStatuses causes 20th 404 hit to ban.
	cfg.Linkage.BurstStatuses = []int{401, 403, 404, 429, 444}
	eng.ReloadConfig(cfg, nil)
	for i := 0; i < 19; i++ {
		if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.30", Status: 404, URI: "/missing"}); b {
			t.Fatalf("404 hit %d should not ban yet", i+1)
		}
	}
	banned, reason = eng.ProcessEvent(SecEvent{IP: "198.51.100.30", Status: 404, URI: "/missing"})
	if !banned || reason != "burst:404" {
		t.Fatalf("expected 20th 404 hit to ban with burst:404, got banned=%v reason=%q", banned, reason)
	}
}

func TestMonitorOnlyWhenFirewallDisabled(t *testing.T) {
	cfg := config.Default()
	cfg.Linkage.ProbeThreshold = 1

	banCalled := false
	eng := NewEngine(cfg, Options{
		FirewallEnabled: func() bool { return false },
		BanFunc: func(ip string, timeoutSec int) error {
			banCalled = true
			return nil
		},
	})

	banned, reason := eng.ProcessEvent(SecEvent{
		IP:     "198.51.100.77",
		Host:   "app.example.com",
		Port:   8443,
		Status: 403,
		URI:    "/.env",
		Probe:  1,
	})
	if banned {
		t.Fatal("expected banned=false in monitor_only mode")
	}
	if reason != "probe:/.env" {
		t.Fatalf("expected reason=probe:/.env, got %q", reason)
	}
	if banCalled {
		t.Fatal("BanFunc must never be invoked when FirewallEnabled() is false")
	}

	bans := eng.Bans()
	if len(bans) != 1 || !bans[0].MonitorOnly || bans[0].IP != "198.51.100.77" || bans[0].Reason != "probe:/.env" {
		t.Fatalf("unexpected ban records: %+v", bans)
	}
	st := eng.Stats()
	if !st.MonitorOnly || st.MonitorBans != 1 || st.Triggered != 0 {
		t.Fatalf("unexpected stats in monitor_only mode: %+v", st)
	}
}

func TestMemoryCaps(t *testing.T) {
	cfg := config.Default()
	cfg.Linkage.ProbeThreshold = 1

	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error { return nil },
	})

	total := MaxTrackedIPs + 500
	for i := 0; i < total; i++ {
		// Distinct public IPs in 45.0.0.0/8 to avoid special-purpose ranges.
		ip := fmt.Sprintf("45.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		eng.ProcessEvent(SecEvent{
			IP:     ip,
			Host:   "app.example.com",
			Port:   8443,
			Status: 403,
			URI:    "/.env",
			Probe:  1,
		})
	}

	st := eng.Stats()
	if st.TrackedIPs > MaxTrackedIPs {
		t.Fatalf("TrackedIPs %d exceeds cap %d", st.TrackedIPs, MaxTrackedIPs)
	}
	if st.TrackedIPs != MaxTrackedIPs {
		t.Fatalf("expected TrackedIPs=%d at saturation, got %d", MaxTrackedIPs, st.TrackedIPs)
	}

	events := eng.Events(1000)
	if len(events) > EventRingCap {
		t.Fatalf("Events returned %d entries > cap %d", len(events), EventRingCap)
	}
	if len(events) != EventRingCap {
		t.Fatalf("expected %d events, got %d", EventRingCap, len(events))
	}

	bans := eng.Bans()
	if len(bans) > BanRingCap {
		t.Fatalf("Bans returned %d entries > cap %d", len(bans), BanRingCap)
	}
	if len(bans) != BanRingCap {
		t.Fatalf("expected %d bans, got %d", BanRingCap, len(bans))
	}
}

func TestEngineReloadAndClearBan(t *testing.T) {
	clk := newTestClock(time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC))
	cfg := config.Default()
	cfg.Linkage.ProbeThreshold = 1

	var calls []banCall
	eng := NewEngine(cfg, Options{
		Now: clk.Now,
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
	})

	// Initial ban succeeds.
	if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.50", Status: 403, URI: "/.env", Probe: 1}); !b {
		t.Fatal("expected initial ban")
	}
	// Suppressed by cooldown.
	if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.50", Status: 403, URI: "/.env", Probe: 1}); b {
		t.Fatal("expected cooldown suppression")
	}
	// ClearBan removes cooldown so violation re-bans.
	eng.ClearBan("198.51.100.50")
	if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.50", Status: 403, URI: "/.env", Probe: 1}); !b {
		t.Fatal("expected re-ban after ClearBan")
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 ban calls, got %d", len(calls))
	}

	// ReloadConfig updates dynamic WAN IPs and allowlist.
	cfg.Allowlist = []string{"198.51.100.60/32"}
	eng.ReloadConfig(cfg, []netip.Addr{netip.MustParseAddr("198.51.100.61")})

	for _, ip := range []string{"198.51.100.60", "198.51.100.61"} {
		if b, _ := eng.ProcessEvent(SecEvent{IP: ip, Status: 403, URI: "/.env", Probe: 1}); b {
			t.Fatalf("expected reloaded exempt IP %s not to ban", ip)
		}
	}
	if len(calls) != 2 {
		t.Fatalf("expected no additional ban calls after reload exemption, got %d", len(calls))
	}
	wan := eng.Stats().WanIPs
	if len(wan) != 1 || wan[0] != "198.51.100.61" {
		t.Fatalf("unexpected WanIPs after reload: %v", wan)
	}
}

func TestIPCProtocolPipe(t *testing.T) {
	dir := t.TempDir()
	uciPath := filepath.Join(dir, "guardlab")
	uciContent := `config guardlab 'main'
	option enabled '1'
	list allowlist '198.51.100.88/32'

config linkage 'linkage'
	option enabled '1'
	option probe_threshold '1'
`
	if err := os.WriteFile(uciPath, []byte(uciContent), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Linkage.ProbeThreshold = 1
	eng := NewEngine(cfg, Options{
		UCIPath: uciPath,
		BanFunc: func(ip string, timeoutSec int) error { return nil },
		LoadWanIPs: func() []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("198.51.100.90")}
		},
	})

	eng.ProcessEvent(SecEvent{IP: "198.51.100.40", Host: "a.example.com", Port: 8443, Status: 403, URI: "/.env", Probe: 1})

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

	// stats
	r := send(`{"op":"stats"}`)
	if r["ok"] != true {
		t.Fatalf("stats failed: %+v", r)
	}
	stMap := r["stats"].(map[string]any)
	if stMap["triggered"].(float64) != 1 {
		t.Fatalf("expected triggered=1, got %v", stMap["triggered"])
	}

	// events
	r = send(`{"op":"events","limit":10}`)
	if r["ok"] != true || len(r["events"].([]any)) != 1 {
		t.Fatalf("events unexpected: %+v", r)
	}

	// bans
	r = send(`{"op":"bans"}`)
	if r["ok"] != true || len(r["bans"].([]any)) != 1 {
		t.Fatalf("bans unexpected: %+v", r)
	}

	// unban clears cooldown
	r = send(`{"op":"unban","ip":"198.51.100.40"}`)
	if r["ok"] != true {
		t.Fatalf("unban failed: %+v", r)
	}
	if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.40", Status: 403, URI: "/.env", Probe: 1}); !b {
		t.Fatal("expected IP to re-ban after IPC unban")
	}

	// invalid unban IP
	r = send(`{"op":"unban","ip":"not-an-ip"}`)
	if r["ok"] != false {
		t.Fatalf("expected invalid unban IP to return ok=false, got %+v", r)
	}

	// reload picks up allowlist from UCIPath
	r = send(`{"op":"reload"}`)
	if r["ok"] != true {
		t.Fatalf("reload failed: %+v", r)
	}
	if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.88", Status: 403, URI: "/.env", Probe: 1}); b {
		t.Fatal("expected reloaded allowlist IP not to ban")
	}

	// unknown op & malformed JSON
	if r = send(`{"op":"bogus"}`); r["ok"] != false {
		t.Fatalf("expected unknown op error, got %+v", r)
	}
	if r = send(`{not-json`); r["ok"] != false {
		t.Fatalf("expected malformed JSON error, got %+v", r)
	}
}

func TestBenignEventsDoNotAllocateOrEvictTrackers(t *testing.T) {
	cfg := config.Default()
	cfg.Linkage.ProbeThreshold = 2

	var calls []banCall
	eng := NewEngine(cfg, Options{
		BanFunc: func(ip string, timeoutSec int) error {
			calls = append(calls, banCall{ip: ip, timeout: timeoutSec})
			return nil
		},
	})

	// Benign 404/500 events on an empty engine must not allocate trackers.
	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("45.10.0.%d", i+1)
		eng.ProcessEvent(SecEvent{IP: ip, Status: 404, URI: "/missing"})
		eng.ProcessEvent(SecEvent{IP: ip, Status: 502, URI: "/backend"})
	}
	if got := eng.Stats().TrackedIPs; got != 0 {
		t.Fatalf("expected 0 trackers for benign events, got %d", got)
	}
	if got := len(eng.Events(200)); got != 100 {
		t.Fatalf("expected benign events recorded in ring buffer, got %d", got)
	}

	// Fill tracker table with attackers holding 1 probe hit each.
	for i := 0; i < MaxTrackedIPs; i++ {
		ip := fmt.Sprintf("45.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		if b, _ := eng.ProcessEvent(SecEvent{IP: ip, Status: 403, URI: "/.env", Probe: 1}); b {
			t.Fatalf("first probe hit for %s should not ban", ip)
		}
	}

	// Flood benign 404/500 events from new public IPs.
	for i := 0; i < 500; i++ {
		ip := fmt.Sprintf("46.0.%d.%d", (i>>8)&0xff, i&0xff)
		eng.ProcessEvent(SecEvent{IP: ip, Status: 404, URI: "/favicon.ico"})
		eng.ProcessEvent(SecEvent{IP: ip, Status: 500, URI: "/err"})
	}

	// Oldest attacker (45.0.0.0) must not have been evicted by benign events.
	banned, reason := eng.ProcessEvent(SecEvent{IP: "45.0.0.0", Status: 403, URI: "/.env", Probe: 1})
	if !banned || reason != "probe:/.env" {
		t.Fatalf("expected oldest attacker 45.0.0.0 to still be tracked and ban on 2nd hit, got banned=%v reason=%q", banned, reason)
	}
	if len(calls) != 1 || calls[0].ip != "45.0.0.0" {
		t.Fatalf("unexpected ban calls: %+v", calls)
	}
}

func TestBanFuncErrorPreservesHitsAndRollsBack(t *testing.T) {
	t.Run("probe_window_preserved", func(t *testing.T) {
		clk := newTestClock(time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC))
		cfg := config.Default()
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

		if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.12", Status: 403, URI: "/.env", Probe: 1}); b {
			t.Fatal("hit 1 should not ban")
		}
		if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.12", Status: 403, URI: "/.env", Probe: 1}); b {
			t.Fatal("hit 2 should return false when BanFunc fails")
		}
		if st := eng.Stats(); st.Triggered != 0 {
			t.Fatalf("expected Triggered=0 after BanFunc failure, got %d", st.Triggered)
		}
		if len(eng.Bans()) != 0 {
			t.Fatalf("expected 0 ban records after BanFunc failure, got %d", len(eng.Bans()))
		}

		// Hit 3 immediately retries because cooldown rolled back and prior hits were restored.
		banned, reason := eng.ProcessEvent(SecEvent{IP: "198.51.100.12", Status: 403, URI: "/.env", Probe: 1})
		if !banned || reason != "probe:/.env" {
			t.Fatalf("expected hit 3 to ban with probe:/.env, got banned=%v reason=%q", banned, reason)
		}
		if attempts != 2 || eng.Stats().Triggered != 1 || len(eng.Bans()) != 1 {
			t.Fatalf("unexpected post-retry state: attempts=%d stats=%+v bans=%d", attempts, eng.Stats(), len(eng.Bans()))
		}
	})

	t.Run("burst_window_preserved", func(t *testing.T) {
		clk := newTestClock(time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC))
		cfg := config.Default()
		cfg.Linkage.BurstThreshold = 5

		attempts := 0
		eng := NewEngine(cfg, Options{
			Now: clk.Now,
			BanFunc: func(ip string, timeoutSec int) error {
				attempts++
				if attempts == 1 {
					return errors.New("nft busy")
				}
				return nil
			},
		})

		for i := 0; i < 4; i++ {
			if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.13", Status: 403, URI: "/api"}); b {
				t.Fatalf("hit %d should not ban", i+1)
			}
		}
		if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.13", Status: 403, URI: "/api"}); b {
			t.Fatal("hit 5 should return false when BanFunc fails")
		}
		banned, reason := eng.ProcessEvent(SecEvent{IP: "198.51.100.13", Status: 403, URI: "/api"})
		if !banned || reason != "burst:403" {
			t.Fatalf("expected hit 6 to ban with burst:403, got banned=%v reason=%q", banned, reason)
		}
		if attempts != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts)
		}
	})
}

func TestClearBanDuringInFlightBanFunc(t *testing.T) {
	t.Run("error_rollback_does_not_clobber_same_second_reban", func(t *testing.T) {
		clk := newTestClock(time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC))
		cfg := config.Default()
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

		type result struct {
			banned bool
			reason string
		}
		res1Ch := make(chan result, 1)
		go func() {
			b, r := eng.ProcessEvent(SecEvent{IP: "198.51.100.55", Status: 403, URI: "/.env", Probe: 1})
			res1Ch <- result{banned: b, reason: r}
		}()

		<-firstEntered
		eng.ClearBan("198.51.100.55")

		// Same second (identical expiresAt): re-ban succeeds.
		b2, r2 := eng.ProcessEvent(SecEvent{IP: "198.51.100.55", Status: 403, URI: "/.env", Probe: 1})
		if !b2 || r2 != "probe:/.env" {
			t.Fatalf("expected re-ban after ClearBan to succeed, got banned=%v reason=%q", b2, r2)
		}

		// Now let the first BanFunc fail; it must not clear the second ban's cooldown.
		close(releaseFirst)
		res1 := <-res1Ch
		if res1.banned {
			t.Fatalf("expected first failing BanFunc to return false, got %+v", res1)
		}

		if b3, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.55", Status: 403, URI: "/.env", Probe: 1}); b3 {
			t.Fatal("stale BanFunc error clobbered active cooldown from same-second re-ban")
		}
		if st := eng.Stats(); st.Triggered != 1 {
			t.Fatalf("expected Triggered=1, got %d", st.Triggered)
		}
		if len(eng.Bans()) != 1 {
			t.Fatalf("expected 1 ban record, got %d", len(eng.Bans()))
		}
	})

	t.Run("success_after_clearban_does_not_record_ban", func(t *testing.T) {
		clk := newTestClock(time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC))
		cfg := config.Default()
		cfg.Linkage.ProbeThreshold = 1

		entered := make(chan struct{})
		release := make(chan struct{})
		var mu sync.Mutex
		calls := 0

		eng := NewEngine(cfg, Options{
			Now: clk.Now,
			BanFunc: func(ip string, timeoutSec int) error {
				mu.Lock()
				calls++
				n := calls
				mu.Unlock()
				if n == 1 {
					close(entered)
					<-release
				}
				return nil
			},
		})

		resCh := make(chan bool, 1)
		go func() {
			b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.56", Status: 403, URI: "/.env", Probe: 1})
			resCh <- b
		}()

		<-entered
		eng.ClearBan("198.51.100.56")
		close(release)

		if <-resCh {
			t.Fatal("expected in-flight BanFunc invalidated by ClearBan not to report banned=true")
		}
		if st := eng.Stats(); st.Triggered != 0 {
			t.Fatalf("expected Triggered=0 when ClearBan ran during BanFunc, got %d", st.Triggered)
		}
		if len(eng.Bans()) != 0 {
			t.Fatalf("expected 0 ban records when ClearBan ran during BanFunc, got %d", len(eng.Bans()))
		}
		if b, _ := eng.ProcessEvent(SecEvent{IP: "198.51.100.56", Status: 403, URI: "/.env", Probe: 1}); !b {
			t.Fatal("expected fresh violation after ClearBan to re-ban")
		}
	})
}

func TestCloseActiveIPCConnsUnblocksHandler(t *testing.T) {
	eng := NewEngine(config.Default(), Options{})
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
	eng = NewEngine(config.Default(), Options{
		Now: func() time.Time {
			if eng != nil {
				if eng.mu.TryLock() {
					eng.mu.Unlock()
					lockHeld = false
				} else {
					lockHeld = true
				}
			}
			return time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC)
		},
	})

	eng.ProcessEvent(SecEvent{IP: "198.51.100.99", Status: 403, URI: "/.env", Probe: 1})
	if !lockHeld {
		t.Fatal("expected e.now() to be called while holding e.mu")
	}
}
