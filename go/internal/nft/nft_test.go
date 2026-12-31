package nft

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"guardlab/internal/config"
	"guardlab/internal/testutil"
)

func extractChainRules(t *testing.T, script, tableName, chainName string) string {
	t.Helper()
	prefix := "add rule inet " + tableName + " " + chainName + " "
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(line, prefix) {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		t.Fatalf("no add rule lines found for chain %s in table %s\n---\n%s", chainName, tableName, script)
	}
	return strings.Join(lines, "\n")
}

func TestRenderAtomicUpdateFullAndNoDeleteTable(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.GeoIPMode = "allow"
	cfg.ExemptPorts = []string{"udp/500", "udp/4500", "both/51798"}

	out, err := Render(RenderInput{
		Config:      cfg,
		WanIfaces:   []string{"pppoe-wan"},
		AllowV4:     []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")},
		AllowV6:     []netip.Prefix{netip.MustParsePrefix("2001:db8:1::1/128")},
		BlockV4:     []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		FeedV4:      []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		GeoV4:       []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		GeoV6:       []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
		GeoV4Active: true,
		GeoV6Active: true,
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	if strings.Contains(out, "delete table") {
		t.Fatalf("Render must NEVER emit `delete table`:\n%s", out)
	}
	for _, dynSet := range []string{"dynamic_v4", "dynamic_v6", "nginx_ban_v4", "nginx_ban_v6", "scan_meter_v4", "scan_meter_v6"} {
		if strings.Contains(out, "flush set inet guardlab "+dynSet) {
			t.Fatalf("Render must NEVER flush dynamic set %s:\n%s", dynSet, out)
		}
	}

	mustContain := []string{
		"table inet guardlab {",
		"counter cnt_allow_v4 {}",
		"counter cnt_allow_v6 {}",
		"counter cnt_block_v4 {}",
		"counter cnt_block_v6 {}",
		"counter cnt_dynamic_v4 {}",
		"counter cnt_dynamic_v6 {}",
		"counter cnt_nginx_v4 {}",
		"counter cnt_nginx_v6 {}",
		"counter cnt_feed_v4 {}",
		"counter cnt_feed_v6 {}",
		"counter cnt_geo_v4 {}",
		"counter cnt_geo_v6 {}",
		"counter cnt_scan_v4 {}",
		"counter cnt_scan_v6 {}",
		"type filter hook prerouting priority raw - 5; policy accept;",
		"type filter hook input priority filter - 5; policy accept;",
		"type filter hook forward priority filter - 5; policy accept;",
		"flush set inet guardlab allow_v4",
		"flush set inet guardlab allow_v6",
		"flush set inet guardlab block_v4",
		"flush set inet guardlab block_v6",
		"flush set inet guardlab feed_v4",
		"flush set inet guardlab feed_v6",
		"flush set inet guardlab geo_v4",
		"flush set inet guardlab geo_v6",
		"flush chain inet guardlab raw_prerouting",
		"flush chain inet guardlab wan_raw",
		"flush chain inet guardlab input",
		"flush chain inet guardlab forward",
		"flush chain inet guardlab wan_inbound",
		"flush chain inet guardlab drop_scan_v4",
		"flush chain inet guardlab drop_scan_v6",
		"tcp flags & (fin|syn|rst|ack) != syn return",
		"nd-router-advert",
		"udp sport 547 udp dport 546 return",
		"tcp dport { 51798 } return",
		"udp dport { 500, 4500, 51798 } return",
		"ip saddr != @geo_v4 counter name cnt_geo_v4",
		"ip6 saddr != @geo_v6 counter name cnt_geo_v6",
		"add @scan_meter_v4",
		"jump drop_scan_v4",
	}
	for _, s := range mustContain {
		if !strings.Contains(out, s) {
			t.Errorf("rendered nft missing %q\n---\n%s", s, out)
		}
	}
	if strings.Contains(out, "counter name cnt_feed_v4 limit rate") {
		t.Errorf("writeDropRule must not put counter before limit rate (double-count bug)")
	}
	if strings.Contains(out, `log prefix "guardlab:scan " drop`) {
		t.Errorf("anti-scan rule must not gate drop behind limit rate log")
	}

	// Dynamic sets must NOT carry set-level timeout so in-place re-declaration never mismatches.
	for _, dynSet := range []string{"set dynamic_v4 {", "set dynamic_v6 {", "set nginx_ban_v4 {", "set nginx_ban_v6 {", "set scan_meter_v4 {", "set scan_meter_v6 {"} {
		idx := strings.Index(out, dynSet)
		if idx < 0 {
			t.Fatalf("missing %s", dynSet)
		}
		blockEnd := strings.Index(out[idx:], "\n\t}")
		if blockEnd < 0 {
			t.Fatalf("unterminated %s", dynSet)
		}
		block := out[idx : idx+blockEnd]
		if strings.Contains(block, "\ttimeout ") {
			t.Errorf("%s must not have set-level timeout:\n%s", dynSet, block)
		}
	}
}

func TestRenderAtomicUpdateDeclaresAllChainsWhenAntiScanDisabled(t *testing.T) {
	cfg := config.Default()
	cfg.AntiScanEnabled = false

	out, err := RenderAtomicUpdate(RenderInput{
		Config:    cfg,
		WanIfaces: []string{"eth0"},
	}, UpdateOptions{})
	if err != nil {
		t.Fatalf("RenderAtomicUpdate failed: %v", err)
	}
	for _, ch := range []string{"raw_prerouting", "wan_raw", "input", "forward", "wan_inbound", "scan_ports", "drop_scan_v4", "drop_scan_v6"} {
		if !strings.Contains(out, "chain "+ch+" {") {
			t.Errorf("expected chain %s declaration even when AntiScanEnabled=false", ch)
		}
		if !strings.Contains(out, "flush chain inet guardlab "+ch) {
			t.Errorf("expected flush chain %s even when AntiScanEnabled=false", ch)
		}
	}
	for _, marker := range []string{"jump scan_ports", "add rule inet guardlab scan_ports ", "@scan_meter_", "@scan_seen_", "jump drop_scan_"} {
		if strings.Contains(out, marker) {
			t.Errorf("unexpected %q when AntiScanEnabled=false", marker)
		}
	}
}

func TestScanPortsDeduplicatesBeforeSharedSourceMeter(t *testing.T) {
	cfg := config.Default()
	cfg.AntiScanEnabled = true
	cfg.AntiScanWindow, cfg.AntiScanThreshold, cfg.AntiScanBanSec = 7, 12, 1800
	out, err := RenderAtomicUpdate(RenderInput{Config: cfg, WanIfaces: []string{"eth0"}},
		UpdateOptions{TableName: "probe", Hookless: true, ExistingTable: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range []string{"input", "forward"} {
		want := "add rule inet probe " + chain + ` iifname "eth0" ct state new jump wan_inbound`
		if got := extractChainRules(t, out, "probe", chain); got != want {
			t.Errorf("unexpected entry rule: %s", got)
		}
	}
	inbound := extractChainRules(t, out, "probe", "wan_inbound")
	const gates = `add rule inet probe wan_inbound tcp flags & (fin|syn|rst|ack) == syn jump scan_ports
add rule inet probe wan_inbound meta l4proto udp jump scan_ports`
	if !strings.HasSuffix(inbound, gates) || strings.Count(out, "jump scan_ports") != 2 || strings.Contains(inbound, "@scan_") {
		t.Fatalf("only initial SYN and UDP may reach scan_ports:\n%s", inbound)
	}
	for _, f := range []string{"v4", "v6"} {
		decl := "set scan_seen_" + f + " {\n\t\ttype ip" + f + "_addr . inet_proto . inet_service\n\t\tflags dynamic,timeout\n\t\tsize 65536\n\t}"
		if !strings.Contains(out, decl) || strings.Contains(out, "flush set inet probe scan_seen_"+f) {
			t.Errorf("expected bounded, preserved scan_seen_%s", f)
		}
	}
	// An insertion failure (e.g. a full seen set) must not skip the meter.
	const want = `add rule inet probe scan_ports ip saddr . meta l4proto . th dport @scan_seen_v4 return
add rule inet probe scan_ports ip6 saddr . meta l4proto . th dport @scan_seen_v6 return
add rule inet probe scan_ports meta nfproto ipv4 add @scan_seen_v4 { ip saddr . meta l4proto . th dport timeout 7s }
add rule inet probe scan_ports meta nfproto ipv6 add @scan_seen_v6 { ip6 saddr . meta l4proto . th dport timeout 7s }
add rule inet probe scan_ports meta nfproto ipv4 add @scan_meter_v4 { ip saddr timeout 60s limit rate over 103/minute burst 12 packets } add @dynamic_v4 { ip saddr timeout 1800s } jump drop_scan_v4
add rule inet probe scan_ports meta nfproto ipv6 add @scan_meter_v6 { ip6 saddr timeout 60s limit rate over 103/minute burst 12 packets } add @dynamic_v6 { ip6 saddr timeout 1800s } jump drop_scan_v6`
	if got := extractChainRules(t, out, "probe", "scan_ports"); got != want || strings.Count(out, "@scan_meter_") != 2 {
		t.Errorf("unexpected scan rules:\n%s", got)
	}
}

func TestRenderAtomicUpdateOptions(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.GeoIPMode = "allow"

	baseInput := RenderInput{
		Config:      cfg,
		WanIfaces:   []string{"pppoe-wan"},
		AllowV4:     []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")},
		FeedV4:      []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		GeoV4:       []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		GeoV4Active: true,
		DynamicV4: []DynamicEntry{
			{IP: "198.51.100.9", Family: "ipv4", ExpiresSec: 1200},
		},
		NginxBanV4: []DynamicEntry{
			{IP: "203.0.113.10", Family: "ipv4", ExpiresSec: 900},
		},
	}

	// 1. SkipFlushSets + ExistingTable + Hookless + custom TableName
	out, err := RenderAtomicUpdate(baseInput, UpdateOptions{
		TableName: "guardlab_probe",
		Hookless:  true,
		SkipFlushSets: map[string]bool{
			"feed_v4": true,
			"geo_v4":  true,
		},
		ExistingTable: true,
	})
	if err != nil {
		t.Fatalf("RenderAtomicUpdate failed: %v", err)
	}
	if strings.Contains(out, "delete table") {
		t.Fatalf("output must never contain delete table")
	}
	if !strings.Contains(out, "table inet guardlab_probe {") {
		t.Errorf("missing custom table name guardlab_probe")
	}
	if strings.Contains(out, "type filter hook") {
		t.Errorf("Hookless=true must omit `type filter hook`:\n%s", out)
	}
	if strings.Contains(out, "flush set inet guardlab_probe feed_v4") || strings.Contains(out, "198.51.100.0/24") {
		t.Errorf("SkipFlushSets[feed_v4] must omit flush set and add element:\n%s", out)
	}
	if !strings.Contains(out, "flush set inet guardlab_probe geo_v4") || !strings.Contains(out, "203.0.113.0/24") {
		t.Errorf("active GeoIP allow must be repopulated despite SkipFlushSets:\n%s", out)
	}
	if !strings.Contains(out, "flush set inet guardlab_probe allow_v4") || !strings.Contains(out, "192.0.2.1/32") {
		t.Errorf("non-skipped allow_v4 must still be flushed and populated:\n%s", out)
	}
	if strings.Contains(out, "198.51.100.9 timeout") || strings.Contains(out, "203.0.113.10 timeout") {
		t.Errorf("ExistingTable=true must not re-seed dynamic or nginx_ban elements:\n%s", out)
	}

	// 2. ExistingTable: false seeds dynamic & nginx_ban elements without flushing them
	seeded, err := RenderAtomicUpdate(baseInput, UpdateOptions{ExistingTable: false})
	if err != nil {
		t.Fatalf("RenderAtomicUpdate failed: %v", err)
	}
	for _, want := range []string{
		"add element inet guardlab dynamic_v4",
		"198.51.100.9 timeout 1200s",
		"add element inet guardlab nginx_ban_v4",
		"203.0.113.10 timeout 900s",
	} {
		if !strings.Contains(seeded, want) {
			t.Errorf("ExistingTable=false missing %q\n%s", want, seeded)
		}
	}
	if strings.Contains(seeded, "flush set inet guardlab dynamic_v4") || strings.Contains(seeded, "flush set inet guardlab nginx_ban_v4") {
		t.Errorf("dynamic sets must never be flushed")
	}
}

func TestRenderAtomicUpdatePolicyOrderAndNginxBan(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.GeoIPMode = "allow"
	cfg.ExemptPorts = []string{"udp/500", "udp/4500"}

	out, err := RenderAtomicUpdate(RenderInput{
		Config:             cfg,
		WanIfaces:          []string{"pppoe-wan"},
		AllowV4:            []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")},
		BlockV4:            []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		FeedV4:             []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		GeoV4:              []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		GeoV4Active:        true,
		AutoExemptTCPPorts: []string{"8443", "9443", " 9443 ", "0", "70000", "8443; drop"},
		NginxBanV4: []DynamicEntry{
			{IP: "198.51.100.10", Family: "ipv4", ExpiresSec: 1200, Source: "nginx", Reason: "probe", Site: "nas", Port: 8443},
		},
		NginxBanV6: []DynamicEntry{
			{IP: "2001:db8::10", Family: "ipv6", ExpiresSec: 900, Source: "nginx", Reason: "burst", Site: "nas", Port: 9443},
		},
		DynamicV4: []DynamicEntry{
			{IP: "203.0.113.5", Family: "ipv4", ExpiresSec: 600},
		},
	}, UpdateOptions{})
	if err != nil {
		t.Fatalf("RenderAtomicUpdate failed: %v", err)
	}

	// Check 9-step order in wan_inbound and wan_raw
	inboundRules := extractChainRules(t, out, "guardlab", "wan_inbound")
	inboundMarkers := []string{
		"icmpv6 type",
		"udp sport 547 udp dport 546 return",
		"@allow_v4 counter name cnt_allow_v4 return",
		"@block_v4",
		"@feed_v4",
		"@geo_v4",
		"@nginx_ban_v4",
		"tcp dport { 8443, 9443 } return",
		"udp dport { 500, 4500 } return",
		"wan_inbound ip saddr @dynamic_v4 counter name cnt_dynamic_v4 drop",
		"wan_inbound ip6 saddr @dynamic_v6 counter name cnt_dynamic_v6 drop",
		"jump scan_ports",
	}
	prev := -1
	for _, m := range inboundMarkers {
		idx := strings.Index(inboundRules, m)
		if idx < 0 {
			t.Fatalf("wan_inbound missing %q\n%s", m, inboundRules)
		}
		if idx <= prev {
			t.Fatalf("wan_inbound out-of-order at %q (idx=%d <= prev=%d)\n%s", m, idx, prev, inboundRules)
		}
		prev = idx
	}

	rawRules := extractChainRules(t, out, "guardlab", "wan_raw")
	rawMarkers := []string{
		"@allow_v4 return",
		"tcp flags & (fin|syn|rst|ack) != syn return",
		"@block_v4",
		"@feed_v4",
		"@geo_v4",
		"@nginx_ban_v4",
		"tcp dport { 8443, 9443 } return",
		"@dynamic_v4",
	}
	prev = -1
	for _, m := range rawMarkers {
		idx := strings.Index(rawRules, m)
		if idx < 0 {
			t.Fatalf("wan_raw missing %q\n%s", m, rawRules)
		}
		if idx <= prev {
			t.Fatalf("wan_raw out-of-order at %q (idx=%d <= prev=%d)\n%s", m, idx, prev, rawRules)
		}
		prev = idx
	}
	if strings.Contains(rawRules, "udp dport") {
		t.Errorf("wan_raw must NOT contain UDP exempt rules:\n%s", rawRules)
	}
	if !strings.Contains(inboundRules, `log prefix "guardlab:nginx "`) {
		t.Errorf("wan_inbound missing nginx log prefix")
	}
}

func TestGeoAllowRefreshAndPortPriority(t *testing.T) {
	cfg := config.Default()
	cfg.GeoIPMode = "allow"
	v4, v6 := testutil.SyntheticPrefixes(2, 2)
	in := RenderInput{
		Config: cfg, WanIfaces: []string{"wan"},
		GeoV4: v4[:1], GeoV6: v6[:1], GeoV4Active: true, GeoV6Active: true,
		GeoRules: []GeoRuleRender{
			{ID: "Web_1", Mode: "allow", TCPPorts: []string{"443"}, V4: v4[1:], V6: v6[1:], V4Active: true, V6Active: true},
			{ID: "dns", Mode: "block", UDPPorts: []string{"53"}, V4: v4, V4Active: true},
		},
	}
	opts := UpdateOptions{ExistingTable: true, SkipFlushSets: map[string]bool{
		"geo_v4": true, "geo_v6": true, "gr_Web_1_v4": true, "gr_Web_1_v6": true, "gr_dns_v4": true,
	}}
	out, err := RenderAtomicUpdate(in, opts)
	if err != nil {
		t.Fatal(err)
	}
	for name, prefix := range map[string]netip.Prefix{
		"geo_v4": v4[0], "geo_v6": v6[0], "gr_Web_1_v4": v4[1], "gr_Web_1_v6": v6[1],
	} {
		flush := strings.Index(out, "flush set inet guardlab "+name+"\n")
		fill := strings.Index(out, "add element inet guardlab "+name+" {\n\t"+prefix.String()+"\n")
		match := strings.Index(out, "!= @"+name)
		if flush < 0 || fill <= flush || match <= fill {
			t.Errorf("expected flush, fill and inverted match in order for %s", name)
		}
	}
	if strings.Contains(out, "flush set inet guardlab gr_dns_v4") || strings.Contains(out, "add element inet guardlab gr_dns_v4") {
		t.Error("unchanged block set should still be skipped")
	}
	policy := extractChainRules(t, out, "guardlab", "geo_policy")
	for _, want := range []string{"tcp dport { 443 } ip saddr != @gr_Web_1_v4", "tcp dport { 443 } return",
		"udp dport { 53 } ip saddr @gr_dns_v4", "udp dport { 53 } return", "ip saddr != @geo_v4"} {
		var found bool
		_, policy, found = strings.Cut(policy, want)
		if !found {
			t.Fatalf("missing or out-of-order policy %q", want)
		}
	}

	in.GeoV4 = nil
	in.GeoRules[0].V4 = nil
	in.GeoRules[0].V6Active = false
	out, err = RenderAtomicUpdate(in, opts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "!= @gr_Web_1_") || strings.Contains(out, "!= @geo_v4") ||
		!strings.Contains(out, "tcp dport { 443 } return") || !strings.Contains(out, "!= @geo_v6") {
		t.Error("empty or incomplete allow must stay inactive without losing port priority or the complete family")
	}
}

func TestGeoAllowRefreshCountsTowardBudget(t *testing.T) {
	cfg := config.Default()
	cfg.GeoIPMode = "allow"
	v4, _ := testutil.SyntheticPrefixes(17000, 0)
	in := RenderInput{
		Config: cfg, WanIfaces: []string{"wan"}, GeoV4: v4, GeoV4Active: true,
		GeoRules: []GeoRuleRender{{ID: "web", Mode: "allow", TCPPorts: []string{"443"}, V4: v4, V4Active: true}},
	}
	opts := UpdateOptions{ExistingTable: true, SkipFlushSets: map[string]bool{"geo_v4": true, "gr_web_v4": true}}
	// Only the combined cost of both forced refreshes exceeds 64 MiB.
	err := ApplyAtomic(in, opts, func(bool, string) error {
		t.Fatal("budget failure must occur before nft check")
		return nil
	}, func() (uint64, error) { return 64 * 1024, nil })
	if !errors.Is(err, ErrInsufficientMemory) {
		t.Fatalf("expected memory budget rejection, got %v", err)
	}
}

func TestRetireOnlyKnownRemovedGeoSets(t *testing.T) {
	in := RenderInput{
		Config: config.Default(), WanIfaces: []string{"wan"},
		GeoRules: []GeoRuleRender{{ID: "keep", Mode: "allow", TCPPorts: []string{"443"}}},
	}
	opts := UpdateOptions{ExistingTable: true, PreviousSetHashes: make(map[string]string)}
	for _, name := range []string{"gr_old_1_v4", "gr_old_1_v6", "gr_keep_v4", "gr_keep_v6", "geo_v4",
		"dynamic_v4", "nginx_ban_v6", "scan_meter_v4", "other_v4", "gr__v4", "gr_bad_v5",
		"gr_bad-v4_v6", "gr_" + strings.Repeat("x", 33) + "_v4", "gr_bad_v4\ndelete table inet guardlab\n#_v6"} {
		opts.PreviousSetHashes[name] = SetHash(nil)
	}
	out, err := RenderAtomicUpdate(in, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, afterFlush, ok := strings.Cut(out, "flush chain inet guardlab geo_policy\n")
	want := "destroy set inet guardlab gr_old_1_v4\ndestroy set inet guardlab gr_old_1_v4_alt\ndestroy set inet guardlab gr_old_1_v6\ndestroy set inet guardlab gr_old_1_v6_alt\n"
	if !ok || !strings.Contains(afterFlush, want) || strings.Count(out, "destroy ") != 4 || strings.Contains(out, "delete ") {
		t.Fatalf("expected only the retired pair (and shadow slots) destroyed after chain flush:\n%s", out)
	}
	in.GeoRules = nil
	out, err = RenderAtomicUpdate(in, opts)
	if err != nil || strings.Count(out, "destroy set ") != 8 || strings.Contains(out, "jump geo_policy") {
		t.Fatalf("removing the final rule should retire both pairs (and shadow slots), err=%v", err)
	}
	opts.ExistingTable = false
	out, err = RenderAtomicUpdate(in, opts)
	if err != nil || strings.Contains(out, "destroy ") {
		t.Fatalf("fresh table must ignore stale prior state, err=%v", err)
	}
}

func TestRejectInvalidOrDuplicateGeoRuleIDs(t *testing.T) {
	for _, rules := range [][]GeoRuleRender{{{ID: "bad; drop"}}, {{ID: "dup"}, {ID: "dup"}}} {
		if _, err := Render(RenderInput{Config: config.Default(), WanIfaces: []string{"wan"}, GeoRules: rules}); err == nil {
			t.Errorf("accepted invalid GeoIP rule IDs: %v", rules)
		}
	}
}

func TestIncompleteGeoIPAllowAndBlockSafety(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.GeoIPMode = "allow"

	out, err := RenderAtomicUpdate(RenderInput{
		Config:      cfg,
		WanIfaces:   []string{"pppoe-wan"},
		GeoV4:       []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		GeoV6:       []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
		GeoV4Active: true,
		GeoV6Active: false,
	}, UpdateOptions{})
	if err != nil {
		t.Fatalf("RenderAtomicUpdate failed: %v", err)
	}
	if !strings.Contains(out, "ip saddr != @geo_v4") {
		t.Errorf("expected `ip saddr != @geo_v4` when GeoV4Active=true")
	}
	if strings.Contains(out, "!= @geo_v6") || strings.Contains(out, "@geo_v6") {
		t.Errorf("expected no @geo_v6 rule when GeoV6Active=false\n%s", out)
	}

	// Also verify GeoV4Active=false with empty/incomplete allow does not emit != @geo_v4
	cfg.GeoIPMode = "block"
	outBlock, err := RenderAtomicUpdate(RenderInput{
		Config:      cfg,
		WanIfaces:   []string{"pppoe-wan"},
		GeoV4:       []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		GeoV6:       []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
		GeoV4Active: false,
		GeoV6Active: true,
	}, UpdateOptions{})
	if err != nil {
		t.Fatalf("RenderAtomicUpdate block mode failed: %v", err)
	}
	if strings.Contains(outBlock, "@geo_v4") {
		t.Errorf("expected no @geo_v4 rule when GeoV4Active=false")
	}
	if !strings.Contains(outBlock, "ip6 saddr @geo_v6") {
		t.Errorf("expected `ip6 saddr @geo_v6` when GeoV6Active=true in block mode")
	}
}

func TestValidationRejectsBadIfaceTableNameAndDynamicIP(t *testing.T) {
	if _, err := Render(RenderInput{
		Config:    config.Default(),
		WanIfaces: []string{"eth0; drop"},
	}); err == nil {
		t.Fatalf("expected error for invalid interface name")
	}

	for _, badTable := range []string{"guardlab; drop", "123bad", "a-b", strings.Repeat("a", 33)} {
		_, err := RenderAtomicUpdate(RenderInput{
			Config:    config.Default(),
			WanIfaces: []string{"eth0"},
		}, UpdateOptions{TableName: badTable})
		if err == nil {
			t.Fatalf("expected error for invalid table name %q", badTable)
		}
	}

	if _, err := RenderAtomicUpdate(RenderInput{
		Config:    config.Default(),
		WanIfaces: []string{"eth0"},
		DynamicV4: []DynamicEntry{{IP: "198.51.100.1; drop", Family: "ipv4", ExpiresSec: 60}},
	}, UpdateOptions{}); err == nil {
		t.Fatalf("expected error for invalid dynamic entry IP")
	}
}

func TestCheckMemoryBudgetAndApplyAtomic(t *testing.T) {
	// Floor is 64 MiB for small prefix counts
	err := CheckMemoryBudget(100, func() (uint64, error) {
		return 63 * 1024, nil // 63 MiB
	})
	if !errors.Is(err, ErrInsufficientMemory) {
		t.Fatalf("expected ErrInsufficientMemory for 63 MiB, got %v", err)
	}

	if err := CheckMemoryBudget(100, func() (uint64, error) {
		return 64 * 1024, nil // 64 MiB
	}); err != nil {
		t.Fatalf("expected 64 MiB to satisfy minimum budget, got %v", err)
	}

	// 50,000 prefixes => need = 50000*1024 + 32 MiB ≈ 80.8 MiB
	err = CheckMemoryBudget(50000, func() (uint64, error) {
		return 75 * 1024, nil
	})
	if !errors.Is(err, ErrInsufficientMemory) {
		t.Fatalf("expected ErrInsufficientMemory for 50k prefixes with 75 MiB, got %v", err)
	}

	v4, v6 := testutil.SyntheticPrefixes(40000, 1000)
	in := RenderInput{
		Config:    config.Default(),
		WanIfaces: []string{"pppoe-wan"},
		FeedV4:    v4,
		FeedV6:    v6,
	}

	// 1. Insufficient memory refuses BEFORE calling execNFT
	calledExec := false
	err = ApplyAtomic(in, UpdateOptions{}, func(check bool, script string) error {
		calledExec = true
		return nil
	}, func() (uint64, error) {
		return 40 * 1024, nil // 40 MiB
	})
	if !errors.Is(err, ErrInsufficientMemory) {
		t.Fatalf("expected ErrInsufficientMemory, got %v", err)
	}
	if calledExec {
		t.Fatalf("ApplyAtomic must not call execNFT when memory budget check fails")
	}

	// 2. SkipFlushSets reduces counted prefixes so 64 MiB succeeds when feed_v4 is skipped
	var calls []bool
	err = ApplyAtomic(in, UpdateOptions{
		SkipFlushSets: map[string]bool{"feed_v4": true},
	}, func(check bool, script string) error {
		calls = append(calls, check)
		if strings.Contains(script, "delete table") {
			t.Fatalf("ApplyAtomic script must never contain delete table")
		}
		return nil
	}, func() (uint64, error) {
		return 64 * 1024, nil
	})
	if err != nil {
		t.Fatalf("expected ApplyAtomic with SkipFlushSets to pass 64 MiB budget, got %v", err)
	}
	if len(calls) != 2 || !calls[0] || calls[1] {
		t.Fatalf("expected [check=true, check=false], got %v", calls)
	}

	// 3. Check failure stops before apply and never deletes table
	checkCalls := 0
	applyCalls := 0
	err = ApplyAtomic(RenderInput{
		Config:    config.Default(),
		WanIfaces: []string{"pppoe-wan"},
	}, UpdateOptions{}, func(check bool, script string) error {
		if strings.Contains(script, "delete table") {
			t.Fatalf("script must never contain delete table")
		}
		if check {
			checkCalls++
			return errors.New("syntax error")
		}
		applyCalls++
		return nil
	}, func() (uint64, error) {
		return 128 * 1024, nil
	})
	if err == nil || checkCalls != 1 || applyCalls != 0 {
		t.Fatalf("expected check failure to abort before apply (err=%v checkCalls=%d applyCalls=%d)", err, checkCalls, applyCalls)
	}

	// 4. Apply failure returns error without issuing delete table
	scripts := make([]string, 0, 2)
	err = ApplyAtomic(RenderInput{
		Config:    config.Default(),
		WanIfaces: []string{"pppoe-wan"},
	}, UpdateOptions{}, func(check bool, script string) error {
		scripts = append(scripts, script)
		if !check {
			return errors.New("netlink busy")
		}
		return nil
	}, func() (uint64, error) {
		return 128 * 1024, nil
	})
	if err == nil || len(scripts) != 2 {
		t.Fatalf("expected apply failure after check + apply (err=%v len=%d)", err, len(scripts))
	}
	for _, s := range scripts {
		if strings.Contains(s, "delete table") {
			t.Fatalf("scripts must never contain delete table")
		}
	}
}

func TestSetHashDeterminism(t *testing.T) {
	p1 := netip.MustParsePrefix("198.51.100.0/24")
	p2 := netip.MustParsePrefix("203.0.113.0/24")
	p3 := netip.MustParsePrefix("2001:db8::/32")

	a := []netip.Prefix{p3, p1, p2}
	b := []netip.Prefix{p2, p3, p1}
	ha := SetHash(a)
	hb := SetHash(b)
	if ha == "" || ha != hb {
		t.Fatalf("expected identical deterministic hashes, got %q vs %q", ha, hb)
	}
	if a[0] != p3 || a[1] != p1 || a[2] != p2 {
		t.Fatalf("SetHash mutated input slice: %v", a)
	}
	hc := SetHash([]netip.Prefix{p1, p2})
	if hc == ha {
		t.Fatalf("expected different hash for different prefix set")
	}
}

func TestRenderAtomicUpdateLargeScale43kV4And800V6(t *testing.T) {
	v4, v6 := testutil.SyntheticPrefixes(43000, 800)
	cfg := config.Default()
	cfg.Enabled = true
	cfg.GeoIPMode = "allow"

	start := time.Now()
	script, err := RenderAtomicUpdate(RenderInput{
		Config:      cfg,
		WanIfaces:   []string{"pppoe-wan"},
		FeedV4:      v4[:40000],
		GeoV4:       v4[40000:],
		FeedV6:      v6[:500],
		GeoV6:       v6[500:],
		GeoV4Active: true,
		GeoV6Active: true,
	}, UpdateOptions{ExistingTable: true})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("large-scale RenderAtomicUpdate failed: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("large-scale RenderAtomicUpdate took too long: %s", elapsed)
	}
	if strings.Contains(script, "delete table") {
		t.Fatalf("large-scale script must never contain delete table")
	}
	for _, want := range []string{
		"table inet guardlab {",
		"flush set inet guardlab feed_v4",
		"add element inet guardlab feed_v4",
		"flush set inet guardlab geo_v4",
		"add element inet guardlab geo_v4",
		"flush set inet guardlab feed_v6",
		"flush set inet guardlab geo_v6",
		"flush chain inet guardlab wan_inbound",
		"add rule inet guardlab wan_inbound ip saddr != @geo_v4",
		"add rule inet guardlab wan_inbound ip6 saddr != @geo_v6",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("large-scale script missing %q", want)
		}
	}
}

func TestDynamicEntryJSONMetadata(t *testing.T) {
	e := DynamicEntry{
		IP:         "198.51.100.10",
		Family:     "ipv4",
		Source:     "nginx",
		Reason:     "probe",
		Site:       "nas",
		Port:       8443,
		ExpiresSec: 1200,
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	s := string(b)
	for _, want := range []string{`"source":"nginx"`, `"reason":"probe"`, `"site":"nas"`, `"port":8443`} {
		if !strings.Contains(s, want) {
			t.Errorf("JSON missing %s: %s", want, s)
		}
	}

	plain := DynamicEntry{IP: "203.0.113.5", Family: "ipv4", ExpiresSec: 600}
	pb, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	ps := string(pb)
	for _, omit := range []string{`"source"`, `"reason"`, `"site"`, `"port"`} {
		if strings.Contains(ps, omit) {
			t.Errorf("JSON should omit empty %s: %s", omit, ps)
		}
	}
}

func TestParseTerseActiveSets(t *testing.T) {
	terse := `table inet guardlab {
	set feed_v4 {
		type ipv4_addr
		flags interval
		auto-merge
	}

	set feed_v4_alt {
		type ipv4_addr
		flags interval
		auto-merge
	}

	set feed_v6_alt {
		type ipv6_addr
		flags interval
		auto-merge
	}

	set gr_geo_12345678_v4_alt {
		type ipv4_addr
		flags interval
		auto-merge
	}

	set dyn_ban_v4 {
		type ipv4_addr
		flags dynamic,timeout
	}

	chain wan_inbound {
		ip saddr @feed_v4_alt counter name "cnt_feed_v4" drop
		ip6 saddr @feed_v6_alt counter name "cnt_feed_v6" drop
		tcp dport { 8443 } ip saddr != @gr_geo_12345678_v4_alt counter name "cnt_geo_v4" drop
	}
}`
	active, existing := ParseTerseActiveSets(terse)
	if !existing["feed_v4"] || !existing["feed_v4_alt"] || !existing["feed_v6_alt"] || !existing["gr_geo_12345678_v4_alt"] {
		t.Fatalf("unexpected existing set map: %v", existing)
	}
	if active["feed_v4"] != "feed_v4_alt" {
		t.Fatalf("expected feed_v4 active slot to be feed_v4_alt (referenced by chain), got %q", active["feed_v4"])
	}
	if active["feed_v6"] != "feed_v6_alt" {
		t.Fatalf("expected feed_v6 active slot to be feed_v6_alt, got %q", active["feed_v6"])
	}
	if active["gr_geo_12345678_v4"] != "gr_geo_12345678_v4_alt" {
		t.Fatalf("expected gr_geo_12345678_v4 active slot to be _alt, got %q", active["gr_geo_12345678_v4"])
	}
	if _, ok := active["dyn_ban_v4"]; ok {
		t.Fatalf("dynamic set should not be tracked as static slot: %v", active)
	}
}

func TestApplyAtomicStagedShadowSwap(t *testing.T) {
	v4, v6 := testutil.SyntheticPrefixes(20000, 100)
	cfg := config.Default()
	cfg.Enabled = true
	in := RenderInput{
		Config:    cfg,
		WanIfaces: []string{"pppoe-wan"},
		FeedV4:    v4,
		FeedV6:    v6,
	}

	type callRec struct {
		check  bool
		script string
	}
	var calls []callRec
	err := ApplyAtomic(in, UpdateOptions{
		ExistingTable: true,
	}, func(check bool, script string) error {
		calls = append(calls, callRec{check: check, script: script})
		if strings.Contains(script, "delete table") {
			t.Fatalf("staged swap must never emit delete table")
		}
		return nil
	}, func() (uint64, error) {
		return 256 * 1024, nil
	})
	if err != nil {
		t.Fatalf("staged swap failed: %v", err)
	}
	if len(calls) < 5 {
		t.Fatalf("expected multiple staged calls + check + commit, got %d calls", len(calls))
	}
	commitCheck := calls[len(calls)-2]
	commitApply := calls[len(calls)-1]
	if !commitCheck.check || commitApply.check {
		t.Fatalf("expected final two calls to be [check=true, check=false], got [%v, %v]", commitCheck.check, commitApply.check)
	}
	if commitCheck.script != commitApply.script {
		t.Fatalf("commit check and apply scripts should match")
	}
	for _, want := range []string{
		"ip saddr @feed_v4_alt",
		"ip6 saddr @feed_v6_alt",
		"destroy set inet guardlab feed_v4\n",
		"destroy set inet guardlab feed_v6\n",
	} {
		if !strings.Contains(commitApply.script, want) {
			t.Errorf("commit script missing %q", want)
		}
	}
	if strings.Contains(commitApply.script, "flush set inet guardlab feed_v4") {
		t.Errorf("commit script must not flush swapped set feed_v4")
	}
	altChunks := 0
	for _, c := range calls[:len(calls)-2] {
		if c.check {
			t.Fatalf("staging call should use check=false")
		}
		if strings.Contains(c.script, "add element inet guardlab feed_v4_alt") {
			altChunks++
		}
	}
	if altChunks != 2 {
		t.Fatalf("expected 2 element chunks for 20,000 prefixes (chunk size %d), got %d", stagingChunkSize, altChunks)
	}

	// Second round: active slot is now _alt, so next swap must toggle back to primary
	calls = nil
	err = ApplyAtomic(in, UpdateOptions{
		ExistingTable: true,
		ActiveSetNames: map[string]string{
			"feed_v4": "feed_v4_alt",
			"feed_v6": "feed_v6_alt",
		},
	}, func(check bool, script string) error {
		calls = append(calls, callRec{check: check, script: script})
		return nil
	}, func() (uint64, error) {
		return 256 * 1024, nil
	})
	if err != nil {
		t.Fatalf("second staged swap failed: %v", err)
	}
	secondCommit := calls[len(calls)-1].script
	for _, want := range []string{
		"ip saddr @feed_v4 ",
		"ip6 saddr @feed_v6 ",
		"destroy set inet guardlab feed_v4_alt\n",
		"destroy set inet guardlab feed_v6_alt\n",
	} {
		if !strings.Contains(secondCommit, want) {
			t.Errorf("second commit script missing %q", want)
		}
	}
}

func TestApplyAtomicStagedSwapCleanupOnError(t *testing.T) {
	v4, _ := testutil.SyntheticPrefixes(17000, 0)
	in := RenderInput{
		Config:    config.Default(),
		WanIfaces: []string{"pppoe-wan"},
		FeedV4:    v4,
	}

	var cleanupScripts []string
	err := ApplyAtomic(in, UpdateOptions{ExistingTable: true}, func(check bool, script string) error {
		if check {
			return errors.New("simulated check failure")
		}
		if strings.Contains(script, "destroy set inet guardlab feed_v4_alt") {
			cleanupScripts = append(cleanupScripts, script)
		}
		return nil
	}, func() (uint64, error) {
		return 256 * 1024, nil
	})
	if err == nil {
		t.Fatalf("expected error on simulated check failure")
	}
	if len(cleanupScripts) == 0 {
		t.Fatalf("expected staged shadow set feed_v4_alt to be destroyed on check failure")
	}
}

func TestApplyAtomicFreshTableChunked(t *testing.T) {
	v4, _ := testutil.SyntheticPrefixes(17000, 0)
	in := RenderInput{
		Config:    config.Default(),
		WanIfaces: []string{"pppoe-wan"},
		FeedV4:    v4,
	}

	var sawCheck, sawPopulate bool
	err := ApplyAtomic(in, UpdateOptions{ExistingTable: false}, func(check bool, script string) error {
		if strings.Contains(script, "delete table") {
			t.Fatalf("fresh table chunked apply must never emit delete table")
		}
		if check {
			sawCheck = true
		}
		if strings.Contains(script, "add element inet guardlab feed_v4 ") {
			sawPopulate = true
		}
		return nil
	}, func() (uint64, error) {
		return 256 * 1024, nil
	})
	if err != nil {
		t.Fatalf("fresh table chunked apply failed: %v", err)
	}
	if !sawCheck || !sawPopulate {
		t.Fatalf("expected both chunked populate (%v) and commit check (%v)", sawPopulate, sawCheck)
	}
}

func TestRenderAtomicUpdatePreservesAltSlotAndRetiresBothSlots(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	script, err := RenderAtomicUpdate(RenderInput{
		Config:    cfg,
		WanIfaces: []string{"pppoe-wan"},
		FeedV4:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}, UpdateOptions{
		ExistingTable: true,
		ActiveSetNames: map[string]string{
			"feed_v4": "feed_v4_alt",
		},
		PreviousSetHashes: map[string]string{
			"gr_geo_deadbeef_v4": "oldhash",
		},
	})
	if err != nil {
		t.Fatalf("RenderAtomicUpdate failed: %v", err)
	}
	for _, want := range []string{
		"set feed_v4_alt {",
		"flush set inet guardlab feed_v4_alt",
		"add element inet guardlab feed_v4_alt {\n\t203.0.113.0/24\n}",
		"ip saddr @feed_v4_alt",
		"destroy set inet guardlab gr_geo_deadbeef_v4\n",
		"destroy set inet guardlab gr_geo_deadbeef_v4_alt\n",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q", want)
		}
	}
}
