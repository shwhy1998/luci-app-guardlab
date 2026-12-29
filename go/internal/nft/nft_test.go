package nft

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"guardlab/internal/config"
)

func TestRenderFullRuleset(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.GeoIPMode = "allow"
	cfg.ExemptPorts = []string{"udp/500", "udp/4500", "both/51798"}

	out, err := Render(RenderInput{
		Config:    cfg,
		WanIfaces: []string{"pppoe-wan"},
		AllowV4:   []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
		BlockV4:   []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		FeedV4:    []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		GeoV4:     []netip.Prefix{netip.MustParsePrefix("114.114.114.0/24")},
		GeoV6:     []netip.Prefix{netip.MustParsePrefix("240e::/20")},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	mustContain := []string{
		"table inet guardlab",
		"delete table inet guardlab",
		"type filter hook prerouting priority raw - 5; policy accept;",
		"tcp flags & (fin|syn|rst|ack) != syn return",
		"type filter hook input priority filter - 5; policy accept;",
		"type filter hook forward priority filter - 5; policy accept;",
		"nd-router-advert",
		"udp sport 547 udp dport 546 return",
		"tcp dport { 51798 } return",
		"udp dport { 500, 4500, 51798 } return",
		"ip saddr != @geo_v4 counter name cnt_geo_v4",
		"add @scan_meter_v4",
		"jump drop_scan_v4",
		"chain drop_scan_v4",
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
}

func TestRenderRejectsBadIface(t *testing.T) {
	_, err := Render(RenderInput{
		Config:    config.Default(),
		WanIfaces: []string{"eth0; drop"},
	})
	if err == nil {
		t.Fatalf("expected error for invalid interface name")
	}
}

func TestRenderPlanChunkingAndOrder(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.GeoIPMode = "allow"

	plan, err := RenderPlan(RenderInput{
		Config:    cfg,
		WanIfaces: []string{"pppoe-wan"},
		FeedV4: []netip.Prefix{
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("192.0.2.0/24"),
		},
		GeoV4: []netip.Prefix{
			netip.MustParsePrefix("114.114.114.0/24"),
		},
		DynamicV4: []DynamicEntry{
			{IP: "198.51.100.9", Family: "ipv4", ExpiresSec: 1200},
		},
	}, 2)
	if err != nil {
		t.Fatalf("RenderPlan failed: %v", err)
	}
	if strings.Contains(plan.CheckScript, "198.51.100.0/24") {
		t.Errorf("CheckScript must not embed bulky interval elements")
	}
	if strings.Contains(plan.SetupScript, "chain wan_inbound") {
		t.Errorf("SetupScript must not attach chains before sets are populated")
	}
	if !strings.Contains(plan.ChainsScript, "chain wan_inbound") || !strings.Contains(plan.ChainsScript, "chain raw_prerouting") {
		t.Errorf("ChainsScript missing expected chains")
	}
	// Expect 2 chunks for FeedV4 (3 elems / chunkSize 2) + 1 chunk for GeoV4 + 1 chunk for DynamicV4 = 4 chunks
	if len(plan.ElementChunks) != 4 {
		t.Fatalf("expected 4 element chunks, got %d: %#v", len(plan.ElementChunks), plan.ElementChunks)
	}
	if !strings.Contains(plan.ElementChunks[0], "add element inet guardlab feed_v4") ||
		!strings.Contains(plan.ElementChunks[1], "192.0.2.0/24") ||
		!strings.Contains(plan.ElementChunks[2], "add element inet guardlab geo_v4") ||
		!strings.Contains(plan.ElementChunks[3], "198.51.100.9 timeout 1200s") {
		t.Errorf("unexpected chunk contents: %#v", plan.ElementChunks)
	}
}

func extractChainBlock(t *testing.T, script, chainName string) string {
	t.Helper()
	marker := "\tchain " + chainName + " {"
	start := strings.Index(script, marker)
	if start < 0 {
		t.Fatalf("missing chain %s in script:\n%s", chainName, script)
	}
	rest := script[start:]
	end := strings.Index(rest, "\n\t}")
	if end < 0 {
		t.Fatalf("unterminated chain %s in script", chainName)
	}
	return rest[:end+len("\n\t}")]
}

func TestRenderPlanOrderAndNginxBan(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.GeoIPMode = "allow"
	cfg.ExemptPorts = []string{"udp/500", "udp/4500"}

	plan, err := RenderPlan(RenderInput{
		Config:             cfg,
		WanIfaces:          []string{"pppoe-wan"},
		AllowV4:            []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
		BlockV4:            []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		FeedV4:             []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		GeoV4:              []netip.Prefix{netip.MustParsePrefix("114.114.114.0/24")},
		AutoExemptTCPPorts: []string{"8443", "9443"},
		NginxBanV4: []DynamicEntry{
			{IP: "198.51.100.10", Family: "ipv4", ExpiresSec: 1200, Source: "nginx", Reason: "probe", Site: "nas", Port: 8443},
		},
		NginxBanV6: []DynamicEntry{
			{IP: "2001:db8::10", Family: "ipv6", ExpiresSec: 900, Source: "nginx", Reason: "burst", Site: "nas", Port: 9443},
		},
		DynamicV4: []DynamicEntry{
			{IP: "203.0.113.5", Family: "ipv4", ExpiresSec: 600},
		},
	}, 2)
	if err != nil {
		t.Fatalf("RenderPlan failed: %v", err)
	}

	for _, s := range []string{
		"counter cnt_nginx_v4 {}",
		"counter cnt_nginx_v6 {}",
		"set nginx_ban_v4 {",
		"set nginx_ban_v6 {",
		"flags dynamic,timeout",
		"size 65536",
	} {
		if !strings.Contains(plan.SetupScript, s) {
			t.Errorf("SetupScript missing %q\n%s", s, plan.SetupScript)
		}
		if !strings.Contains(plan.CheckScript, s) {
			t.Errorf("CheckScript missing %q\n%s", s, plan.CheckScript)
		}
	}

	for _, chain := range []string{"wan_raw", "wan_inbound"} {
		body := extractChainBlock(t, plan.ChainsScript, chain)
		markers := []string{
			"@allow_v4",
			"@block_v4",
			"@feed_v4",
			"@geo_v4",
			"@nginx_ban_v4",
			"tcp dport { 8443, 9443 } return",
			"@dynamic_v4",
		}
		prev := -1
		for _, m := range markers {
			idx := strings.Index(body, m)
			if idx < 0 {
				t.Fatalf("chain %s missing %q\n%s", chain, m, body)
			}
			if idx <= prev {
				t.Fatalf("chain %s out-of-order at %q (idx=%d <= prev=%d)\n%s", chain, m, idx, prev, body)
			}
			prev = idx
		}
		if !strings.Contains(body, `log prefix "guardlab:nginx "`) {
			t.Errorf("chain %s missing nginx log prefix\n%s", chain, body)
		}
	}

	joinedChunks := strings.Join(plan.ElementChunks, "\n")
	for _, want := range []string{
		"add element inet guardlab nginx_ban_v4",
		"198.51.100.10 timeout 1200s",
		"add element inet guardlab nginx_ban_v6",
		"2001:db8::10 timeout 900s",
		"add element inet guardlab dynamic_v4",
		"203.0.113.5 timeout 600s",
	} {
		if !strings.Contains(joinedChunks, want) {
			t.Errorf("ElementChunks missing %q\n%s", want, joinedChunks)
		}
	}
}

func TestRenderNginxBanAndAutoExemptDedup(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = true
	cfg.ExemptPorts = []string{"tcp/8443", "udp/500"}

	out, err := Render(RenderInput{
		Config:             cfg,
		WanIfaces:          []string{"pppoe-wan"},
		AutoExemptTCPPorts: []string{"8443", "9443", " 9443 ", "0", "70000", "8443; drop"},
		NginxBanV4: []DynamicEntry{
			{IP: "198.51.100.10", Family: "ipv4", ExpiresSec: 1200},
		},
		NginxBanV6: []DynamicEntry{
			{IP: "2001:db8::20", Family: "ipv6", ExpiresSec: 1800},
		},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	for _, want := range []string{
		"counter cnt_nginx_v4 {}",
		"counter cnt_nginx_v6 {}",
		"198.51.100.10 timeout 1200s",
		"2001:db8::20 timeout 1800s",
		`log prefix "guardlab:nginx "`,
		"tcp dport { 8443, 9443 } return",
		"udp dport { 500 } return",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Render output missing %q\n%s", want, out)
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
