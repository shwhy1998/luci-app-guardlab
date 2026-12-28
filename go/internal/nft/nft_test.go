package nft

import (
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
