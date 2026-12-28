package cidr

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseLinesAndFilterUnsafe(t *testing.T) {
	input := `
# comment line
1.2.3.4
1.2.3.0/24 ; SBL123456
192.168.1.0/24
10.0.0.1
127.0.0.1
0.0.0.0/0
::/0
fe80::/10
fc00::/7
2001:db8::1
2001:db8::/32 # inline comment
not-an-ip
`
	v4, v6, skipped := ParseLines(strings.NewReader(input), true)
	if len(v4) != 2 {
		t.Fatalf("expected 2 v4 prefixes, got %d (%v)", len(v4), v4)
	}
	if len(v6) != 2 {
		t.Fatalf("expected 2 v6 prefixes, got %d (%v)", len(v6), v6)
	}
	if skipped < 7 {
		t.Fatalf("expected at least 7 skipped lines, got %d", skipped)
	}
}

func TestMergeV4AdjacentAndOverlapping(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("1.2.3.128/25"),
		netip.MustParsePrefix("1.2.3.0/25"),
		netip.MustParsePrefix("1.2.3.42/32"),
		netip.MustParsePrefix("5.6.7.8/32"),
		netip.MustParsePrefix("5.6.7.9/32"),
	}
	got := MergeV4(in)
	want := []string{"1.2.3.0/24", "5.6.7.8/31"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("idx %d: got %s, want %s", i, got[i], want[i])
		}
	}
}

func TestMergeV6AdjacentAndOverlapping(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("2001:db8:8000::/33"),
		netip.MustParsePrefix("2001:db8::/33"),
		netip.MustParsePrefix("2001:db8::1/128"),
		netip.MustParsePrefix("240e:100::/32"),
		netip.MustParsePrefix("240e:101::/32"),
	}
	got := MergeV6(in)
	want := []string{"2001:db8::/32", "240e:100::/31"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("idx %d: got %s, want %s", i, got[i], want[i])
		}
	}
}
