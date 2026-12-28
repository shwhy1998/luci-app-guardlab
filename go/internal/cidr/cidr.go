package cidr

import (
	"bufio"
	"encoding/binary"
	"io"
	"math"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
)

// ParseLines parses IPv4/IPv6 addresses or CIDR prefixes from text lines.
// Comments starting with '#' or ';' are ignored.
// If filterUnsafe is true, default routes (/0), loopback, private, link-local,
// and multicast prefixes are skipped to protect LAN/router access from poisoned feeds.
func ParseLines(r io.Reader, filterUnsafe bool) (v4 []netip.Prefix, v6 []netip.Prefix, skipped int) {
	sc := bufio.NewScanner(r)
	buf := make([]byte, 64*1024)
	sc.Buffer(buf, 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		p, ok := ParseToken(fields[0])
		if !ok {
			skipped++
			continue
		}
		if filterUnsafe && isUnsafeFeedPrefix(p) {
			skipped++
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	// A read failure (including an oversized line) invalidates the entire feed.
	if sc.Err() != nil {
		return nil, nil, skipped + 1
	}
	return v4, v6, skipped
}

// ParseToken parses a single IP address or CIDR prefix and normalizes it.
func ParseToken(tok string) (netip.Prefix, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(tok, "/") {
		p, err := netip.ParsePrefix(tok)
		if err != nil {
			return netip.Prefix{}, false
		}
		addr := p.Addr()
		if addr.Is4In6() {
			diff := p.Bits() - 96
			if diff < 0 {
				diff = 0
			}
			p = netip.PrefixFrom(addr.Unmap(), diff)
		}
		return p.Masked(), true
	}
	addr, err := netip.ParseAddr(tok)
	if err != nil {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func isUnsafeFeedPrefix(p netip.Prefix) bool {
	if p.Bits() == 0 {
		return true
	}
	a := p.Addr()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	// Reject overly broad prefixes (e.g. /1..7 for IPv4, /1..11 for IPv6) in external feeds
	if a.Is4() && p.Bits() < 8 {
		return true
	}
	if a.Is6() && p.Bits() < 12 {
		return true
	}
	return false
}

type range32 struct {
	start uint32
	end   uint32
}

// MergeV4 merges overlapping and adjacent IPv4 prefixes into minimal disjoint CIDRs.
func MergeV4(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 {
		return nil
	}
	ranges := make([]range32, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() {
			continue
		}
		p = p.Masked()
		b := p.Addr().As4()
		start := binary.BigEndian.Uint32(b[:])
		var end uint32
		if p.Bits() == 0 {
			end = math.MaxUint32
		} else {
			mask := ^uint32(0) >> uint(p.Bits())
			end = start | mask
		}
		ranges = append(ranges, range32{start: start, end: end})
	}
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})

	merged := make([]range32, 0, len(ranges))
	cur := ranges[0]
	for _, r := range ranges[1:] {
		if cur.end == math.MaxUint32 || r.start <= cur.end+1 {
			if r.end > cur.end {
				cur.end = r.end
			}
		} else {
			merged = append(merged, cur)
			cur = r
		}
	}
	merged = append(merged, cur)

	out := make([]netip.Prefix, 0, len(merged))
	for _, r := range merged {
		s := r.start
		for {
			maxStep := 32
			if s != 0 {
				maxStep = bits.TrailingZeros32(s)
			}
			rem := uint64(r.end) - uint64(s) + 1
			remBits := bits.Len64(rem) - 1
			step := maxStep
			if remBits < step {
				step = remBits
			}
			prefixLen := 32 - step
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], s)
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), prefixLen))
			if step == 32 {
				break
			}
			block := uint64(1) << uint(step)
			next := uint64(s) + block
			if next > uint64(r.end) || next > math.MaxUint32 {
				break
			}
			s = uint32(next)
		}
	}
	return out
}

type u128 struct {
	hi uint64
	lo uint64
}

func (a u128) cmp(b u128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func (a u128) isMax() bool {
	return a.hi == math.MaxUint64 && a.lo == math.MaxUint64
}

func (a u128) add1() u128 {
	lo := a.lo + 1
	hi := a.hi
	if lo == 0 {
		hi++
	}
	return u128{hi: hi, lo: lo}
}

func (a u128) sub(b u128) u128 {
	lo, borrow := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, borrow)
	return u128{hi: hi, lo: lo}
}

func (a u128) trailingZeros() int {
	if a.lo != 0 {
		return bits.TrailingZeros64(a.lo)
	}
	if a.hi != 0 {
		return 64 + bits.TrailingZeros64(a.hi)
	}
	return 128
}

func (a u128) bitLen() int {
	if a.hi != 0 {
		return 64 + bits.Len64(a.hi)
	}
	return bits.Len64(a.lo)
}

func (a u128) addPow2(exp int) (u128, bool) {
	if exp >= 128 {
		return u128{}, true
	}
	if exp < 64 {
		lo, carry := bits.Add64(a.lo, uint64(1)<<uint(exp), 0)
		hi, overflow := bits.Add64(a.hi, 0, carry)
		return u128{hi: hi, lo: lo}, overflow != 0
	}
	hi, overflow := bits.Add64(a.hi, uint64(1)<<uint(exp-64), 0)
	return u128{hi: hi, lo: a.lo}, overflow != 0
}

type range128 struct {
	start u128
	end   u128
}

// MergeV6 merges overlapping and adjacent IPv6 prefixes into minimal disjoint CIDRs.
func MergeV6(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 {
		return nil
	}
	ranges := make([]range128, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is6() {
			continue
		}
		p = p.Masked()
		b := p.Addr().As16()
		start := u128{
			hi: binary.BigEndian.Uint64(b[0:8]),
			lo: binary.BigEndian.Uint64(b[8:16]),
		}
		var end u128
		pb := p.Bits()
		switch {
		case pb == 0:
			end = u128{hi: math.MaxUint64, lo: math.MaxUint64}
		case pb < 64:
			hiMask := ^uint64(0) >> uint(pb)
			end = u128{hi: start.hi | hiMask, lo: math.MaxUint64}
		case pb == 64:
			end = u128{hi: start.hi, lo: math.MaxUint64}
		default:
			loMask := ^uint64(0) >> uint(pb-64)
			end = u128{hi: start.hi, lo: start.lo | loMask}
		}
		ranges = append(ranges, range128{start: start, end: end})
	}
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if c := ranges[i].start.cmp(ranges[j].start); c != 0 {
			return c < 0
		}
		return ranges[i].end.cmp(ranges[j].end) < 0
	})

	merged := make([]range128, 0, len(ranges))
	cur := ranges[0]
	for _, r := range ranges[1:] {
		if cur.end.isMax() || r.start.cmp(cur.end.add1()) <= 0 {
			if r.end.cmp(cur.end) > 0 {
				cur.end = r.end
			}
		} else {
			merged = append(merged, cur)
			cur = r
		}
	}
	merged = append(merged, cur)

	out := make([]netip.Prefix, 0, len(merged))
	for _, r := range merged {
		s := r.start
		for {
			maxStep := s.trailingZeros()
			diff := r.end.sub(s)
			var remBits int
			if diff.isMax() {
				remBits = 128
			} else {
				remBits = diff.add1().bitLen() - 1
			}
			step := maxStep
			if remBits < step {
				step = remBits
			}
			prefixLen := 128 - step
			var b [16]byte
			binary.BigEndian.PutUint64(b[0:8], s.hi)
			binary.BigEndian.PutUint64(b[8:16], s.lo)
			out = append(out, netip.PrefixFrom(netip.AddrFrom16(b), prefixLen))
			if step == 128 {
				break
			}
			next, overflow := s.addPow2(step)
			if overflow || next.cmp(r.end) > 0 {
				break
			}
			s = next
		}
	}
	return out
}
