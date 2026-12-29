package banmeta

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"guardlab/internal/feeds"
)

// Entry describes metadata for a temporary manual or linkage ban stored in tmpfs.
type Entry struct {
	IP        string `json:"ip"`
	Source    string `json:"source"`
	Reason    string `json:"reason"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

// Load reads ban metadata from path, ignoring missing or corrupt files and
// pruning entries expired at unix timestamp now.
func Load(path string, now int64) map[string]Entry {
	out := make(map[string]Entry)
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return out
	}
	var raw map[string]Entry
	if err := json.Unmarshal(data, &raw); err != nil {
		return out
	}
	for k, e := range raw {
		ip := normalizeIP(e.IP)
		if ip == "" {
			ip = normalizeIP(k)
		}
		if ip == "" || isExpired(e, now) {
			continue
		}
		e.IP = ip
		out[ip] = e
	}
	return out
}

// Upsert inserts or updates a ban metadata entry and writes the map atomically.
func Upsert(path string, e Entry, now int64) error {
	ip := normalizeIP(e.IP)
	if ip == "" {
		return fmt.Errorf("banmeta: empty ip")
	}
	e.IP = ip

	m := Load(path, now)
	if isExpired(e, now) {
		delete(m, ip)
	} else {
		m[ip] = e
	}
	return writeMap(path, m)
}

// Remove deletes metadata for ip and writes the map atomically, or no-ops if absent.
func Remove(path, ip string, now int64) error {
	norm := normalizeIP(ip)
	if norm == "" {
		return nil
	}
	m := Load(path, now)
	if _, ok := m[norm]; !ok {
		return nil
	}
	delete(m, norm)
	return writeMap(path, m)
}

func writeMap(path string, m map[string]Entry) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return feeds.WriteAtomic(path, b)
}

func isExpired(e Entry, now int64) bool {
	return e.ExpiresAt > 0 && e.ExpiresAt <= now
}

func normalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return s
}
