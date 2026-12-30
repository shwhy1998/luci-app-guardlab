package banmeta

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"guardlab/internal/feeds"
)

// Entry describes metadata for a temporary manual or linkage ban stored in tmpfs.
type Entry struct {
	IP        string   `json:"ip"`
	Source    string   `json:"source"`
	Sources   []string `json:"sources,omitempty"`
	Reason    string   `json:"reason"`
	Site      string   `json:"site,omitempty"`
	Port      int      `json:"port,omitempty"`
	CreatedAt int64    `json:"created_at"`
	ExpiresAt int64    `json:"expires_at"`
}

// Load reads ban metadata from path, ignoring missing or corrupt files and
// pruning entries expired at unix timestamp now.
func Load(path string, now int64) map[string]Entry {
	m, err := LoadStrict(path, now)
	if err != nil {
		return make(map[string]Entry)
	}
	return m
}

// LoadStrict reads ban metadata from path and prunes entries expired at unix
// timestamp now. A missing file (os.ErrNotExist) returns an empty map and a nil
// error; corrupt JSON or unreadable paths return a non-nil error so callers can
// surface degraded metadata status.
func LoadStrict(path string, now int64) (map[string]Entry, error) {
	m, _, _, err := loadRawAndPrune(path, now)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// Upsert inserts or updates a ban metadata entry and writes the map atomically.
// Expired entries in the store are pruned on write.
//
// When updating an existing non-expired entry for the same normalized IP:
//   - Sources are merged uniquely and sorted (preserving both Source and Sources).
//   - ExpiresAt defaults to max(existing.ExpiresAt, e.ExpiresAt) so an existing
//     ban is never unintentionally shortened (to shorten or clear an active ban,
//     call Remove before Upsert).
//   - Site and Port from the existing entry are preserved if e leaves them empty.
func Upsert(path string, e Entry, now int64) error {
	ip := normalizeIP(e.IP)
	if ip == "" {
		return fmt.Errorf("banmeta: empty ip")
	}
	e.IP = ip
	e.Source = strings.TrimSpace(e.Source)
	e.Site = strings.TrimSpace(e.Site)

	m, _, _, err := loadRawAndPrune(path, now)
	if err != nil {
		return err
	}

	if existing, ok := m[ip]; ok {
		m[ip] = mergeEntries(existing, e)
	} else if isExpired(e, now) {
		delete(m, ip)
	} else {
		e.Sources = collectSources(e.Source, e.Sources)
		if e.Source == "" && len(e.Sources) > 0 {
			e.Source = e.Sources[0]
		}
		m[ip] = e
	}
	return writeMap(path, m)
}

// Remove deletes metadata for ip, prunes any entries expired at unix timestamp
// now, and writes the updated map atomically. Missing files are treated as a
// no-op; read, parse, and write errors are returned accurately.
func Remove(path, ip string, now int64) error {
	norm := normalizeIP(ip)
	if norm == "" {
		return nil
	}
	m, exists, pruned, err := loadRawAndPrune(path, now)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	_, removed := m[norm]
	if removed {
		delete(m, norm)
	}
	if !removed && !pruned {
		return nil
	}
	return writeMap(path, m)
}

func loadRawAndPrune(path string, now int64) (map[string]Entry, bool, bool, error) {
	out := make(map[string]Entry)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, false, false, nil
		}
		return nil, false, false, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return out, true, false, nil
	}
	var raw map[string]Entry
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, true, false, err
	}
	pruned := false
	for k, e := range raw {
		ip := normalizeIP(e.IP)
		if ip == "" {
			ip = normalizeIP(k)
		}
		if ip == "" || isExpired(e, now) {
			pruned = true
			continue
		}
		e.IP = ip
		e.Source = strings.TrimSpace(e.Source)
		e.Site = strings.TrimSpace(e.Site)
		if len(e.Sources) > 0 {
			e.Sources = collectSources("", e.Sources)
		}
		if existing, ok := out[ip]; ok {
			out[ip] = mergeEntries(existing, e)
			pruned = true
		} else {
			out[ip] = e
		}
	}
	return out, true, pruned, nil
}

func mergeEntries(existing, incoming Entry) Entry {
	merged := existing
	if ip := normalizeIP(incoming.IP); ip != "" {
		merged.IP = ip
	} else {
		merged.IP = normalizeIP(existing.IP)
	}

	sources := collectSources(existing.Source, existing.Sources, []string{incoming.Source}, incoming.Sources)
	merged.Sources = sources

	if src := strings.TrimSpace(incoming.Source); src != "" {
		merged.Source = src
	} else if merged.Source = strings.TrimSpace(merged.Source); merged.Source == "" && len(sources) > 0 {
		merged.Source = sources[0]
	}

	if incoming.Reason != "" {
		merged.Reason = incoming.Reason
	}

	if site := strings.TrimSpace(incoming.Site); site != "" {
		merged.Site = site
	} else {
		merged.Site = strings.TrimSpace(existing.Site)
	}

	if incoming.Port > 0 {
		merged.Port = incoming.Port
	}

	if incoming.CreatedAt > 0 && (existing.CreatedAt <= 0 || incoming.CreatedAt < existing.CreatedAt) {
		merged.CreatedAt = incoming.CreatedAt
	}

	// Keep the longer ExpiresAt by default so concurrent updates never shorten
	// an active ban unintentionally.
	merged.ExpiresAt = max(existing.ExpiresAt, incoming.ExpiresAt)
	return merged
}

func collectSources(primary string, lists ...[]string) []string {
	seen := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		seen[s] = struct{}{}
	}
	add(primary)
	for _, list := range lists {
		for _, s := range list {
			add(s)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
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
