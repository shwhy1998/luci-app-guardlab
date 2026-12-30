package feeds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardlab/internal/cidr"
	"guardlab/internal/geoip"
)

type FeedDef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

func BuiltinFeeds() []FeedDef {
	return []FeedDef{
		{
			ID:   "littlejake_all",
			Name: "LittleJake 全量聚合（国内 USTC + 主流国际源，V4+V6）",
			URL:  "https://" + "cdn.jsdelivr.net/gh/LittleJake/ip-blacklist/all_blacklist.txt",
		},
		{
			ID:   "spamhaus_dropv6",
			Name: "Spamhaus DROPv6（权威恶意 IPv6 网段）",
			URL:  "https://" + "www.spamhaus.org/drop/dropv6.txt",
		},
	}
}

func BuiltinMap() map[string]FeedDef {
	m := make(map[string]FeedDef)
	for _, f := range BuiltinFeeds() {
		m[f.ID] = f
	}
	return m
}

func GeoIPURLs(cc string) (v4URL string, v6URL string) {
	low := strings.ToLower(strings.TrimSpace(cc))
	u := "https://" + "cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/" + low + ".txt"
	return u, u
}

func GeoIPDBURL() string {
	return "https://" + "cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-without-asn.mmdb"
}

// SyncStage keeps validated downloads on the cache filesystem. Only the paths
// change at publication, so large feeds need no second copy in RAM or on disk.
type SyncStage struct {
	dir     string
	pending map[string]string
}

func NewSyncStage(dataDir string) (*SyncStage, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "feeds"), 0o755); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(dataDir, ".sync-")
	if err != nil {
		return nil, err
	}
	return &SyncStage{dir: dir, pending: make(map[string]string)}, nil
}

func (s *SyncStage) Close() error { return os.RemoveAll(s.dir) }

func (s *SyncStage) path(dst string) string {
	if s != nil && s.pending[dst] != "" {
		return s.pending[dst]
	}
	return dst
}

func (s *SyncStage) write(dst string, data []byte) error {
	if s == nil {
		return WriteAtomic(dst, data)
	}
	// Unchanged text feeds do not need a flash write. MMDB mtime, in
	// contrast, determines when the next download is due.
	if filepath.Ext(dst) == ".txt" && identicalFile(s.path(dst), data) {
		return nil
	}
	tmp := filepath.Join(s.dir, filepath.Base(dst))
	if err := WriteAtomic(tmp, data); err != nil {
		return err
	}
	s.pending[dst] = tmp
	return nil
}

func identicalFile(path string, data []byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() != int64(len(data)) {
		return false
	}
	var buf [32 * 1024]byte
	for len(data) > 0 {
		n := min(len(data), len(buf))
		if _, err := io.ReadFull(f, buf[:n]); err != nil || !bytes.Equal(buf[:n], data[:n]) {
			return false
		}
		data = data[n:]
	}
	return true
}

// Publish atomically replaces each successful source under the caller's
// reconcile lock, after the caller has revalidated the config version.
func (s *SyncStage) Publish() error {
	for dst, tmp := range s.pending {
		if err := os.Rename(tmp, dst); err != nil {
			return err
		}
	}
	return nil
}

// SyncGeoIPDB reports whether a new database was downloaded and validated.
func (s *SyncStage) SyncGeoIPDB(ctx context.Context, destPath string, proxyAddr string) (bool, error) {
	if fi, err := os.Stat(destPath); err == nil && fi.Size() > 100*1024 {
		if time.Since(fi.ModTime()) < 7*24*time.Hour {
			if _, err := geoip.Open(destPath); err == nil {
				return false, nil
			}
		}
	}
	data, _, err := FetchWithFallback(ctx, GeoIPDBURL(), proxyAddr)
	if err != nil {
		return false, err
	}
	if _, err := geoip.FromBytes(data); err != nil {
		return false, fmt.Errorf("invalid mmdb payload: %w", err)
	}
	err = s.write(destPath, data)
	return err == nil, err
}

// CustomFeedID returns a stable cache ID derived from the custom feed URL.
func CustomFeedID(rawURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawURL)))
	return "custom_" + hex.EncodeToString(sum[:4])
}

// SanitizeCustomDisplay formats a custom feed display label as "<host> (<custom_id>)",
// dropping scheme, userinfo/credentials, path, query, and fragment.
func SanitizeCustomDisplay(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	id := CustomFeedID(trimmed)
	u, err := url.Parse(trimmed)
	if err != nil {
		return id
	}
	host := strings.TrimSpace(u.Host)
	if host == "" {
		return id
	}
	return fmt.Sprintf("%s (%s)", host, id)
}

type SourceResult struct {
	ID            string `json:"id"`
	Kind          string `json:"kind,omitempty"`
	DisplayName   string `json:"display_name,omitempty"`
	Status        string `json:"status,omitempty"`
	OK            bool   `json:"ok"`
	Cached        bool   `json:"cached"`
	V4Count       int    `json:"v4_count"`
	V6Count       int    `json:"v6_count"`
	LastAttemptAt string `json:"last_attempt_at,omitempty"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
	Error         string `json:"error,omitempty"`
}

type SyncReport struct {
	OK          bool           `json:"ok"`
	Time        string         `json:"time"`
	ProxyUsed   bool           `json:"proxy_used"`
	Sources     []SourceResult `json:"sources"`
	FeedV4Total int            `json:"feed_v4_total"`
	FeedV6Total int            `json:"feed_v6_total"`
	GeoV4Total  int            `json:"geo_v4_total"`
	GeoV6Total  int            `json:"geo_v6_total"`
}

func NewHTTPClient(proxyAddr string, timeout time.Duration) (*http.Client, bool) {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	usedProxy := false
	if proxyAddr != "" {
		conn, err := net.DialTimeout("tcp", proxyAddr, 300*time.Millisecond)
		if err == nil {
			conn.Close()
			if u, err := url.Parse("http://" + proxyAddr); err == nil {
				tr.Proxy = http.ProxyURL(u)
				usedProxy = true
			}
		}
	}
	return &http.Client{Transport: tr, Timeout: timeout}, usedProxy
}

func FetchWithFallback(ctx context.Context, rawURL string, proxyAddr string) ([]byte, bool, error) {
	client, usedProxy := NewHTTPClient(proxyAddr, 20*time.Second)
	data, err := doFetch(ctx, client, rawURL)
	if err == nil {
		return data, usedProxy, nil
	}
	if usedProxy {
		directClient, _ := NewHTTPClient("", 20*time.Second)
		if data2, err2 := doFetch(ctx, directClient, rawURL); err2 == nil {
			return data2, false, nil
		}
	}
	return nil, usedProxy, err
}

func doFetch(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "luci-app-guardlab")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// Check one extra byte even for chunked or transparently decompressed bodies.
	const maxBytes = 16 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("response exceeds 16 MiB")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("empty response")
	}
	return data, nil
}

func WriteAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp.*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func CacheFile(cacheDir, id string) string {
	safe := strings.NewReplacer("/", "_", ":", "_", "?", "_", "&", "_", "=", "_").Replace(id)
	return filepath.Join(cacheDir, safe+".txt")
}

// Use the same address families for download validation and firewall input.
func sourcePrefixes(id string, data []byte) ([]netip.Prefix, []netip.Prefix) {
	v4, v6, _ := cidr.ParseLines(bytes.NewReader(data), true)
	switch {
	case strings.HasPrefix(id, "geo_v4_"):
		return v4, nil
	case id == "feed_spamhaus_dropv6", strings.HasPrefix(id, "geo_v6_"):
		return nil, v6
	default:
		return v4, v6
	}
}

func sourceCounts(id string, data []byte) (int, int) {
	v4, v6 := sourcePrefixes(id, data)
	return len(v4), len(v6)
}

// SyncAll downloads requested feeds and GeoIP country zones into cacheDir, preserving
// existing cached files if a remote source fails.
func SyncAll(ctx context.Context, cacheDir string, feedIDs []string, customURLs []string, geoMode string, countries []string, proxyAddr string) SyncReport {
	return syncAll(ctx, cacheDir, feedIDs, customURLs, geoMode, countries, proxyAddr, GeoIPURLs)
}

func syncAll(ctx context.Context, cacheDir string, feedIDs []string, customURLs []string, geoMode string, countries []string, proxyAddr string, geoURLs func(string) (string, string)) SyncReport {
	return (*SyncStage)(nil).syncAll(ctx, cacheDir, feedIDs, customURLs, geoMode, countries, proxyAddr, geoURLs)
}

// SyncAll stages validated results while reading failed sources from the live cache.
func (s *SyncStage) SyncAll(ctx context.Context, cacheDir string, feedIDs []string, customURLs []string, geoMode string, countries []string, proxyAddr string) SyncReport {
	return s.syncAll(ctx, cacheDir, feedIDs, customURLs, geoMode, countries, proxyAddr, GeoIPURLs)
}

func (s *SyncStage) syncAll(ctx context.Context, cacheDir string, feedIDs []string, customURLs []string, geoMode string, countries []string, proxyAddr string, geoURLs func(string) (string, string)) SyncReport {
	now := time.Now().Format("2006-01-02 15:04:05")
	rep := SyncReport{
		OK:   true,
		Time: now,
	}
	builtins := BuiltinMap()
	prev := LoadPreviousSyncReport(cacheDir)
	prevSuccess := make(map[string]string, len(prev.Sources))
	for _, s := range prev.Sources {
		if s.ID != "" && s.LastSuccessAt != "" {
			prevSuccess[s.ID] = s.LastSuccessAt
		}
	}

	fetchOne := func(id, kind, displayName, rawURL string) SourceResult {
		res := SourceResult{
			ID:            id,
			Kind:          kind,
			DisplayName:   displayName,
			LastAttemptAt: now,
		}
		dst := CacheFile(cacheDir, id)
		data, usedProxy, err := FetchWithFallback(ctx, rawURL, proxyAddr)
		if err != nil && strings.HasPrefix(id, "custom_") {
			// Transport errors may include the full URL, including credentials.
			err = fmt.Errorf("custom feed download failed")
		}
		if usedProxy {
			rep.ProxyUsed = true
		}
		if err == nil {
			v4, v6 := sourceCounts(id, data)
			if v4+v6 == 0 {
				err = fmt.Errorf("no valid CIDRs parsed")
			} else if werr := s.write(dst, data); werr != nil {
				err = werr
			} else {
				res.OK = true
				res.Status = "ok"
				res.LastSuccessAt = now
				res.V4Count = v4
				res.V6Count = v6
				return res
			}
		}
		res.Error = err.Error()
		// Fallback to cached file if available
		if cachedData, cerr := os.ReadFile(dst); cerr == nil {
			v4, v6 := sourceCounts(id, cachedData)
			if v4+v6 > 0 {
				res.Cached = true
				res.Status = "cached"
				res.LastSuccessAt = prevSuccess[id]
				res.V4Count = v4
				res.V6Count = v6
				return res
			}
		}
		res.Status = "unavailable"
		rep.OK = false
		return res
	}

	for _, id := range feedIDs {
		def, ok := builtins[id]
		if !ok {
			continue
		}
		rep.Sources = append(rep.Sources, fetchOne("feed_"+id, "builtin", def.Name, def.URL))
	}
	for _, u := range customURLs {
		u = strings.TrimSpace(u)
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		rep.Sources = append(rep.Sources, fetchOne(CustomFeedID(u), "custom", SanitizeCustomDisplay(u), u))
	}
	shouldSyncGeo := (geoMode == "allow" || geoMode == "block" || geoMode == "rules") && len(countries) > 0
	if shouldSyncGeo {
		seenCC := make(map[string]bool, len(countries))
		for _, cc := range countries {
			cc = strings.TrimSpace(cc)
			if len(cc) != 2 {
				continue
			}
			low := strings.ToLower(cc)
			if seenCC[low] {
				continue
			}
			seenCC[low] = true
			upper := strings.ToUpper(low)
			v4u, v6u := geoURLs(low)
			if v4u != v6u {
				rep.Sources = append(rep.Sources, fetchOne("geo_v4_"+low, "geo_v4", fmt.Sprintf("GeoIP %s (IPv4)", upper), v4u))
				rep.Sources = append(rep.Sources, fetchOne("geo_v6_"+low, "geo_v6", fmt.Sprintf("GeoIP %s (IPv6)", upper), v6u))
				continue
			}
			// Combined dual-stack source (Loyalsoldier/geoip text/<cc>.txt): fetch once, split into v4/v6 cache files.
			data, usedProxy, fetchErr := FetchWithFallback(ctx, v4u, proxyAddr)
			if usedProxy {
				rep.ProxyUsed = true
			}
			recordFamily := func(id, kind, displayName string) SourceResult {
				res := SourceResult{
					ID:            id,
					Kind:          kind,
					DisplayName:   displayName,
					LastAttemptAt: now,
				}
				dst := CacheFile(cacheDir, id)
				err := fetchErr
				if err == nil {
					v4, v6 := sourceCounts(id, data)
					if v4+v6 == 0 {
						err = fmt.Errorf("no valid CIDRs parsed")
					} else if werr := s.write(dst, data); werr != nil {
						err = werr
					} else {
						res.OK = true
						res.Status = "ok"
						res.LastSuccessAt = now
						res.V4Count = v4
						res.V6Count = v6
						return res
					}
				}
				res.Error = err.Error()
				if cachedData, cerr := os.ReadFile(dst); cerr == nil {
					v4, v6 := sourceCounts(id, cachedData)
					if v4+v6 > 0 {
						res.Cached = true
						res.Status = "cached"
						res.LastSuccessAt = prevSuccess[id]
						res.V4Count = v4
						res.V6Count = v6
						return res
					}
				}
				res.Status = "unavailable"
				rep.OK = false
				return res
			}
			rep.Sources = append(rep.Sources, recordFamily("geo_v4_"+low, "geo_v4", fmt.Sprintf("GeoIP %s (IPv4)", upper)))
			rep.Sources = append(rep.Sources, recordFamily("geo_v6_"+low, "geo_v6", fmt.Sprintf("GeoIP %s (IPv6)", upper)))
		}
	}

	fv4, fv6 := s.loadMergedFeeds(cacheDir, feedIDs, customURLs)
	rep.FeedV4Total = len(fv4)
	rep.FeedV6Total = len(fv6)
	if shouldSyncGeo {
		geo := s.loadGeoIPDetailed(cacheDir, countries, "block")
		rep.GeoV4Total = len(geo.V4)
		rep.GeoV6Total = len(geo.V6)
	}

	return rep
}

// LoadPreviousSyncReport loads last_sync.json next to cacheDir, returning a zero
// SyncReport if missing or corrupt.
func LoadPreviousSyncReport(cacheDir string) SyncReport {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(cacheDir), "last_sync.json"))
	if err != nil {
		return SyncReport{}
	}
	var rep SyncReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return SyncReport{}
	}
	return rep
}

// SaveSyncReport persists the final report after all sync tasks have finished.
func SaveSyncReport(cacheDir string, rep SyncReport) error {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(filepath.Join(filepath.Dir(cacheDir), "last_sync.json"), b)
}

func LoadMergedFeeds(cacheDir string, feedIDs []string, customURLs []string) (v4 []netip.Prefix, v6 []netip.Prefix) {
	return (*SyncStage)(nil).loadMergedFeeds(cacheDir, feedIDs, customURLs)
}

func (s *SyncStage) loadMergedFeeds(cacheDir string, feedIDs []string, customURLs []string) (v4 []netip.Prefix, v6 []netip.Prefix) {
	var raw4, raw6 []netip.Prefix
	load := func(id string) {
		data, err := os.ReadFile(s.path(CacheFile(cacheDir, id)))
		if err != nil {
			return
		}
		a4, a6 := sourcePrefixes(id, data)
		raw4 = append(raw4, a4...)
		raw6 = append(raw6, a6...)
	}
	for _, id := range feedIDs {
		load("feed_" + id)
	}
	for _, u := range customURLs {
		u = strings.TrimSpace(u)
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		load(CustomFeedID(u))
	}
	return cidr.MergeV4(raw4), cidr.MergeV6(raw6)
}

type GeoLoadResult struct {
	V4                 []netip.Prefix `json:"v4"`
	V6                 []netip.Prefix `json:"v6"`
	V4Complete         bool           `json:"v4_complete"`
	V6Complete         bool           `json:"v6_complete"`
	MissingV4Countries []string       `json:"missing_v4_countries,omitempty"`
	MissingV6Countries []string       `json:"missing_v6_countries,omitempty"`
}

// LoadGeoIPDetailed loads cached per-country GeoIP prefixes and reports per-family
// completeness. In "allow" mode, an incomplete IP family is cleared to nil to avoid
// blocking legitimate traffic from missing countries; in "block" mode, all valid
// cached prefixes are returned along with missing-country metadata.
func LoadGeoIPDetailed(cacheDir string, countries []string, mode string) GeoLoadResult {
	return (*SyncStage)(nil).loadGeoIPDetailed(cacheDir, countries, mode)
}

func (s *SyncStage) loadGeoIPDetailed(cacheDir string, countries []string, mode string) GeoLoadResult {
	res := GeoLoadResult{
		V4Complete: true,
		V6Complete: true,
	}
	var raw4, raw6 []netip.Prefix
	seen := make(map[string]bool, len(countries))
	for _, cc := range countries {
		trimmed := strings.TrimSpace(cc)
		low := strings.ToLower(trimmed)
		if len(low) != 2 {
			res.V4Complete = false
			res.V6Complete = false
			if upper := strings.ToUpper(trimmed); upper != "" {
				res.MissingV4Countries = append(res.MissingV4Countries, upper)
				res.MissingV6Countries = append(res.MissingV6Countries, upper)
			}
			continue
		}
		if seen[low] {
			continue
		}
		seen[low] = true
		upper := strings.ToUpper(low)
		var a4, a6 []netip.Prefix
		if data, err := os.ReadFile(s.path(CacheFile(cacheDir, "geo_v4_"+low))); err == nil {
			a4, _, _ = cidr.ParseLines(bytes.NewReader(data), true)
		}
		if data, err := os.ReadFile(s.path(CacheFile(cacheDir, "geo_v6_"+low))); err == nil {
			_, a6, _ = cidr.ParseLines(bytes.NewReader(data), true)
		}
		if len(a4) == 0 {
			res.V4Complete = false
			res.MissingV4Countries = append(res.MissingV4Countries, upper)
		} else {
			raw4 = append(raw4, a4...)
		}
		if len(a6) == 0 {
			res.V6Complete = false
			res.MissingV6Countries = append(res.MissingV6Countries, upper)
		} else {
			raw6 = append(raw6, a6...)
		}
	}
	if mode != "allow" || res.V4Complete {
		res.V4 = cidr.MergeV4(raw4)
	}
	if mode != "allow" || res.V6Complete {
		res.V6 = cidr.MergeV6(raw6)
	}
	return res
}

// LoadGeoIPForPolicy omits an incomplete allow set: using only the remaining
// countries would block legitimate traffic from every missing country.
func LoadGeoIPForPolicy(cacheDir string, countries []string, mode string) (v4 []netip.Prefix, v6 []netip.Prefix) {
	res := LoadGeoIPDetailed(cacheDir, countries, mode)
	return res.V4, res.V6
}

func LoadMergedGeoIP(cacheDir string, countries []string) (v4 []netip.Prefix, v6 []netip.Prefix) {
	res := LoadGeoIPDetailed(cacheDir, countries, "block")
	return res.V4, res.V6
}
