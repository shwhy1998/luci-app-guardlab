package feeds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestInvalidResponsesKeepCache(t *testing.T) {
	const old = "198.51.100.0/24\n"
	const prefix = "203.0.113.0/24\n"
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"partial", http.StatusPartialContent, prefix},
		{"too large", http.StatusOK, prefix + strings.Repeat("#\n", 8<<20)},
		{"scanner failure", http.StatusOK, prefix + strings.Repeat("x", 1<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				w.(http.Flusher).Flush()
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			dir := filepath.Join(t.TempDir(), "feeds")
			path := CacheFile(dir, CustomFeedID(srv.URL))
			if err := WriteAtomic(path, []byte(old)); err != nil {
				t.Fatal(err)
			}
			rep := SyncAll(context.Background(), dir, nil, []string{srv.URL}, "off", nil, "")
			checkFallback(t, rep.Sources[0], path, old)
		})
	}
}

func checkFallback(t *testing.T, src SourceResult, path, old string) {
	t.Helper()
	if src.OK || !src.Cached || src.Error == "" {
		t.Fatalf("expected reported failure and cache fallback, got %+v", src)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != old {
		t.Fatalf("cache changed: size=%d err=%v", len(b), err)
	}
}

func TestCustomDownloadErrorRedactedBeforeReportSave(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "feeds")
	path := filepath.Join(dir, "last_sync.json")
	rawURL := "http://127.0.0.1/private?token=test-secret"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep := SyncAll(ctx, cache, nil, []string{rawURL}, "off", nil, "")
	if rep.OK || len(rep.Sources) != 1 || rep.Sources[0].Error == "" {
		t.Fatalf("missing failure report")
	}
	src := rep.Sources[0]
	if src.Kind != "custom" || src.Status != "unavailable" || src.LastAttemptAt != rep.Time || src.LastSuccessAt != "" {
		t.Fatalf("unexpected unavailable metadata: %+v", src)
	}
	if want := "127.0.0.1 (" + CustomFeedID(rawURL) + ")"; src.DisplayName != want {
		t.Fatalf("unexpected DisplayName: got %q want %q", src.DisplayName, want)
	}
	for _, leak := range []string{"test-secret", "private", "127.0.0.1", "http://"} {
		if strings.Contains(src.Error, leak) {
			t.Fatalf("error leaked %q: %q", leak, src.Error)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("SyncAll should leave persistence to the caller")
	}
	if err := SaveSyncReport(cache, rep); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"test-secret", "private", "token=", "http://"} {
		if strings.Contains(string(data), leak) {
			t.Fatalf("persisted report leaked %q", leak)
		}
	}
}

func TestGeoIPAllowRequiresEveryCountryPerFamily(t *testing.T) {
	const v4 = "198.51.100.0/24\n"
	const v6 = "2001:db8:1::/48\n"
	for _, tc := range []struct {
		name, second4, second6       string
		want4, want6, allow4, allow6 int
	}{
		{"complete", v4, v6, 2, 2, 2, 2},
		{"missing v4", "", v6, 1, 2, 0, 2},
		{"broken v6", v4, "invalid\n", 2, 1, 2, 0},
		{"swapped families", v6, v4, 1, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for id, data := range map[string]string{
				"geo_v4_us": "203.0.113.0/24\n", "geo_v6_us": "2001:db8:3::/48\n",
				"geo_v4_ca": tc.second4, "geo_v6_ca": tc.second6,
			} {
				if data != "" {
					if err := os.WriteFile(CacheFile(dir, id), []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			countries := []string{"US", "CA"}
			raw4, raw6 := LoadMergedGeoIP(dir, countries)
			if len(raw4) != tc.want4 || len(raw6) != tc.want6 {
				t.Fatalf("cached counts: %d/%d", len(raw4), len(raw6))
			}
			block4, block6 := LoadGeoIPForPolicy(dir, countries, "block")
			if len(block4) != tc.want4 || len(block6) != tc.want6 {
				t.Fatalf("block counts: %d/%d", len(block4), len(block6))
			}
			allow4, allow6 := LoadGeoIPForPolicy(dir, countries, "allow")
			if len(allow4) != tc.allow4 || len(allow6) != tc.allow6 {
				t.Fatalf("allow counts: %d/%d", len(allow4), len(allow6))
			}
		})
	}
}

func TestDROPv6RejectsIPv4DuringValidationAndMerge(t *testing.T) {
	const id = "feed_spamhaus_dropv6"
	const v4 = "198.51.100.0/24\n"
	const v6 = "2001:db8::/32\n"
	dir := t.TempDir()
	for _, tc := range []struct {
		body string
		want int
	}{{v4, 0}, {v4 + v6, 1}} {
		if n4, n6 := sourceCounts(id, []byte(tc.body)); n4 != 0 || n6 != tc.want {
			t.Fatalf("DROPv6 validation counts = %d/%d, want 0/%d", n4, n6, tc.want)
		}
		if err := WriteAtomic(CacheFile(dir, id), []byte(tc.body)); err != nil {
			t.Fatal(err)
		}
		a4, a6 := LoadMergedFeeds(dir, []string{"spamhaus_dropv6"}, nil)
		if len(a4) != 0 || len(a6) != tc.want {
			t.Fatalf("unexpected DROPv6 firewall inputs %v, %v", a4, a6)
		}
	}
}

func TestGeoWrongFamilyKeepsCache(t *testing.T) {
	const v4 = "198.51.100.0/24\n"
	const v6 = "2001:db8::/32\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v4" {
			_, _ = w.Write([]byte(v6))
		} else {
			_, _ = w.Write([]byte(v4))
		}
	}))
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "feeds")
	for id, data := range map[string]string{"geo_v4_us": v4, "geo_v6_us": v6} {
		if err := WriteAtomic(CacheFile(dir, id), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	urls := func(string) (string, string) { return srv.URL + "/v4", srv.URL + "/v6" }
	rep := syncAll(context.Background(), dir, nil, nil, "allow", []string{"US"}, "", urls)
	if rep.GeoV4Total != 1 || rep.GeoV6Total != 1 || len(rep.Sources) != 2 {
		t.Fatalf("missing cached GeoIP zones: %+v", rep)
	}
	checkFallback(t, rep.Sources[0], CacheFile(dir, "geo_v4_us"), v4)
	checkFallback(t, rep.Sources[1], CacheFile(dir, "geo_v6_us"), v6)
}

func TestSyncCustomFeedAndCacheFallback(t *testing.T) {
	failMode := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("# test feed\n198.51.100.0/25\n198.51.100.128/25\n2001:db8::/32\n"))
	}))
	defer srv.Close()

	dir := filepath.Join(t.TempDir(), "feeds")
	rep := SyncAll(context.Background(), dir, nil, []string{srv.URL}, "off", nil, "")
	if !rep.OK || rep.FeedV4Total != 1 || rep.FeedV6Total != 1 {
		t.Fatalf("expected merged 1 v4 + 1 v6, got %+v", rep)
	}

	// Simulate outage: should preserve previous cache
	failMode = true
	rep2 := SyncAll(context.Background(), dir, nil, []string{srv.URL}, "off", nil, "")
	if !rep2.OK || len(rep2.Sources) != 1 || !rep2.Sources[0].Cached {
		t.Fatalf("expected cached fallback on outage, got %+v", rep2)
	}
	if _, err := os.Stat(CacheFile(dir, CustomFeedID(srv.URL))); err != nil {
		t.Fatalf("cache file missing: %v", err)
	}
}

func TestSanitizeCustomDisplay(t *testing.T) {
	u1 := "https://alice:s3cr3t@feeds.example.test/private/list.txt?token=xyz#frag"
	got1 := SanitizeCustomDisplay(u1)
	want1 := "feeds.example.test (" + CustomFeedID(u1) + ")"
	if got1 != want1 {
		t.Fatalf("got %q, want %q", got1, want1)
	}
	for _, secret := range []string{"alice", "s3cr3t", "private", "list.txt", "token", "xyz", "frag", "https://"} {
		if strings.Contains(got1, secret) {
			t.Fatalf("sanitized display leaked %q: %q", secret, got1)
		}
	}

	u2 := "  http://user:pass@198.51.100.10:8443/feed?key=secret  "
	got2 := SanitizeCustomDisplay(u2)
	want2 := "198.51.100.10:8443 (" + CustomFeedID(u2) + ")"
	if got2 != want2 {
		t.Fatalf("got %q, want %q", got2, want2)
	}

	for _, bad := range []string{"://bad-url", "/relative/path?token=secret", ""} {
		if got := SanitizeCustomDisplay(bad); got != CustomFeedID(bad) {
			t.Fatalf("bad URL %q: got %q, want %q", bad, got, CustomFeedID(bad))
		}
	}
}

func TestSourceMetadataAndLastSuccessAtPreservation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "feeds")

	// Missing and corrupt previous reports should return zero SyncReport.
	if got := LoadPreviousSyncReport(dir); got.OK || got.Time != "" || len(got.Sources) != 0 {
		t.Fatalf("expected zero SyncReport when missing, got %+v", got)
	}
	reportPath := filepath.Join(filepath.Dir(dir), "last_sync.json")
	if err := WriteAtomic(reportPath, []byte("{corrupt")); err != nil {
		t.Fatal(err)
	}
	if got := LoadPreviousSyncReport(dir); got.OK || got.Time != "" || len(got.Sources) != 0 {
		t.Fatalf("expected zero SyncReport when corrupt, got %+v", got)
	}

	failCustom := false
	failGeo := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/custom":
			if failCustom {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte("198.51.100.0/24\n"))
		case "/geo4":
			if failGeo {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte("203.0.113.0/24\n"))
		case "/geo6":
			if failGeo {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte("2001:db8::/32\n"))
		}
	}))
	defer srv.Close()

	customURL := srv.URL + "/custom?token=secret-token"
	geoURLs := func(string) (string, string) {
		return srv.URL + "/geo4", srv.URL + "/geo6"
	}

	// First sync succeeds for custom + geo_v4 + geo_v6.
	rep1 := syncAll(context.Background(), dir, nil, []string{customURL}, "block", []string{"us"}, "", geoURLs)
	if !rep1.OK || len(rep1.Sources) != 3 {
		t.Fatalf("expected 3 successful sources, got %+v", rep1)
	}
	for i, want := range []struct {
		kind, display string
	}{
		{"custom", SanitizeCustomDisplay(customURL)},
		{"geo_v4", "GeoIP US (IPv4)"},
		{"geo_v6", "GeoIP US (IPv6)"},
	} {
		s := rep1.Sources[i]
		if s.Kind != want.kind || s.DisplayName != want.display || s.Status != "ok" || !s.OK || s.Cached {
			t.Fatalf("source[%d] mismatch: got %+v", i, s)
		}
		if s.LastAttemptAt != rep1.Time || s.LastSuccessAt != rep1.Time {
			t.Fatalf("source[%d] timestamps mismatch: %+v vs report %q", i, s, rep1.Time)
		}
	}

	// Override persisted LastSuccessAt to an older timestamp to verify preservation.
	const earlier = "2026-01-01 00:00:00"
	for i := range rep1.Sources {
		rep1.Sources[i].LastSuccessAt = earlier
	}
	if err := SaveSyncReport(dir, rep1); err != nil {
		t.Fatal(err)
	}

	// Second sync: custom falls back to cache, geo fails without cache for CA,
	// and US geo falls back to cache too.
	failCustom = true
	failGeo = true
	rep2 := syncAll(context.Background(), dir, nil, []string{customURL}, "block", []string{"us", "ca"}, "", geoURLs)
	if rep2.OK {
		t.Fatalf("expected overall failure when CA geo has no cache, got %+v", rep2)
	}
	byID := make(map[string]SourceResult, len(rep2.Sources))
	for _, s := range rep2.Sources {
		byID[s.ID] = s
	}

	for _, id := range []string{CustomFeedID(customURL), "geo_v4_us", "geo_v6_us"} {
		s := byID[id]
		if s.Status != "cached" || s.OK || !s.Cached || s.LastAttemptAt != rep2.Time || s.LastSuccessAt != earlier {
			t.Fatalf("cached source %s mismatch: %+v", id, s)
		}
	}
	for _, id := range []string{"geo_v4_ca", "geo_v6_ca"} {
		s := byID[id]
		if s.Status != "unavailable" || s.OK || s.Cached || s.LastAttemptAt != rep2.Time || s.LastSuccessAt != "" {
			t.Fatalf("unavailable source %s mismatch: %+v", id, s)
		}
	}

	// Builtin metadata verification using canceled context + pre-seeded cache (no network).
	if err := WriteAtomic(CacheFile(dir, "feed_littlejake_all"), []byte("198.51.100.0/24\n")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	repBuiltin := SyncAll(ctx, dir, []string{"littlejake_all"}, nil, "off", nil, "")
	if len(repBuiltin.Sources) != 1 {
		t.Fatalf("expected 1 builtin source, got %+v", repBuiltin)
	}
	bs := repBuiltin.Sources[0]
	if bs.Kind != "builtin" || bs.DisplayName != BuiltinMap()["littlejake_all"].Name || bs.Status != "cached" || !bs.Cached {
		t.Fatalf("builtin metadata mismatch: %+v", bs)
	}
}

func TestLoadGeoIPDetailedPerFamilyCompleteness(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"geo_v4_us": "198.51.100.0/24\n",
		"geo_v6_us": "2001:db8:1::/48\n",
		"geo_v4_ca": "203.0.113.0/24\n",
		// geo_v6_ca intentionally missing
	}
	for id, data := range files {
		if err := WriteAtomic(CacheFile(dir, id), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}

	countries := []string{"us", "CA", "us"}

	allowRes := LoadGeoIPDetailed(dir, countries, "allow")
	if !allowRes.V4Complete || allowRes.V6Complete {
		t.Fatalf("unexpected completeness in allow mode: %+v", allowRes)
	}
	if len(allowRes.V4) != 2 || allowRes.V6 != nil {
		t.Fatalf("allow mode should keep complete V4 and nil incomplete V6: %+v", allowRes)
	}
	if len(allowRes.MissingV4Countries) != 0 || !reflect.DeepEqual(allowRes.MissingV6Countries, []string{"CA"}) {
		t.Fatalf("unexpected missing countries in allow mode: %+v", allowRes)
	}

	blockRes := LoadGeoIPDetailed(dir, countries, "block")
	if !blockRes.V4Complete || blockRes.V6Complete {
		t.Fatalf("unexpected completeness in block mode: %+v", blockRes)
	}
	if len(blockRes.V4) != 2 || len(blockRes.V6) != 1 {
		t.Fatalf("block mode should return all valid loaded prefixes: %+v", blockRes)
	}
	if len(blockRes.MissingV4Countries) != 0 || !reflect.DeepEqual(blockRes.MissingV6Countries, []string{"CA"}) {
		t.Fatalf("unexpected missing countries in block mode: %+v", blockRes)
	}

	// Add valid V6 for CA and check complete case.
	if err := WriteAtomic(CacheFile(dir, "geo_v6_ca"), []byte("2001:db8:2::/48\n")); err != nil {
		t.Fatal(err)
	}
	fullRes := LoadGeoIPDetailed(dir, countries, "allow")
	if !fullRes.V4Complete || !fullRes.V6Complete || len(fullRes.V4) != 2 || len(fullRes.V6) != 2 {
		t.Fatalf("expected full completeness, got %+v", fullRes)
	}
}
