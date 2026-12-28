package feeds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
