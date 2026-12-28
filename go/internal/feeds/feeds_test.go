package feeds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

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
