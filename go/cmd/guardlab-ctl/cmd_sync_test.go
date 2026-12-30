package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"guardlab/internal/feeds"
	"guardlab/internal/testutil"
)

func TestSyncPublishesOnlyCurrentConfig(t *testing.T) {
	for _, change := range []bool{false, true} {
		name := "publish"
		if change {
			name = "discard_on_config_change"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("GUARDLAB_PROXY_ADDR", "127.0.0.1:0")
			env := newCLITestEnv(t)
			cache := filepath.Join(env.dataDir, "feeds")
			const old = "198.51.100.0/24\n"
			const fresh = "2001:db8::/32\n"
			const base = "config guardlab 'main'\n option enabled '0'\n option geoip_mode 'off'\n"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/first" {
					_, _ = w.Write([]byte(fresh))
					return
				}
				// The first response has been fully processed by the sequential
				// downloader. It must not be visible yet.
				first := "http://" + r.Host + "/first"
				if b, err := os.ReadFile(feeds.CacheFile(cache, feeds.CustomFeedID(first))); err != nil || string(b) != old {
					t.Errorf("published during download: %q, %v", b, err)
				}
				if runtime.GOOS != "windows" {
					// Each run uses a fresh directory, so creation of any other
					// lock file would reveal premature lock acquisition.
					for _, lock := range []string{"sync.lock", "reconcile.lock", firewallLockName, nginxLockName} {
						_, err := os.Stat(filepath.Join(env.runDir, lock))
						if (err == nil) != (lock == "sync.lock") {
							t.Errorf("unexpected lock state %s: %v", lock, err)
						}
					}
				}
				if change {
					if err := os.WriteFile(env.uciPath, []byte(base), 0o600); err != nil {
						t.Error(err)
					}
				}
				w.WriteHeader(http.StatusBadGateway)
			}))
			defer srv.Close()

			first, second := srv.URL+"/first", srv.URL+"/second?token=private-value"
			env.writeFile(t, env.uciPath, base+" list custom_feeds '"+first+"'\n list custom_feeds '"+second+"'\n")
			firstPath := feeds.CacheFile(cache, feeds.CustomFeedID(first))
			secondPath := feeds.CacheFile(cache, feeds.CustomFeedID(second))
			env.writeFile(t, firstPath, old)
			env.writeFile(t, secondPath, old)
			// Keep the MMDB fresh, avoiding any external download.
			mmdb := append(testutil.MinimalValidMMDB(), make([]byte, 101*1024)...)
			env.writeFile(t, filepath.Join(env.dataDir, "Country.mmdb"), string(mmdb))
			const previous = "2025-01-01 12:00:00"
			if err := feeds.SaveSyncReport(cache, feeds.SyncReport{Time: previous, Sources: []feeds.SourceResult{
				{ID: "mmdb", LastAttemptAt: previous, LastSuccessAt: previous},
				{ID: feeds.CustomFeedID(second), LastSuccessAt: previous},
			}}); err != nil {
				t.Fatal(err)
			}

			out, code := env.runCLI(t, "", true, "sync")
			rep := feeds.LoadPreviousSyncReport(cache)
			entries, err := os.ReadDir(env.dataDir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".sync-") {
					t.Fatalf("staging directory leaked: %s", e.Name())
				}
			}
			if strings.Contains(string(out), "private-value") {
				t.Fatal("sync leaked custom URL")
			}
			if b, err := os.ReadFile(secondPath); err != nil || string(b) != old {
				t.Fatalf("failed source overwritten: %q, %v", b, err)
			}
			b, err := os.ReadFile(firstPath)
			if err != nil {
				t.Fatal(err)
			}
			if change {
				if code == 0 || !strings.Contains(string(out), "SYNC_FAILED") || string(b) != old || rep.Time != previous {
					t.Fatalf("stale sync was not discarded: code=%d data=%q output=%s", code, b, out)
				}
				return
			}
			if code != 0 || string(b) != fresh || !rep.OK || len(rep.Sources) != 3 || rep.FeedV4Total != 1 || rep.FeedV6Total != 1 {
				t.Fatalf("unexpected sync result: code=%d data=%q output=%s", code, b, out)
			}
			if !rep.Sources[1].Cached || rep.Sources[1].LastSuccessAt != previous || rep.Sources[2].LastSuccessAt != previous || rep.Sources[2].LastAttemptAt != previous {
				t.Fatalf("cached timestamps changed: %+v", rep.Sources)
			}
		})
	}
}
