package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"guardlab/internal/feeds"
	"guardlab/internal/nft"
)

func TestReadConfigFailure(t *testing.T) {
	if mode := os.Getenv("GUARDLAB_TEST_BAD_UCI"); mode != "" {
		os.Args = []string{"guardlab-ctl", mode}
		main()
		return
	}
	for _, mode := range []string{"status", "sync"} {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestReadConfigFailure$")
		cmd.Env = append(os.Environ(), "GUARDLAB_TEST_BAD_UCI="+mode,
			"GUARDLAB_UCI_PATH="+filepath.Join(dir, "missing"),
			"GUARDLAB_RUN_DIR="+dir, "GUARDLAB_DATA_DIR="+dir)
		out, err := cmd.Output()
		var res map[string]any
		if err == nil || json.Unmarshal(out, &res) != nil || res["ok"] != false || res["error"] != "read GuardLab config failed" {
			t.Fatalf("%s should report failed config read, got %s (%v)", mode, out, err)
		}
	}
}

func TestSyncMMDBReport(t *testing.T) {
	// Minimal MMDB tree, separator and metadata for a usable old database.
	valid := append(make([]byte, 22), "\xab\xcd\xefMaxMind.com\xe3\x4anode_count\xc1\x01\x4brecord_size\xa1\x18\x4aip_version\xa1\x04"...)
	for _, tt := range []struct {
		name               string
		old                []byte
		failed, cached, ok bool
	}{
		{"success", valid, false, false, true},
		{"usable fallback", valid, true, true, true},
		{"missing", nil, true, false, false},
		{"broken", []byte("invalid"), true, false, false},
		{"invalid fresh cache", []byte("invalid"), false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.old != nil {
				if err := os.WriteFile(filepath.Join(dir, "Country.mmdb"), tt.old, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var failure error
			if tt.failed {
				failure = fmt.Errorf("https://private.invalid/?secret")
			}
			rep := finishSync(dir, feeds.SyncReport{OK: true, FeedV4Total: 17}, failure)
			if rep.OK != tt.ok || len(rep.Sources) != 1 || rep.FeedV4Total != 17 {
				t.Fatalf("unexpected report: %+v", rep)
			}
			src := rep.Sources[0]
			if src.ID != "mmdb" || src.Cached != tt.cached || src.OK != (tt.ok && !tt.cached) || src.OK != (src.Error == "") {
				t.Fatalf("unexpected MMDB result: %+v", src)
			}
			data, err := os.ReadFile(filepath.Join(dir, "last_sync.json"))
			var saved feeds.SyncReport
			if err != nil || strings.Contains(string(data), "secret") || json.Unmarshal(data, &saved) != nil ||
				saved.OK != rep.OK || len(saved.Sources) != 1 || saved.Sources[0] != src {
				t.Fatalf("persisted report mismatch: %v", err)
			}
		})
	}
}

func TestSyncReportWriteFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "last_sync.json"), 0700); err != nil {
		t.Fatal(err)
	}
	rep := finishSync(dir, feeds.SyncReport{OK: true}, nil)
	if rep.OK || len(rep.Sources) != 2 || rep.Sources[1].ID != "sync_report" || rep.Sources[1].Error == "" {
		t.Fatalf("missing write error: %+v", rep)
	}
}

func TestRenderConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guardlab")
	if _, err := renderConfig(path, true); err == nil {
		t.Fatal("apply accepted missing configuration")
	}
	for _, enabled := range []string{"1", "0"} {
		data := "config guardlab 'main'\n option enabled '" + enabled + "'\n"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := renderConfig(path, false); err != nil {
			t.Fatalf("preview failed: %v", err)
		}
		if _, err := renderConfig(path, true); (err == nil) != (enabled == "1") {
			t.Fatalf("apply with enabled=%s: %v", enabled, err)
		}
	}
}

func TestStopRules(t *testing.T) {
	if mode := os.Getenv("GUARDLAB_TEST_NFT_STOP"); mode != "" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil || string(b) != "table inet guardlab\ndelete table inet guardlab\n" {
			t.Fatalf("unexpected nft input %q: %v", b, err)
		}
		if mode == "fail" {
			fmt.Fprintln(os.Stderr, "simulated nft error")
			os.Exit(1)
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "applied_counts.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	stop := func(mode string) error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStopRules$")
		cmd.Env = append(os.Environ(), "GUARDLAB_TEST_NFT_STOP="+mode)
		return stopRules(dir, cmd)
	}
	if err := stop("fail"); err == nil || !strings.Contains(err.Error(), "simulated nft error") {
		t.Fatalf("expected nft error, got %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("failed stop lost counts: %v", err)
	}
	for range 2 {
		if err := stop("ok"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("expected removed counts: %v", err)
		}
	}
}

func TestApplyPlanOrderAndCleanup(t *testing.T) {
	plan := nft.ApplyPlan{
		CheckScript:   "CHECK",
		SetupScript:   "SETUP",
		ElementChunks: []string{"CHUNK1", "CHUNK2"},
		ChainsScript:  "CHAINS",
	}

	var calls []string
	err := applyPlan(plan, true, func(check bool, script string) error {
		prefix := "apply:"
		if check {
			prefix = "check:"
		}
		calls = append(calls, prefix+script)
		return nil
	})
	if err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	want := []string{"check:CHECK", "apply:SETUP", "apply:CHUNK1", "apply:CHUNK2", "apply:CHAINS"}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatalf("unexpected call order: got %v, want %v", calls, want)
	}

	// Failure in batch 2 must trigger cleanup delete table
	calls = nil
	err = applyPlan(plan, true, func(check bool, script string) error {
		calls = append(calls, script)
		if script == "CHUNK2" {
			return fmt.Errorf("oom")
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "batch 2/2") {
		t.Fatalf("expected batch 2 error, got %v", err)
	}
	if len(calls) == 0 || !strings.Contains(calls[len(calls)-1], "delete table inet guardlab") {
		t.Fatalf("expected cleanup delete on chunk failure, calls=%v", calls)
	}
}
