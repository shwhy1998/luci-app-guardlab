package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"guardlab/internal/nft"
)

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
