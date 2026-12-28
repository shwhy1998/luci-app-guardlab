package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
