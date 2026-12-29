package banmeta

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadMissingAndCorrupt(t *testing.T) {
	dir := t.TempDir()

	// Missing file returns non-nil empty map.
	got := Load(filepath.Join(dir, "missing.json"), 1000)
	if got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty map for missing file, got %#v", got)
	}

	// Corrupt JSON returns non-nil empty map.
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = Load(corruptPath, 1000)
	if got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty map for corrupt file, got %#v", got)
	}

	// Empty file returns non-nil empty map.
	emptyPath := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	got = Load(emptyPath, 1000)
	if got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty map for empty file, got %#v", got)
	}

	// JSON null returns non-nil empty map.
	nullPath := filepath.Join(dir, "null.json")
	if err := os.WriteFile(nullPath, []byte("null\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = Load(nullPath, 1000)
	if got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty map for null json, got %#v", got)
	}
}

func TestUpsertPruneAndRemove(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "manual_bans.json")

	// Removing from a missing file is a no-op and must not create the file.
	if err := Remove(path, "198.51.100.1", 1000); err != nil {
		t.Fatalf("Remove on missing file failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Remove on missing file should not create %s", path)
	}

	// Empty IP must be rejected by Upsert.
	if err := Upsert(path, Entry{IP: "   ", Source: "manual"}, 1000); err == nil {
		t.Fatal("expected Upsert with empty IP to fail")
	}

	active := Entry{
		IP:        "203.0.113.10",
		Source:    "manual",
		Reason:    "operator block",
		CreatedAt: 1000,
		ExpiresAt: 2000,
	}
	soonExpired := Entry{
		IP:        "::ffff:198.51.100.20",
		Source:    "nginx_linkage",
		Reason:    "probe:/.env",
		CreatedAt: 1000,
		ExpiresAt: 1500,
	}
	v6Active := Entry{
		IP:        "2001:db8::1",
		Source:    "manual",
		Reason:    "scanner",
		CreatedAt: 1000,
		ExpiresAt: 2500,
	}

	if err := Upsert(path, active, 1000); err != nil {
		t.Fatalf("Upsert active failed: %v", err)
	}
	if err := Upsert(path, soonExpired, 1000); err != nil {
		t.Fatalf("Upsert soonExpired failed: %v", err)
	}
	if err := Upsert(path, v6Active, 1000); err != nil {
		t.Fatalf("Upsert v6Active failed: %v", err)
	}

	// At now=1000, all three entries should be present (with ::ffff: unmapped).
	loaded := Load(path, 1000)
	if len(loaded) != 3 {
		t.Fatalf("expected 3 active entries at now=1000, got %d: %#v", len(loaded), loaded)
	}
	if got := loaded["198.51.100.20"]; got.IP != "198.51.100.20" || got.Source != "nginx_linkage" || got.Reason != "probe:/.env" {
		t.Fatalf("unexpected unmapped entry: %#v", got)
	}

	// At now=1500, soonExpired (ExpiresAt=1500) is expired and pruned by Load.
	loaded = Load(path, 1500)
	if len(loaded) != 2 {
		t.Fatalf("expected 2 entries after expiry prune at now=1500, got %d: %#v", len(loaded), loaded)
	}
	if _, ok := loaded["198.51.100.20"]; ok {
		t.Fatal("expected expired IP 198.51.100.20 to be pruned")
	}
	if got := loaded["203.0.113.10"]; got != active {
		t.Fatalf("active entry mismatch: got %#v, want %#v", got, active)
	}

	// Updating existing entry replaces fields atomically.
	updated := active
	updated.Reason = "extended ban"
	updated.ExpiresAt = 3000
	if err := Upsert(path, updated, 1600); err != nil {
		t.Fatalf("Upsert update failed: %v", err)
	}
	loaded = Load(path, 1600)
	if got := loaded["203.0.113.10"]; got != updated {
		t.Fatalf("updated entry mismatch: got %#v, want %#v", got, updated)
	}

	// Remove absent IP is a no-op.
	if err := Remove(path, "192.0.2.99", 1600); err != nil {
		t.Fatalf("Remove absent IP failed: %v", err)
	}
	if len(Load(path, 1600)) != 2 {
		t.Fatalf("Remove absent IP changed entry count")
	}

	// Remove target IP drops it atomically while keeping v6Active.
	if err := Remove(path, "203.0.113.10", 1600); err != nil {
		t.Fatalf("Remove target IP failed: %v", err)
	}
	loaded = Load(path, 1600)
	if len(loaded) != 1 {
		t.Fatalf("expected 1 entry after Remove, got %d: %#v", len(loaded), loaded)
	}
	if got := loaded["2001:db8::1"]; got != v6Active {
		t.Fatalf("remaining entry mismatch: got %#v, want %#v", got, v6Active)
	}

	// Remove last entry leaves empty map.
	if err := Remove(path, "2001:db8::1", 1600); err != nil {
		t.Fatalf("Remove last entry failed: %v", err)
	}
	if loaded := Load(path, 1600); len(loaded) != 0 {
		t.Fatalf("expected empty map after removing last entry, got %#v", loaded)
	}

	// Verify no temporary atomic-write files leaked in directory.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if strings.Contains(ent.Name(), ".tmp.") {
			t.Fatalf("leftover temp file found: %s", ent.Name())
		}
	}
}
