package banmeta

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestLoadAndLoadStrictMissingCorruptAndDir(t *testing.T) {
	dir := t.TempDir()

	// Missing file returns non-nil empty map and nil error.
	missingPath := filepath.Join(dir, "missing.json")
	gotStrict, err := LoadStrict(missingPath, 1000)
	if err != nil {
		t.Fatalf("LoadStrict on missing file returned error: %v", err)
	}
	if gotStrict == nil || len(gotStrict) != 0 {
		t.Fatalf("expected non-nil empty map for missing file, got %#v", gotStrict)
	}
	got := Load(missingPath, 1000)
	if got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty map from Load for missing file, got %#v", got)
	}

	// Corrupt JSON returns error from LoadStrict and empty map from Load.
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStrict(corruptPath, 1000); err == nil {
		t.Fatal("expected LoadStrict on corrupt JSON to fail")
	}
	got = Load(corruptPath, 1000)
	if got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty map for corrupt file, got %#v", got)
	}

	// Directory path returns error from LoadStrict and empty map from Load.
	subDir := filepath.Join(dir, "isdir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStrict(subDir, 1000); err == nil {
		t.Fatal("expected LoadStrict on directory path to fail")
	}
	got = Load(subDir, 1000)
	if got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty map for directory path, got %#v", got)
	}

	// Empty file returns non-nil empty map and nil error.
	emptyPath := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	gotStrict, err = LoadStrict(emptyPath, 1000)
	if err != nil || gotStrict == nil || len(gotStrict) != 0 {
		t.Fatalf("expected non-nil empty map and nil error for empty file, got %#v, err=%v", gotStrict, err)
	}

	// JSON null returns non-nil empty map and nil error.
	nullPath := filepath.Join(dir, "null.json")
	if err := os.WriteFile(nullPath, []byte("null\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gotStrict, err = LoadStrict(nullPath, 1000)
	if err != nil || gotStrict == nil || len(gotStrict) != 0 {
		t.Fatalf("expected non-nil empty map and nil error for null json, got %#v, err=%v", gotStrict, err)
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
		Source:    "nginx",
		Reason:    "probe:/.env",
		Site:      "app.example.test",
		Port:      8443,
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
	loaded, err := LoadStrict(path, 1000)
	if err != nil {
		t.Fatalf("LoadStrict failed: %v", err)
	}
	if len(loaded) != 3 {
		t.Fatalf("expected 3 active entries at now=1000, got %d: %#v", len(loaded), loaded)
	}
	if got := loaded["198.51.100.20"]; got.IP != "198.51.100.20" || got.Source != "nginx" || got.Reason != "probe:/.env" || got.Site != "app.example.test" || got.Port != 8443 {
		t.Fatalf("unexpected unmapped entry: %#v", got)
	}

	// At now=1500, soonExpired (ExpiresAt=1500) is expired and pruned by LoadStrict.
	loaded, err = LoadStrict(path, 1500)
	if err != nil {
		t.Fatalf("LoadStrict at 1500 failed: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("expected 2 entries after expiry prune at now=1500, got %d: %#v", len(loaded), loaded)
	}
	if _, ok := loaded["198.51.100.20"]; ok {
		t.Fatal("expected expired IP 198.51.100.20 to be pruned")
	}
	wantActive := active
	wantActive.Sources = []string{"manual"}
	if got := loaded["203.0.113.10"]; !reflect.DeepEqual(got, wantActive) {
		t.Fatalf("active entry mismatch: got %#v, want %#v", got, wantActive)
	}

	// Updating existing entry extends ExpiresAt and updates Reason.
	updated := active
	updated.Reason = "extended ban"
	updated.ExpiresAt = 3000
	if err := Upsert(path, updated, 1600); err != nil {
		t.Fatalf("Upsert update failed: %v", err)
	}
	loaded = Load(path, 1600)
	wantUpdated := updated
	wantUpdated.Sources = []string{"manual"}
	if got := loaded["203.0.113.10"]; !reflect.DeepEqual(got, wantUpdated) {
		t.Fatalf("updated entry mismatch: got %#v, want %#v", got, wantUpdated)
	}

	// Remove absent IP is a no-op when no expired entries remain.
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
	wantV6 := v6Active
	wantV6.Sources = []string{"manual"}
	if got := loaded["2001:db8::1"]; !reflect.DeepEqual(got, wantV6) {
		t.Fatalf("remaining entry mismatch: got %#v, want %#v", got, wantV6)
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

func TestMultiSourceMergePreservesLongerTTLAndSitePort(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bans.json")

	// Start with an nginx linkage ban carrying Site/Port and longer ExpiresAt.
	if err := Upsert(path, Entry{
		IP:        "::ffff:198.51.100.1",
		Source:    "nginx",
		Reason:    "probe:/.env",
		Site:      "app.example.test",
		Port:      8443,
		CreatedAt: 1000,
		ExpiresAt: 3000,
	}, 1000); err != nil {
		t.Fatalf("initial Upsert failed: %v", err)
	}

	// Update with manual ban having shorter ExpiresAt and empty Site/Port.
	if err := Upsert(path, Entry{
		IP:        "198.51.100.1",
		Source:    "manual",
		Reason:    "operator confirm",
		CreatedAt: 1200,
		ExpiresAt: 2000,
	}, 1200); err != nil {
		t.Fatalf("merge Upsert failed: %v", err)
	}

	gotMap, err := LoadStrict(path, 1200)
	if err != nil {
		t.Fatalf("LoadStrict failed: %v", err)
	}
	got, ok := gotMap["198.51.100.1"]
	if !ok {
		t.Fatalf("expected normalized IP key 198.51.100.1, got %#v", gotMap)
	}
	want := Entry{
		IP:        "198.51.100.1",
		Source:    "manual",
		Sources:   []string{"manual", "nginx"},
		Reason:    "operator confirm",
		Site:      "app.example.test",
		Port:      8443,
		CreatedAt: 1000,
		ExpiresAt: 3000,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merged entry mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}

	// Third source ("scan") updates Site/Port and extends ExpiresAt further.
	if err := Upsert(path, Entry{
		IP:        "198.51.100.1",
		Source:    "scan",
		Reason:    "portscan",
		Site:      "edge.example.test",
		Port:      9443,
		CreatedAt: 1300,
		ExpiresAt: 4000,
	}, 1300); err != nil {
		t.Fatalf("third-source Upsert failed: %v", err)
	}
	gotMap, err = LoadStrict(path, 1300)
	if err != nil {
		t.Fatalf("LoadStrict failed: %v", err)
	}
	got = gotMap["198.51.100.1"]
	want.Source = "scan"
	want.Sources = []string{"manual", "nginx", "scan"}
	want.Reason = "portscan"
	want.Site = "edge.example.test"
	want.Port = 9443
	want.ExpiresAt = 4000
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("third-source entry mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}

	// Backwards-safe merge from legacy JSON lacking "sources" field.
	legacyPath := filepath.Join(dir, "legacy.json")
	legacyJSON := `{
  "203.0.113.5": {
    "ip": "203.0.113.5",
    "source": "manual",
    "reason": "legacy block",
    "created_at": 500,
    "expires_at": 2500
  }
}
`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Upsert(legacyPath, Entry{
		IP:        "::ffff:203.0.113.5",
		Source:    "nginx",
		Reason:    "burst:403",
		Site:      "legacy.example.test",
		Port:      443,
		CreatedAt: 1100,
		ExpiresAt: 2000,
	}, 1100); err != nil {
		t.Fatalf("Upsert over legacy entry failed: %v", err)
	}
	legacyMap, err := LoadStrict(legacyPath, 1100)
	if err != nil {
		t.Fatalf("LoadStrict legacy failed: %v", err)
	}
	gotLegacy := legacyMap["203.0.113.5"]
	if !reflect.DeepEqual(gotLegacy.Sources, []string{"manual", "nginx"}) {
		t.Fatalf("expected merged legacy sources [manual nginx], got %#v", gotLegacy.Sources)
	}
	if gotLegacy.ExpiresAt != 2500 || gotLegacy.CreatedAt != 500 || gotLegacy.Site != "legacy.example.test" || gotLegacy.Port != 443 {
		t.Fatalf("unexpected legacy merged entry: %#v", gotLegacy)
	}
}

func TestIPv4MappedNormalization(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "norm.json")

	// Pre-populate file with both canonical IPv4 and ::ffff:-mapped IPv6 keys.
	raw := map[string]Entry{
		"198.51.100.5": {
			IP:        "198.51.100.5",
			Source:    "manual",
			Reason:    "manual block",
			CreatedAt: 1000,
			ExpiresAt: 2000,
		},
		"::ffff:198.51.100.5": {
			IP:        "::ffff:198.51.100.5",
			Source:    "nginx",
			Reason:    "probe:/.git",
			Site:      "web.example.test",
			Port:      443,
			CreatedAt: 1100,
			ExpiresAt: 2500,
		},
	}
	b, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadStrict(path, 1200)
	if err != nil {
		t.Fatalf("LoadStrict failed: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 normalized entry, got %d: %#v", len(loaded), loaded)
	}
	got := loaded["198.51.100.5"]
	if got.IP != "198.51.100.5" || !reflect.DeepEqual(got.Sources, []string{"manual", "nginx"}) || got.ExpiresAt != 2500 || got.Site != "web.example.test" || got.Port != 443 {
		t.Fatalf("unexpected normalized merged entry: %#v", got)
	}

	// Remove via ::ffff: form removes the normalized IPv4 entry.
	if err := Remove(path, "::ffff:198.51.100.5", 1200); err != nil {
		t.Fatalf("Remove via ::ffff: failed: %v", err)
	}
	loaded, err = LoadStrict(path, 1200)
	if err != nil {
		t.Fatalf("LoadStrict after Remove failed: %v", err)
	}
	if len(loaded) != 0 {
		t.Fatalf("expected empty map after removing ::ffff: mapped IP, got %#v", loaded)
	}
}

func TestPruningOnLoadStrictUpsertAndRemove(t *testing.T) {
	dir := t.TempDir()

	writeFixture := func(p string) {
		raw := map[string]Entry{
			"198.51.100.10": {
				IP:        "198.51.100.10",
				Source:    "nginx",
				Reason:    "expired",
				CreatedAt: 900,
				ExpiresAt: 1500,
			},
			"203.0.113.10": {
				IP:        "203.0.113.10",
				Source:    "manual",
				Reason:    "active",
				CreatedAt: 1000,
				ExpiresAt: 3000,
			},
		}
		b, err := json.MarshalIndent(raw, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	readRawKeys := func(p string) map[string]Entry {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]Entry
		if err := json.Unmarshal(b, &raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// 1. LoadStrict prunes expired entries from returned map.
	p1 := filepath.Join(dir, "prune_remove.json")
	writeFixture(p1)
	loaded, err := LoadStrict(p1, 1500)
	if err != nil {
		t.Fatalf("LoadStrict failed: %v", err)
	}
	if len(loaded) != 1 || loaded["203.0.113.10"].IP != "203.0.113.10" {
		t.Fatalf("expected only active entry from LoadStrict, got %#v", loaded)
	}

	// 2. Remove prunes expired entries on disk even when target IP is absent.
	if err := Remove(p1, "192.0.2.99", 1500); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	rawAfterRemove := readRawKeys(p1)
	if len(rawAfterRemove) != 1 {
		t.Fatalf("expected Remove to prune expired entry on disk, got %#v", rawAfterRemove)
	}
	if _, ok := rawAfterRemove["198.51.100.10"]; ok {
		t.Fatal("expected expired entry 198.51.100.10 to be removed from disk")
	}

	// 3. Upsert prunes expired entries on disk.
	p2 := filepath.Join(dir, "prune_upsert.json")
	writeFixture(p2)
	if err := Upsert(p2, Entry{
		IP:        "203.0.113.20",
		Source:    "scan",
		Reason:    "new ban",
		CreatedAt: 1500,
		ExpiresAt: 2500,
	}, 1500); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}
	rawAfterUpsert := readRawKeys(p2)
	if len(rawAfterUpsert) != 2 {
		t.Fatalf("expected 2 entries on disk after Upsert prune, got %#v", rawAfterUpsert)
	}
	if _, ok := rawAfterUpsert["198.51.100.10"]; ok {
		t.Fatal("expected expired entry 198.51.100.10 to be pruned on Upsert")
	}
}

func TestRemoveReturnsErrors(t *testing.T) {
	dir := t.TempDir()

	// Corrupt JSON returns parse error.
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Remove(corruptPath, "198.51.100.1", 1000); err == nil {
		t.Fatal("expected Remove on corrupt JSON to return error")
	}

	// Directory path returns read error.
	subDir := filepath.Join(dir, "dir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Remove(subDir, "198.51.100.1", 1000); err == nil {
		t.Fatal("expected Remove on directory path to return error")
	}

	// Write failure returns error accurately.
	roDir := filepath.Join(dir, "ro")
	if err := os.Mkdir(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	roPath := filepath.Join(roDir, "bans.json")
	if err := Upsert(roPath, Entry{
		IP:        "198.51.100.77",
		Source:    "manual",
		Reason:    "test",
		CreatedAt: 1000,
		ExpiresAt: 2000,
	}, 1000); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := os.Chmod(roPath, 0o444); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(roPath, 0o644) }()
		if err := Remove(roPath, "198.51.100.77", 1000); err == nil {
			t.Fatal("expected Remove on read-only file to return write error on windows")
		}
	} else {
		if os.Geteuid() == 0 {
			t.Skip("skipping directory permission test as root")
		}
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(roDir, 0o755) }()
		if err := Remove(roPath, "198.51.100.77", 1000); err == nil {
			t.Fatal("expected Remove in read-only dir to return write error")
		}
	}
}
