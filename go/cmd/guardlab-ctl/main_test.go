package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"guardlab/internal/apply"
	"guardlab/internal/banmeta"
	"guardlab/internal/config"
	"guardlab/internal/entry"
	"guardlab/internal/feeds"
	"guardlab/internal/nft"
	"guardlab/internal/testutil"
	"guardlab/internal/watch"
)

func TestMain(m *testing.M) {
	if os.Getenv("GUARDLAB_TEST_CLI") == "1" {
		if raw := os.Getenv("GUARDLAB_TEST_ARGS"); raw != "" {
			var args []string
			if err := json.Unmarshal([]byte(raw), &args); err == nil {
				os.Args = append([]string{"guardlab-ctl"}, args...)
			}
		}
		main()
		return
	}
	os.Exit(m.Run())
}

type cliTestEnv struct {
	root         string
	uciPath      string
	dataDir      string
	runDir       string
	nginxUCIPath string
	nginxConfDir string
	certDir      string
	cronPath     string
	emptyPathDir string
}

func newCLITestEnv(t *testing.T) *cliTestEnv {
	t.Helper()
	root := t.TempDir()
	env := &cliTestEnv{
		root:         root,
		uciPath:      filepath.Join(root, "etc", "config", "guardlab"),
		dataDir:      filepath.Join(root, "etc", "guardlab"),
		runDir:       filepath.Join(root, "var", "run", "guardlab"),
		nginxUCIPath: filepath.Join(root, "etc", "config", "nginx"),
		nginxConfDir: filepath.Join(root, "etc", "nginx", "conf.d"),
		certDir:      filepath.Join(root, "etc", "ssl", "acme"),
		cronPath:     filepath.Join(root, "etc", "crontabs", "root"),
		emptyPathDir: filepath.Join(root, "empty-bin"),
	}
	for _, dir := range []string{
		filepath.Dir(env.uciPath),
		env.dataDir,
		filepath.Join(env.dataDir, "feeds"),
		env.runDir,
		env.nginxConfDir,
		env.certDir,
		filepath.Dir(env.cronPath),
		env.emptyPathDir,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	return env
}

func (e *cliTestEnv) writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir parent for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func (e *cliTestEnv) runCLI(t *testing.T, stdin string, isolatePath bool, args ...string) ([]byte, int) {
	t.Helper()
	argsJSON, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestMain$")
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}

	envMap := map[string]string{
		"GUARDLAB_TEST_CLI":       "1",
		"GUARDLAB_TEST_ARGS":      string(argsJSON),
		"GUARDLAB_UCI_PATH":       e.uciPath,
		"GUARDLAB_DATA_DIR":       e.dataDir,
		"GUARDLAB_RUN_DIR":        e.runDir,
		"GUARDLAB_NGINX_UCI_PATH": e.nginxUCIPath,
		"GUARDLAB_NGINX_CONF_DIR": e.nginxConfDir,
		"GUARDLAB_CERT_DIR":       e.certDir,
		"GUARDLAB_CRON_PATH":      e.cronPath,
	}
	if isolatePath {
		envMap["PATH"] = e.emptyPathDir
	}

	var mergedEnv []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, override := envMap[k]; override {
			continue
		}
		mergedEnv = append(mergedEnv, kv)
	}
	for k, v := range envMap {
		mergedEnv = append(mergedEnv, k+"="+v)
	}
	cmd.Env = mergedEnv

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("run subprocess %v: %v (stderr=%s)", args, runErr, stderr.String())
		}
	}
	return stdout.Bytes(), exitCode
}

func decodeJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal JSON: %v\nraw=%s", err, raw)
	}
	return out
}

const validV2GuardlabUCI = `package guardlab

config guardlab 'main'
	option enabled '1'
	option auto_exempt_nginx '1'
	option geoip_mode 'off'
	list wan_ifaces 'pppoe-wan'
	list feeds 'littlejake_all'
	list feeds 'spamhaus_dropv6'
	list allowlist '198.51.100.1'

config linkage 'linkage'
	option mode 'active'
	option probe_enabled '1'
	option burst_enabled '1'

config site 'app_pub'
	option name 'Public App'
	option enabled '1'
	list domains 'app.example.test'
	option listen_port '8443'
	option tls '0'
	option upstream 'http://198.51.100.20:8080'
	option access_scope 'public'

config site 'app_lan'
	option name 'LAN App'
	option enabled '0'
	list domains 'lan.example.test'
	option listen_port '9443'
	option tls '0'
	option upstream 'http://198.51.100.21:8080'
	option access_scope 'lan_only'
`

const validNginxUCI = `config main 'global'
	option uci_enable 'true'

config server '_lan'
	list listen '80 default_server'
	list listen '[::]:80 default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
`

func TestReadConfigWithVersion(t *testing.T) {
	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing")
	if _, _, err := readConfigWithVersion(missingPath); err == nil {
		t.Fatal("expected error for missing config file")
	}

	validPath := filepath.Join(dir, "guardlab")
	if err := os.WriteFile(validPath, []byte(validV2GuardlabUCI), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(validV2GuardlabUCI))
	wantVer := hex.EncodeToString(sum[:])

	cfg1, ver1, err := readConfigWithVersion(validPath)
	if err != nil {
		t.Fatalf("readConfigWithVersion valid failed: %v", err)
	}
	cfg2, ver2, err := readConfigWithVersion(validPath)
	if err != nil {
		t.Fatalf("readConfigWithVersion second call failed: %v", err)
	}
	if ver1 != wantVer || ver2 != ver1 || len(ver1) != 64 {
		t.Fatalf("version mismatch: ver1=%q ver2=%q want=%q", ver1, ver2, wantVer)
	}
	if !cfg1.Enabled || len(cfg1.Sites) != 2 || !reflect.DeepEqual(cfg1.WanIfaces, cfg2.WanIfaces) {
		t.Fatalf("unexpected parsed config: %+v", cfg1)
	}

	legacyUCI := `config guardlab 'main'
	option enabled '1'

config linkage 'linkage'
	option enabled '1'
`
	legacyPath := filepath.Join(dir, "guardlab-legacy")
	if err := os.WriteFile(legacyPath, []byte(legacyUCI), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = readConfigWithVersion(legacyPath)
	var ce *config.ConfigError
	if !errors.As(err, &ce) || ce.Code != config.ErrUnsupportedLegacyConfig {
		t.Fatalf("expected ConfigError(%s), got %T (%v)", config.ErrUnsupportedLegacyConfig, err, err)
	}
}

func TestIsProtectedAddr(t *testing.T) {
	wanIPs := []netip.Addr{
		netip.MustParseAddr("203.0.113.10"),
		netip.MustParseAddr("2001:db8::10"),
	}
	allowPrefixes := []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/26"),
		netip.MustParsePrefix("2001:db8:1::/48"),
	}

	tests := []struct {
		name      string
		addr      netip.Addr
		wantProt  bool
		wantLabel string
	}{
		{"invalid", netip.Addr{}, true, "invalid"},
		{"loopback_v4", netip.MustParseAddr("127.0.0.1"), true, "loopback"},
		{"loopback_v6", netip.MustParseAddr("::1"), true, "loopback"},
		{"rfc1918_10", netip.MustParseAddr("10.0.0.1"), true, "private"},
		{"rfc1918_172", netip.MustParseAddr("172.16.0.1"), true, "private"},
		{"rfc1918_192", netip.MustParseAddr("192.168.18.1"), true, "private"},
		{"link_local_v4", netip.MustParseAddr("169.254.1.1"), true, "link_local"},
		{"link_local_v6", netip.MustParseAddr("fe80::1"), true, "link_local"},
		{"ula_v6", netip.MustParseAddr("fd00::1"), true, "ula"},
		{"link_local_multicast_v4", netip.MustParseAddr("224.0.0.1"), true, "link_local"},
		{"link_local_multicast_v6", netip.MustParseAddr("ff02::1"), true, "link_local"},
		{"multicast_v4", netip.MustParseAddr("224.0.1.1"), true, "multicast"},
		{"multicast_v6", netip.MustParseAddr("ff0e::1"), true, "multicast"},
		{"unspecified_v4", netip.MustParseAddr("0.0.0.0"), true, "unspecified"},
		{"unspecified_v6", netip.MustParseAddr("::"), true, "unspecified"},
		{"wan_ip_v4", netip.MustParseAddr("203.0.113.10"), true, "wan_ip"},
		{"wan_ip_v6", netip.MustParseAddr("2001:db8::10"), true, "wan_ip"},
		{"allowlist_v4", netip.MustParseAddr("198.51.100.1"), true, "allowlist"},
		{"allowlist_v6", netip.MustParseAddr("2001:db8:1::55"), true, "allowlist"},
		{"mapped_loopback", netip.MustParseAddr("::ffff:127.0.0.1"), true, "loopback"},
		{"public_v4", netip.MustParseAddr("198.51.100.100"), false, ""},
		{"public_v6", netip.MustParseAddr("2001:db8::55"), false, ""},
		{"mapped_public_v4", netip.MustParseAddr("::ffff:198.51.100.100"), false, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotProt, gotLabel := isProtectedAddr(tc.addr, wanIPs, allowPrefixes)
			if gotProt != tc.wantProt || gotLabel != tc.wantLabel {
				t.Fatalf("isProtectedAddr(%s) = (%v, %q), want (%v, %q)", tc.addr, gotProt, gotLabel, tc.wantProt, tc.wantLabel)
			}
		})
	}
}

func TestCLIVersion(t *testing.T) {
	env := newCLITestEnv(t)
	out, code := env.runCLI(t, "", true, "version")
	if code != 0 {
		t.Fatalf("version exit=%d, out=%s", code, out)
	}
	res := decodeJSONMap(t, out)
	if res["ok"] != true || res["version"] != "2.0.4" {
		t.Fatalf("unexpected version response: %+v", res)
	}
}

func TestCLIStatus(t *testing.T) {
	env := newCLITestEnv(t)

	// Missing config should return structured CONFIG_READ_FAILED error.
	out, code := env.runCLI(t, "", true, "status")
	if code == 0 {
		t.Fatalf("expected non-zero exit on missing config, out=%s", out)
	}
	errRes := decodeJSONMap(t, out)
	if errRes["ok"] != false || errRes["error"] != "CONFIG_READ_FAILED" {
		t.Fatalf("unexpected missing config status error: %+v", errRes)
	}

	env.writeFile(t, env.uciPath, validV2GuardlabUCI)
	env.writeFile(t, env.nginxUCIPath, validNginxUCI)

	out, code = env.runCLI(t, "", true, "status")
	if code != 0 {
		t.Fatalf("status exit=%d, out=%s", code, out)
	}
	res := decodeJSONMap(t, out)
	if res["ok"] != true || res["version"] != "2.0.4" {
		t.Fatalf("unexpected status header: %+v", res)
	}
	if collected, _ := res["collected_at"].(string); collected == "" {
		t.Fatalf("expected non-empty collected_at, got %+v", res)
	}
	bansSummary, ok := res["bans_summary"].(map[string]any)
	if !ok || bansSummary["status"] != "pending_query" {
		t.Fatalf("expected bans_summary.status=pending_query, got %#v", res["bans_summary"])
	}
	for _, key := range []string{"firewall", "nginx", "watch", "entry", "cron", "stats", "last_sync"} {
		if _, exists := res[key]; !exists {
			t.Fatalf("status missing key %q", key)
		}
	}
}

func TestCLIFeeds(t *testing.T) {
	env := newCLITestEnv(t)
	uci := `config guardlab 'main'
	option enabled '1'
	option geoip_mode 'allow'
	list feeds 'littlejake_all'
	list custom_feeds 'https://user:supersecret@feeds.example.test/block.txt?token=tok123#frag'
	list geoip_countries 'US'
	list geoip_countries 'JP'
`
	env.writeFile(t, env.uciPath, uci)

	// Write GeoIP cache only for US IPv4 so JP and IPv6 are incomplete.
	env.writeFile(t, filepath.Join(env.dataDir, "feeds", "geo_v4_us.txt"), "198.51.100.0/24\n")
	if err := os.WriteFile(filepath.Join(env.dataDir, "Country.mmdb"), testutil.MinimalValidMMDB(), 0o600); err != nil {
		t.Fatal(err)
	}

	out, code := env.runCLI(t, "", true, "feeds")
	if code != 0 {
		t.Fatalf("feeds exit=%d, out=%s", code, out)
	}
	rawStr := string(out)
	if strings.Contains(rawStr, "supersecret") || strings.Contains(rawStr, "tok123") || strings.Contains(rawStr, "user:") {
		t.Fatalf("feeds output leaked custom feed credentials/query tokens: %s", rawStr)
	}

	res := decodeJSONMap(t, out)
	if res["ok"] != true {
		t.Fatalf("feeds ok != true: %+v", res)
	}

	sources, ok := res["sources"].([]any)
	if !ok {
		t.Fatalf("unexpected sources type: %T", res["sources"])
	}
	var foundBuiltin, foundCustom, foundMMDB, foundGeoUS bool
	wantCustomDisplay := feeds.SanitizeCustomDisplay("https://user:supersecret@feeds.example.test/block.txt?token=tok123#frag")
	for _, item := range sources {
		m := item.(map[string]any)
		switch m["id"] {
		case "feed_littlejake_all":
			foundBuiltin = true
			if m["kind"] != "builtin" {
				t.Fatalf("unexpected builtin source: %+v", m)
			}
		case "geo_v4_us":
			foundGeoUS = true
			if m["v4_count"] != float64(1) || m["status"] != "cached" {
				t.Fatalf("unexpected geo_v4_us source: %+v", m)
			}
		case "mmdb":
			foundMMDB = true
			if m["status"] != "ok" {
				t.Fatalf("expected mmdb status=ok, got %+v", m)
			}
		default:
			if strings.HasPrefix(m["id"].(string), "custom_") {
				foundCustom = true
				if m["display_name"] != wantCustomDisplay {
					t.Fatalf("custom display_name = %v, want %q", m["display_name"], wantCustomDisplay)
				}
			}
		}
	}
	if !foundBuiltin || !foundCustom || !foundMMDB || !foundGeoUS {
		t.Fatalf("missing expected sources (builtin=%v custom=%v mmdb=%v geoUS=%v): %+v", foundBuiltin, foundCustom, foundMMDB, foundGeoUS, sources)
	}

	geo := res["geoip"].(map[string]any)
	if geo["mode"] != "allow" || geo["v4_count"] != float64(0) || geo["v6_count"] != float64(0) ||
		geo["v4_complete"] != false || geo["v6_complete"] != false ||
		geo["v4_active"] != false || geo["v6_active"] != false {
		t.Fatalf("unexpected geoip completeness metadata: %+v", geo)
	}
	missingV4, ok := geo["missing_v4_countries"].([]any)
	if !ok || len(missingV4) != 1 || missingV4[0] != "JP" {
		t.Fatalf("unexpected missing_v4_countries: %#v", geo["missing_v4_countries"])
	}
	missingV6, ok := geo["missing_v6_countries"].([]any)
	if !ok || len(missingV6) != 2 {
		t.Fatalf("unexpected missing_v6_countries: %#v", geo["missing_v6_countries"])
	}
	if warn, _ := geo["warning"].(string); warn == "" {
		t.Fatalf("expected incomplete allow-mode geoip warning, got %+v", geo)
	}
}

func TestCLISites(t *testing.T) {
	env := newCLITestEnv(t)
	env.writeFile(t, env.uciPath, validV2GuardlabUCI)
	env.writeFile(t, env.nginxUCIPath, validNginxUCI)
	env.writeFile(t, filepath.Join(env.nginxConfDir, "external-realip.conf"), "set_real_ip_from 198.51.100.0/24;\n")

	st := apply.NewRuntimeState()
	st.Nginx.AppliedSites["app_pub"] = apply.SiteApplyStatus{
		State:       apply.SiteStateApplied,
		ListenPort:  8443,
		Domains:     []string{"app.example.test"},
		AccessScope: "public",
		AppliedAt:   "2026-12-30T00:00:00Z",
	}
	if err := apply.SaveState(filepath.Join(env.runDir, "state.json"), st); err != nil {
		t.Fatal(err)
	}

	out, code := env.runCLI(t, "", true, "sites")
	if code != 0 {
		t.Fatalf("sites exit=%d, out=%s", code, out)
	}
	res := decodeJSONMap(t, out)
	if res["ok"] != true {
		t.Fatalf("sites ok != true: %+v", res)
	}
	if res["direct_ip_warning"] != true {
		t.Fatalf("expected direct_ip_warning=true, got %v", res["direct_ip_warning"])
	}
	defaults, ok := res["defaults"].(map[string]any)
	if !ok || defaults["access_scope"] != "lan_only" || defaults["scopes"] == nil {
		t.Fatalf("unexpected defaults spec: %#v", res["defaults"])
	}
	sites, ok := res["sites"].([]any)
	if !ok || len(sites) != 2 {
		t.Fatalf("expected 2 sites, got %#v", res["sites"])
	}
	appliedSites, ok := res["applied_sites"].(map[string]any)
	if !ok || appliedSites["app_pub"] == nil {
		t.Fatalf("expected app_pub in applied_sites, got %#v", res["applied_sites"])
	}
}

func TestCLICerts(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	_, _, err := testutil.GenerateSelfSignedCert(
		env.certDir,
		"app.example.test",
		[]string{"app.example.test", "198.51.100.20"},
		now.Add(-time.Hour),
		now.Add(60*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	out, code := env.runCLI(t, "", true, "certs")
	if code != 0 {
		t.Fatalf("certs exit=%d, out=%s", code, out)
	}
	if bytes.Contains(out, []byte("PRIVATE KEY")) {
		t.Fatalf("certs output must never contain private key material: %s", out)
	}
	res := decodeJSONMap(t, out)
	if res["ok"] != true {
		t.Fatalf("certs ok != true: %+v", res)
	}
	certList, ok := res["certs"].([]any)
	if !ok || len(certList) != 1 {
		t.Fatalf("expected 1 cert, got %#v", res["certs"])
	}
	first := certList[0].(map[string]any)
	if first["common_name"] != "app.example.test" || first["key_match"] != true || first["status"] != "valid" {
		t.Fatalf("unexpected cert metadata: %+v", first)
	}
}

func TestCLIEntryLifecycleAndValidation(t *testing.T) {
	env := newCLITestEnv(t)

	// 1. Missing nginx UCI -> NGINX_READ_FAILED.
	out, code := env.runCLI(t, "", true, "entry-get")
	if code == 0 {
		t.Fatalf("expected error on missing nginx UCI, out=%s", out)
	}
	if res := decodeJSONMap(t, out); res["ok"] != false || res["error"] != "NGINX_READ_FAILED" {
		t.Fatalf("expected NGINX_READ_FAILED, got %+v", res)
	}

	// 2. Unsupported nginx UCI (no _lan server) -> UNSUPPORTED_NGINX_CONFIG.
	env.writeFile(t, env.nginxUCIPath, "config main 'global'\n\toption uci_enable 'true'\n")
	out, code = env.runCLI(t, "", true, "entry-get")
	if code == 0 {
		t.Fatalf("expected error on unsupported nginx UCI, out=%s", out)
	}
	if res := decodeJSONMap(t, out); res["ok"] != false || res["error"] != "UNSUPPORTED_NGINX_CONFIG" {
		t.Fatalf("expected UNSUPPORTED_NGINX_CONFIG, got %+v", res)
	}

	// 3. Valid nginx UCI -> returns config + version.
	env.writeFile(t, env.nginxUCIPath, validNginxUCI)
	out, code = env.runCLI(t, "", true, "entry-get")
	if code != 0 {
		t.Fatalf("entry-get exit=%d, out=%s", code, out)
	}
	getRes := decodeJSONMap(t, out)
	if getRes["ok"] != true || getRes["http_port"] != float64(80) || getRes["pending"] != nil {
		t.Fatalf("unexpected entry-get response: %+v", getRes)
	}
	curVer, _ := getRes["version"].(string)
	if curVer == "" {
		t.Fatalf("expected non-empty entry version, got %+v", getRes)
	}

	// 4. entry-apply rejects invalid JSON, unknown field, and stale base_version.
	for _, tc := range []struct {
		name     string
		stdin    string
		wantCode string
	}{
		{"invalid_json", "{broken", "INVALID_PAYLOAD"},
		{"unknown_field", `{"base_version":"` + curVer + `","extra":1}`, "INVALID_PAYLOAD"},
		{"stale_version", `{"base_version":"stale-ver","http_enabled":true,"http_port":80,"lan_only":true}`, "STALE_CONFIG"},
	} {
		out, code := env.runCLI(t, tc.stdin, true, "entry-apply")
		if code == 0 {
			t.Fatalf("%s: expected non-zero exit", tc.name)
		}
		res := decodeJSONMap(t, out)
		if res["ok"] != false || res["error"] != tc.wantCode {
			t.Fatalf("%s: got error=%v, want %s (full=%+v)", tc.name, res["error"], tc.wantCode, res)
		}
	}

	// 5. entry-proof / entry-confirm / entry-rollback with no pending tx and invalid JSON.
	for _, cmd := range []string{"entry-proof", "entry-confirm", "entry-rollback"} {
		out, code := env.runCLI(t, "{bad-json", true, cmd)
		if code == 0 {
			t.Fatalf("%s invalid json: expected non-zero exit", cmd)
		}
		if res := decodeJSONMap(t, out); res["error"] != "INVALID_PAYLOAD" {
			t.Fatalf("%s invalid json: got %+v", cmd, res)
		}
	}

	out, code = env.runCLI(t, `{"tx_id":"tx-missing","session_id":"s1","guardlab_entry_tx":"tx-missing","scheme":"http","server_port":80,"remote_addr":"192.168.18.2"}`, true, "entry-proof")
	if code == 0 || decodeJSONMap(t, out)["error"] != "NO_PENDING_TX" {
		t.Fatalf("expected NO_PENDING_TX for entry-proof without pending tx, code=%d out=%s", code, out)
	}

	// 6. Place synthetic pending tx in GUARDLAB_DATA_DIR and verify entry-get, entry-proof, entry-confirm, entry-rollback.
	pendingTx := entry.PendingTx{
		TxID:         "tx-synthetic-001",
		State:        entry.StatePending,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		DeadlineUnix: time.Now().Add(60 * time.Second).Unix(),
		TargetHash:   "target-hash-001",
		NginxUCIPath: env.nginxUCIPath,
		Target: config.LuciEntryConfig{
			HTTPEnabled: true,
			HTTPPort:    80,
			LanOnly:     true,
		},
	}
	pendingBytes, err := json.Marshal(pendingTx)
	if err != nil {
		t.Fatal(err)
	}
	env.writeFile(t, filepath.Join(env.dataDir, "entry_pending.json"), string(pendingBytes))

	out, code = env.runCLI(t, "", true, "entry-get")
	if code != 0 {
		t.Fatalf("entry-get with pending exit=%d, out=%s", code, out)
	}
	getWithPending := decodeJSONMap(t, out)
	pendMap, ok := getWithPending["pending"].(map[string]any)
	if !ok || pendMap["tx_id"] != "tx-synthetic-001" || pendMap["state"] != entry.StatePending {
		t.Fatalf("unexpected pending section in entry-get: %#v", getWithPending["pending"])
	}
	if pendMap["created_at"] != pendingTx.CreatedAt {
		t.Fatalf("pending.created_at = %v, want %q", pendMap["created_at"], pendingTx.CreatedAt)
	}
	targetMap, ok := pendMap["target"].(map[string]any)
	if !ok || targetMap["http_enabled"] != true || targetMap["http_port"] != float64(80) || targetMap["lan_only"] != true || targetMap["https_enabled"] != false {
		t.Fatalf("unexpected pending.target in entry-get: %#v", pendMap["target"])
	}
	if rem, ok := pendMap["remaining_sec"].(float64); !ok || rem < 0 {
		t.Fatalf("expected remaining_sec >= 0, got %#v", pendMap["remaining_sec"])
	}

	// entry-proof with mismatched tx_id -> TX_MISMATCH
	out, code = env.runCLI(t, `{"tx_id":"wrong-tx","session_id":"s1","guardlab_entry_tx":"wrong-tx","scheme":"http","server_port":80,"remote_addr":"192.168.18.2"}`, true, "entry-proof")
	if code == 0 || decodeJSONMap(t, out)["error"] != "TX_MISMATCH" {
		t.Fatalf("expected TX_MISMATCH for entry-proof, code=%d out=%s", code, out)
	}

	// entry-confirm with bad tx_id -> TX_MISMATCH
	out, code = env.runCLI(t, `{"tx_id":"wrong-tx","proof":"`+strings.Repeat("a", 64)+`"}`, true, "entry-confirm")
	if code == 0 || decodeJSONMap(t, out)["error"] != "TX_MISMATCH" {
		t.Fatalf("expected TX_MISMATCH for entry-confirm, code=%d out=%s", code, out)
	}

	// entry-confirm with valid tx_id but missing proof file -> INVALID_PROOF
	out, code = env.runCLI(t, `{"tx_id":"tx-synthetic-001","proof":"`+strings.Repeat("a", 64)+`"}`, true, "entry-confirm")
	if code == 0 || decodeJSONMap(t, out)["error"] != "INVALID_PROOF" {
		t.Fatalf("expected INVALID_PROOF when proof file missing, code=%d out=%s", code, out)
	}

	// entry-rollback with bad tx_id -> TX_MISMATCH
	out, code = env.runCLI(t, `{"tx_id":"wrong-tx"}`, true, "entry-rollback")
	if code == 0 || decodeJSONMap(t, out)["error"] != "TX_MISMATCH" {
		t.Fatalf("expected TX_MISMATCH for entry-rollback, code=%d out=%s", code, out)
	}
}

func TestCLIBanAndBanPermanentProtection(t *testing.T) {
	env := newCLITestEnv(t)
	env.writeFile(t, env.uciPath, validV2GuardlabUCI)

	for _, ip := range []string{"127.0.0.1", "192.168.1.1", "198.51.100.1"} {
		out, code := env.runCLI(t, "", true, "ban", ip)
		if code == 0 {
			t.Fatalf("ban %s: expected rejection, out=%s", ip, out)
		}
		if res := decodeJSONMap(t, out); res["ok"] != false || res["error"] != "PROTECTED_ADDRESS" {
			t.Fatalf("ban %s: expected PROTECTED_ADDRESS, got %+v", ip, res)
		}
	}

	out, code := env.runCLI(t, "", true, "ban", "not-an-ip")
	if code == 0 || decodeJSONMap(t, out)["error"] != "INVALID_IP" {
		t.Fatalf("expected INVALID_IP, code=%d out=%s", code, out)
	}

	out, code = env.runCLI(t, "", true, "ban", "198.51.100.55", "abc")
	if code != 2 || decodeJSONMap(t, out)["error"] != "INVALID_TIMEOUT" {
		t.Fatalf("expected INVALID_TIMEOUT (exit 2), code=%d out=%s", code, out)
	}

	// ban-permanent checks allowlist conflict & protected address before touching UCI.
	out, code = env.runCLI(t, "", true, "ban-permanent", "198.51.100.1")
	if code == 0 || decodeJSONMap(t, out)["error"] != "CONFLICT_ALLOWLIST" {
		t.Fatalf("expected CONFLICT_ALLOWLIST, code=%d out=%s", code, out)
	}

	for _, ip := range []string{"127.0.0.1", "192.168.1.1"} {
		out, code = env.runCLI(t, "", true, "ban-permanent", ip)
		if code == 0 || decodeJSONMap(t, out)["error"] != "PROTECTED_ADDRESS" {
			t.Fatalf("ban-permanent %s: expected PROTECTED_ADDRESS, code=%d out=%s", ip, code, out)
		}
	}

	afterUCI, err := os.ReadFile(env.uciPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterUCI) != validV2GuardlabUCI {
		t.Fatalf("rejected ban-permanent modified UCI file")
	}
}

func TestCLIBansFlagParsingAndErrorSeparation(t *testing.T) {
	env := newCLITestEnv(t)

	invalidCases := [][]string{
		{"bans", "--source", "bogus"},
		{"bans", "--sort", "bogus"},
		{"bans", "--order", "bogus"},
		{"bans", "--page", "0"},
		{"bans", "--page-size", "0"},
		{"bans", "--page-size", "101"},
		{"bans", "--unknown-flag"},
	}
	for _, args := range invalidCases {
		out, code := env.runCLI(t, "", true, args...)
		if code != 2 {
			t.Fatalf("%v: exit=%d, want 2 (out=%s)", args, code, out)
		}
		if res := decodeJSONMap(t, out); res["ok"] != false || res["error"] != "INVALID_ARGUMENT" {
			t.Fatalf("%v: expected INVALID_ARGUMENT, got %+v", args, res)
		}
	}

	// Valid full flag set passes flag validation and separates kernel_error / watch_error / mmdb_error.
	out, code := env.runCLI(t, "", true,
		"bans",
		"--search", "198.51.100",
		"--source", "nginx",
		"--site", "app.example.test",
		"--sort", "ip",
		"--order", "asc",
		"--page", "2",
		"--page-size", "10",
	)
	if code != 0 {
		t.Fatalf("bans valid flags exit=%d, out=%s", code, out)
	}
	res := decodeJSONMap(t, out)
	if res["ok"] != false || res["error_code"] != "KERNEL_ERROR" {
		t.Fatalf("expected KERNEL_ERROR with isolated PATH, got %+v", res)
	}
	if res["page"] != float64(2) || res["page_size"] != float64(10) || res["total_pages"] != float64(1) {
		t.Fatalf("unexpected pagination echo: %+v", res)
	}
	if kErr, _ := res["kernel_error"].(string); kErr == "" {
		t.Fatalf("expected non-empty kernel_error: %+v", res)
	}
	if wErr, _ := res["watch_error"].(string); wErr == "" {
		t.Fatalf("expected non-empty watch_error: %+v", res)
	}
	if mErr, _ := res["mmdb_error"].(string); mErr != "" {
		t.Fatalf("expected empty mmdb_error on kernel failure, got %q", mErr)
	}
}

func TestCLIEventsFlagParsingAndSeparation(t *testing.T) {
	env := newCLITestEnv(t)

	invalidCases := [][]string{
		{"events", "--kind", "bogus"},
		{"events", "--source", "bogus"},
		{"events", "--limit", "0"},
		{"events", "--limit", "501"},
		{"events", "--unknown-flag"},
	}
	for _, args := range invalidCases {
		out, code := env.runCLI(t, "", true, args...)
		if code != 2 {
			t.Fatalf("%v: exit=%d, want 2 (out=%s)", args, code, out)
		}
		if res := decodeJSONMap(t, out); res["ok"] != false || res["error"] != "INVALID_ARGUMENT" {
			t.Fatalf("%v: expected INVALID_ARGUMENT, got %+v", args, res)
		}
	}

	out, code := env.runCLI(t, "", true, "events", "--kind", "logs", "--source", "all", "--limit", "50")
	if code != 0 {
		t.Fatalf("events logs/all exit=%d, out=%s", code, out)
	}
	res := decodeJSONMap(t, out)
	if res["source"] != "all" || res["collected_at"] == "" {
		t.Fatalf("unexpected events header: %+v", res)
	}
	ret, ok := res["retention"].(map[string]any)
	if !ok || ret["nft"] == "" || ret["syslog"] == "" || ret["watch"] == "" {
		t.Fatalf("expected retention metadata for nft/syslog/watch, got %#v", res["retention"])
	}
	errs, ok := res["errors"].(map[string]any)
	if !ok || errs["nft"] == "" || errs["syslog"] == "" || errs["watch"] == "" {
		t.Fatalf("expected separated per-source errors, got %#v", res["errors"])
	}
	if res["ok"] != false {
		t.Fatalf("expected ok=false when all 3 sources fail, got %+v", res)
	}

	// Single-source filter must not run or report errors for other sources.
	out, code = env.runCLI(t, "", true, "events", "--kind", "logs", "--source", "syslog", "--limit", "20")
	if code != 0 {
		t.Fatalf("events logs/syslog exit=%d, out=%s", code, out)
	}
	sysRes := decodeJSONMap(t, out)
	sysErrs := sysRes["errors"].(map[string]any)
	if sysErrs["syslog"] == "" || sysErrs["nft"] != nil || sysErrs["watch"] != nil {
		t.Fatalf("expected only syslog error under --source syslog, got %+v", sysErrs)
	}

	// Linkage kind reports watch/mmdb error separation cleanly.
	out, code = env.runCLI(t, "", true, "events", "--kind", "linkage", "--limit", "10")
	if code != 0 {
		t.Fatalf("events linkage exit=%d, out=%s", code, out)
	}
	linkRes := decodeJSONMap(t, out)
	if linkRes["ok"] != false || linkRes["watch_error"] == "" || linkRes["ipc_error"] == "" {
		t.Fatalf("unexpected linkage response: %+v", linkRes)
	}
	if _, ok := linkRes["records"].([]any); !ok {
		t.Fatalf("expected records slice, got %#v", linkRes["records"])
	}
}

func TestCLIReconcileInvalidModuleAndUnknownCommands(t *testing.T) {
	env := newCLITestEnv(t)

	out, code := env.runCLI(t, "", true, "reconcile", "--module", "bogus")
	if code != 2 || decodeJSONMap(t, out)["error"] != "INVALID_MODULE" {
		t.Fatalf("expected INVALID_MODULE (exit 2), code=%d out=%s", code, out)
	}

	out, code = env.runCLI(t, "", true, "reconcile", "--module")
	if code != 2 || decodeJSONMap(t, out)["error"] != "INVALID_ARGS" {
		t.Fatalf("expected INVALID_ARGS for missing --module value, code=%d out=%s", code, out)
	}

	out, code = env.runCLI(t, "", true, "reconcile", "--module", "nginx", "--force")
	if code != 1 || decodeJSONMap(t, out)["error"] != "RECONCILE_FAILED" {
		t.Fatalf("expected RECONCILE_FAILED (exit 1) for valid --force flag, code=%d out=%s", code, out)
	}

	out, code = env.runCLI(t, "", true, "reconcile", "--bogus")
	if code != 2 || decodeJSONMap(t, out)["error"] != "INVALID_ARGS" {
		t.Fatalf("expected INVALID_ARGS for unknown reconcile flag, code=%d out=%s", code, out)
	}

	out, code = env.runCLI(t, "", true)
	if code != 2 || decodeJSONMap(t, out)["error"] != "INVALID_ARGS" {
		t.Fatalf("expected INVALID_ARGS for empty args, code=%d out=%s", code, out)
	}

	legacyAndUnknown := []string{
		"render", "apply", "dynamic-list", "logs", "detect-wan", "nginx-apply", "luci-entry-get", "bogus-cmd",
	}
	for _, cmd := range legacyAndUnknown {
		out, code := env.runCLI(t, "", true, cmd)
		if code != 2 {
			t.Fatalf("%s: exit=%d, want 2 (out=%s)", cmd, code, out)
		}
		if res := decodeJSONMap(t, out); res["ok"] != false || res["error"] != "UNKNOWN_COMMAND" {
			t.Fatalf("%s: expected UNKNOWN_COMMAND, got %+v", cmd, res)
		}
	}
}

func TestQueryHelpersMergeFilterAndSanitize(t *testing.T) {
	scanEntries := []nft.DynamicEntry{
		{IP: "198.51.100.1", Family: "ipv4", ExpiresSec: 1200},
		{IP: "203.0.113.9", Family: "ipv4", ExpiresSec: 900},
	}
	nginxEntries := []nft.DynamicEntry{
		{IP: "203.0.113.5", Family: "ipv4", ExpiresSec: 3000},
		{IP: "::ffff:203.0.113.9", Family: "ipv4", ExpiresSec: 2500},
		{IP: "203.0.113.42", Family: "ipv4", ExpiresSec: 1500},
		{IP: "2001:db8::42", Family: "ipv6", ExpiresSec: 1800},
	}
	manualMeta := map[string]banmeta.Entry{
		"203.0.113.5": {
			IP:        "203.0.113.5",
			Source:    "manual",
			Reason:    "manual",
			CreatedAt: 1000,
			ExpiresAt: 4000,
		},
		"203.0.113.9": {
			IP:        "203.0.113.9",
			Source:    "manual",
			Reason:    "manual",
			CreatedAt: 1100,
			ExpiresAt: 4100,
		},
	}
	watchBans := []watch.BanRecord{
		{
			IP:        "203.0.113.9",
			Site:      "app_pub",
			Host:      "app.example.test",
			Port:      8443,
			Reason:    "probe:/.env",
			ExpiresAt: 3500,
			Outcome:   "banned",
		},
		{
			IP:        "203.0.113.42",
			Site:      "monitor_only_site",
			Host:      "mon.example.test",
			Port:      9443,
			Reason:    "burst:403",
			ExpiresAt: 3000,
			Outcome:   "monitor_only",
		},
	}

	merged := queryMergeBanEntries(scanEntries, nginxEntries, manualMeta, watchBans)
	byIP := make(map[string]queryBanItem, len(merged))
	for _, it := range merged {
		if _, dup := byIP[it.IP]; dup {
			t.Fatalf("duplicate IP in merged items: %s", it.IP)
		}
		byIP[it.IP] = it
	}
	if len(byIP) != 5 {
		t.Fatalf("got %d merged items, want 5: %+v", len(byIP), merged)
	}

	// Multi-source dedup preserves max TTL (2500 over 900) and all sorted sources.
	multi := byIP["203.0.113.9"]
	if multi.ExpiresSec != 2500 || multi.Source != "manual" ||
		!reflect.DeepEqual(multi.Sources, []string{"manual", "nginx", "scan"}) ||
		multi.Site != "app_pub" || multi.Port != 8443 {
		t.Fatalf("unexpected multi-source item: %+v", multi)
	}

	// Nginx ban with no manual metadata and non-banned watch outcome gets "unknown" source.
	unkV4 := byIP["203.0.113.42"]
	if unkV4.Source != "unknown" || !reflect.DeepEqual(unkV4.Sources, []string{"unknown"}) {
		t.Fatalf("expected unknown source for unmatched nginx ban, got %+v", unkV4)
	}
	unkV6 := byIP["2001:db8::42"]
	if unkV6.Family != "ipv6" || unkV6.Source != "unknown" {
		t.Fatalf("expected ipv6 unknown item, got %+v", unkV6)
	}

	// Search and site filter helpers.
	pref := netip.MustParsePrefix("203.0.113.0/24")
	if !queryMatchBanSearch(multi, "203.0.113.0/24", pref, true) {
		t.Fatal("expected CIDR search to match 203.0.113.9")
	}
	if !queryMatchBanSearch(multi, "probe:/.env", netip.Prefix{}, false) {
		t.Fatal("expected reason substring search to match")
	}
	if queryMatchBanSearch(unkV6, "203.0.113.0/24", pref, true) {
		t.Fatal("did not expect IPv6 item to match IPv4 CIDR")
	}
	if !queryMatchBanSite(multi, "app_pub:8443") || queryMatchBanSite(unkV6, "app_pub") {
		t.Fatal("unexpected queryMatchBanSite result")
	}

	// Syslog line sanitizer strips control chars and surrounding whitespace.
	dirty := "  \x1b[31mDec 30 12:00:00 router kernel: guardlab:scan\x00 SRC=198.51.100.77\r\n"
	clean := querySanitizeLine(dirty)
	if strings.ContainsAny(clean, "\x00\x1b\r\n") || !strings.HasPrefix(clean, "[31mDec 30") {
		t.Fatalf("querySanitizeLine did not strip control characters properly: %q", clean)
	}
}

func TestParsePublicIPsFromJSON(t *testing.T) {
	raw := []byte(`[
		{
			"ifname": "pppoe-wan",
			"addr_info": [
				{"family": "inet", "local": "127.0.0.1", "scope": "host"},
				{"family": "inet", "local": "10.0.0.2", "scope": "global"},
				{"family": "inet", "local": "192.168.18.1", "scope": "global"},
				{"family": "inet", "local": "169.254.1.2", "scope": "link"},
				{"family": "inet", "local": "203.0.113.5", "scope": "global"},
				{"family": "inet", "local": "203.0.113.5", "scope": "global"},
				{"family": "inet6", "local": "::1", "scope": "host"},
				{"family": "inet6", "local": "fe80::1", "scope": "link"},
				{"family": "inet6", "local": "fd00::1", "scope": "global"},
				{"family": "inet6", "local": "::ffff:192.168.18.9", "scope": "global"},
				{"family": "inet6", "local": "::ffff:203.0.113.9", "scope": "global"},
				{"family": "inet6", "local": "2001:db8::10", "scope": "global"}
			]
		}
	]`)
	got := parsePublicIPsFromJSON(raw)
	var strs []string
	for _, a := range got {
		strs = append(strs, a.String())
	}
	want := []string{"203.0.113.5", "203.0.113.9", "2001:db8::10"}
	if !reflect.DeepEqual(strs, want) {
		t.Fatalf("parsePublicIPsFromJSON = %v, want %v", strs, want)
	}
}

func TestParseUbusInterfacePublicIPs(t *testing.T) {
	raw := []byte(`{
		"up": true,
		"l3_device": "pppoe-wan",
		"ipv4-address": [
			{"address": "127.0.0.1", "mask": 8},
			{"address": "10.0.0.2", "mask": 24},
			{"address": "192.168.18.1", "mask": 24},
			{"address": "100.64.1.2", "mask": 32},
			{"address": "169.254.1.2", "mask": 16},
			{"address": "203.0.113.5", "mask": 32},
			{"address": "203.0.113.5", "mask": 32}
		],
		"ipv6-address": [
			{"address": "::1", "mask": 128},
			{"address": "fe80::1", "mask": 64},
			{"address": "fd00::1", "mask": 64},
			{"address": "::ffff:192.168.18.9", "mask": 128},
			{"address": "::ffff:100.64.1.9", "mask": 128},
			{"address": "::ffff:203.0.113.9", "mask": 128},
			{"address": "2001:db8::10", "mask": 128}
		]
	}`)
	got := parseUbusInterfacePublicIPs(raw)
	var strs []string
	for _, a := range got {
		strs = append(strs, a.String())
	}
	want := []string{"203.0.113.5", "203.0.113.9", "2001:db8::10"}
	if !reflect.DeepEqual(strs, want) {
		t.Fatalf("parseUbusInterfacePublicIPs = %v, want %v", strs, want)
	}

	if got := parseUbusInterfacePublicIPs([]byte(`{"up": false, "ipv4-address": [{"address": "203.0.113.5"}]}`)); len(got) != 0 {
		t.Fatalf("down interface should return empty, got %v", got)
	}
	if got := parseUbusInterfacePublicIPs([]byte(`{invalid`)); len(got) != 0 {
		t.Fatalf("invalid json should return empty, got %v", got)
	}
}

func TestParsePlainIPAddrShow(t *testing.T) {
	raw := []byte(`5: pppoe-wan: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1492 qdisc fq_codel state UNKNOWN qlen 3
    link/ppp
    inet 203.0.113.5 peer 10.0.0.1/32 scope global pppoe-wan
       valid_lft forever preferred_lft forever
    inet 203.0.113.5/32 scope global pppoe-wan
    inet 100.64.1.2/32 scope global pppoe-wan
    inet 192.168.18.1/24 scope global br-lan
    inet 127.0.0.1/8 scope host lo
    inet 169.254.1.2/16 scope link eth0
    inet6 2001:db8::10/128 scope global dynamic noprefixroute
       valid_lft 86399sec preferred_lft 14399sec
    inet6 fd00::1/64 scope global
    inet6 fe80::1/64 scope link
    inet6 ::1/128 scope host
    inet6 ::ffff:192.168.18.9/128 scope global
    inet6 ::ffff:203.0.113.9/128 scope global
`)
	got := parsePlainIPAddrShow(raw)
	var strs []string
	for _, a := range got {
		strs = append(strs, a.String())
	}
	want := []string{"203.0.113.5", "203.0.113.9", "2001:db8::10"}
	if !reflect.DeepEqual(strs, want) {
		t.Fatalf("parsePlainIPAddrShow = %v, want %v", strs, want)
	}
	if got := parsePlainIPAddrShow(nil); len(got) != 0 {
		t.Fatalf("empty input should return empty, got %v", got)
	}
}

func TestSyncCronDomainMinute15(t *testing.T) {
	origCronPath := cronPath
	t.Cleanup(func() { cronPath = origCronPath })

	tmpCron := filepath.Join(t.TempDir(), "root")
	cronPath = tmpCron
	initial := "30 3 * * * /usr/bin/other-job\n0 4 * * * /usr/bin/guardlab-ctl sync >/dev/null 2>&1 # guardlab-auto-update\n"
	if err := os.WriteFile(tmpCron, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial cron: %v", err)
	}

	// /etc/init.d/cron reload fails cleanly on non-OpenWrt hosts after atomic file write.
	_ = syncCronDomain(true, 4)

	gotBytes, err := os.ReadFile(tmpCron)
	if err != nil {
		t.Fatalf("read updated cron: %v", err)
	}
	got := string(gotBytes)
	if !strings.Contains(got, "30 3 * * * /usr/bin/other-job") {
		t.Fatalf("unrelated cron line lost: %q", got)
	}
	if !strings.Contains(got, "15 4 * * * /usr/bin/guardlab-ctl sync") || !strings.Contains(got, cronMarker) {
		t.Fatalf("expected minute 15 cron entry with marker, got: %q", got)
	}
	if strings.Contains(got, "0 4 * * * /usr/bin/guardlab-ctl sync") {
		t.Fatalf("stale minute 0 cron entry was not replaced: %q", got)
	}
}

func TestUpdateCronFilePreservesUnmanagedLinesAndPermissions(t *testing.T) {
	const suffix = " * * * /usr/bin/guardlab-ctl sync >/dev/null 2>&1 # guardlab-auto-update"
	const other = "# guardlab-auto-update\r\n\n30 3 * * * /usr/bin/other-job # guardlab-auto-update\n" +
		"15 1" + suffix + " manually managed\n" +
		"15 24" + suffix + "\n" +
		"30 4" + suffix + "\n" +
		"  \r\n"
	const job = "15 4" + suffix + "\n"
	for _, tc := range []struct {
		name, initial, want string
		enabled             bool
	}{
		{"replace", "0 0" + suffix + "\r\n" + other + "15 23" + suffix, other + job, true},
		{"disable", job + other + "15 12" + suffix + "\n", other, false},
		{"only managed", job, "", false},
		{"only unrelated", other + "no trailing newline", other + "no trailing newline", false},
		{"append separator", other + "# comment", other + "# comment\n" + job, true},
		{"unchanged", other + job, other + job, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root")
			if err := os.WriteFile(path, []byte(tc.initial), 0o640); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			changed, err := updateCronFile(path, tc.enabled, 4)
			if err != nil || changed != (tc.initial != tc.want) {
				t.Fatalf("updated=%v, err=%v", changed, err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != tc.want {
				t.Fatalf("got %q, want %q, err=%v", got, tc.want, err)
			}
			after, err := os.Stat(path)
			if err != nil || before.Mode().Perm() != after.Mode().Perm() {
				t.Fatalf("cron mode changed: before=%v after=%v err=%v", before, after, err)
			}
			if !changed && !os.SameFile(before, after) {
				t.Error("unchanged crontab was replaced")
			}
		})
	}
}

func TestUpdateCronFileMissingAndNonRegular(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "root")
	if changed, err := updateCronFile(path, false, 4); err != nil || changed {
		t.Fatalf("missing disabled crontab: changed=%v err=%v", changed, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected file creation: %v", err)
	}
	if changed, err := updateCronFile(path, true, 4); err != nil || !changed {
		t.Fatalf("new crontab: changed=%v err=%v", changed, err)
	}
	if changed, err := updateCronFile(dir, true, 4); err == nil || changed {
		t.Fatal("directory should be rejected")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "root" {
		t.Fatalf("expected only the crontab, got %v err=%v", entries, err)
	}
}

func TestReloadWatchPendingStartGraceful(t *testing.T) {
	origRunDir := runDir
	t.Cleanup(func() { runDir = origRunDir })
	runDir = t.TempDir()

	depsPending := buildReconcileDeps(true)
	tests := []struct {
		name        string
		mode        string
		wanVerified bool
		fwActive    bool
		wantEff     string
		wantReason  string
	}{
		{"active_fw_inactive", "active", true, false, "monitor", "firewall_inactive"},
		{"active_wan_unverified", "active", false, true, "monitor", "wan_unverified"},
		{"active_ready", "active", true, true, "active", ""},
		{"monitor_fw_inactive", "monitor", false, false, "monitor", ""},
		{"off_mode", "off", false, false, "off", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Config{Linkage: config.LinkageConfig{Mode: tc.mode}}
			out, err := depsPending.ReloadWatch(cfg, nil, tc.wanVerified, tc.fwActive)
			if err != nil {
				t.Fatalf("ReloadWatch(%s) unexpected error: %v", tc.name, err)
			}
			if out.ConfiguredMode != tc.mode || out.EffectiveMode != tc.wantEff || out.DegradedReason != tc.wantReason {
				t.Fatalf("got %+v, want configured=%q effective=%q reason=%q", out, tc.mode, tc.wantEff, tc.wantReason)
			}
		})
	}

	depsStrict := buildReconcileDeps(false)
	if _, err := depsStrict.ReloadWatch(config.Config{Linkage: config.LinkageConfig{Mode: "active"}}, nil, true, true); err == nil {
		t.Fatal("expected error from buildReconcileDeps(false).ReloadWatch when watch.sock does not exist")
	}
	offOut, err := depsStrict.ReloadWatch(config.Config{Linkage: config.LinkageConfig{Mode: "off"}}, nil, false, false)
	if err != nil || offOut.EffectiveMode != "off" {
		t.Fatalf("off mode should succeed even when strict: out=%+v err=%v", offOut, err)
	}
}

func TestRetryUntil(t *testing.T) {
	attempts := 0
	err := retryUntil(200*time.Millisecond, 5*time.Millisecond, func() error {
		attempts++
		if attempts < 3 {
			return errors.New("not ready")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("retryUntil expected nil after 2 failures, got %v", err)
	}
	if attempts != 3 {
		t.Fatalf("retryUntil attempts = %d, want 3", attempts)
	}

	errFirst := errors.New("first failure")
	errLast := errors.New("last failure")
	failCount := 0
	err = retryUntil(25*time.Millisecond, 5*time.Millisecond, func() error {
		failCount++
		if failCount == 1 {
			return errFirst
		}
		return errLast
	})
	if failCount < 2 {
		t.Fatalf("expected multiple attempts before timeout, got %d", failCount)
	}
	if !errors.Is(err, errLast) {
		t.Fatalf("retryUntil expected last error %v, got %v", errLast, err)
	}
}
