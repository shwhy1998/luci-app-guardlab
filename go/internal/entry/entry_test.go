package entry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"guardlab/internal/config"
)

const sampleNginxUCI = `# OpenWrt nginx configuration preamble

config main 'global'
	option uci_enable 'true'

config server '_lan'
	list listen '443 ssl default_server'
	list listen '[::]:443 ssl default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
	option uci_manage_ssl 'self-signed'
	option ssl_certificate '/etc/nginx/conf.d/_lan.crt'
	option ssl_certificate_key '/etc/nginx/conf.d/_lan.key'
	option ssl_session_cache 'shared:SSL:32k'
	option ssl_session_timeout '64m'
	option client_max_body_size '16m' # custom extra

config server '_redirect2ssl'
	list listen '80'
	list listen '[::]:80'
	option server_name '_redirect2ssl'
	option return '302 https://$host$request_uri'

config server 'custom_app'
	list listen '9443 ssl'
	option server_name 'app.example.test'
	option proxy_pass 'http://198.51.100.20:8080'
`

const sampleHTTPOnlyUCI = `config main 'global'
	option uci_enable 'true'

config server '_lan'
	list listen '80 default_server'
	list listen '[::]:80 default_server'
	list server_name '_lan'
	list include 'restrict_locally'
	list include 'conf.d/*.locations'
	option client_max_body_size '8m'

config server 'custom_app'
	list listen '9443 ssl'
	option server_name 'app.example.test'
`

type testEnv struct {
	dir           string
	nginxPath     string
	pendingPath   string
	resultPath    string
	proofPath     string
	locationsPath string
	now           time.Time
	mu            sync.Mutex
}

func newTestEnv(t *testing.T, initialUCI string) *testEnv {
	t.Helper()
	dir := t.TempDir()
	env := &testEnv{
		dir:           dir,
		nginxPath:     filepath.Join(dir, "nginx"),
		pendingPath:   filepath.Join(dir, "entry_pending.json"),
		resultPath:    filepath.Join(dir, "entry_tx_result.json"),
		proofPath:     filepath.Join(dir, "entry_proof.json"),
		locationsPath: filepath.Join(dir, "guardlab-entry.locations"),
		now:           time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
	}
	if initialUCI != "" {
		if err := os.WriteFile(env.nginxPath, []byte(initialUCI), 0o600); err != nil {
			t.Fatalf("write initial nginx UCI: %v", err)
		}
	}
	return env
}

func (e *testEnv) deps() Deps {
	return Deps{
		NginxUCIPath:  e.nginxPath,
		PendingPath:   e.pendingPath,
		ResultPath:    e.resultPath,
		ProofPath:     e.proofPath,
		LocationsPath: e.locationsPath,
		TimeoutSec:    90,
		Now:           func() time.Time { return e.now },
		ValidateCert:  func(string, string) error { return nil },
		StartWatchdog: func(string, int64) error { return nil },
		RunInitLan:    func() error { return nil },
		RunTest:       func() error { return nil },
		RunReload:     func() error { return nil },
		VerifyListeners: func(config.LuciEntryConfig) error {
			return nil
		},
		Lock: func() (func(), error) {
			e.mu.Lock()
			return e.mu.Unlock, nil
		},
	}
}

func assertEntryErrorCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected EntryError %q, got nil", wantCode)
	}
	var ee *EntryError
	if !errors.As(err, &ee) {
		t.Fatalf("expected *EntryError %q, got %T: %v", wantCode, err, err)
	}
	if ee.Code != wantCode {
		t.Fatalf("EntryError.Code = %q, want %q (err=%v)", ee.Code, wantCode, err)
	}
}

func mustSnapshot(t *testing.T, path string) Snapshot {
	t.Helper()
	snap, err := LoadSnapshot(path)
	if err != nil {
		t.Fatalf("LoadSnapshot(%s): %v", path, err)
	}
	return snap
}

func TestLoadSnapshotErrorsAndSuccess(t *testing.T) {
	t.Run("read failure", func(t *testing.T) {
		_, err := LoadSnapshot(filepath.Join(t.TempDir(), "missing"))
		assertEntryErrorCode(t, err, "NGINX_READ_FAILED")
	})

	t.Run("missing _lan", func(t *testing.T) {
		env := newTestEnv(t, "config main 'global'\n\toption uci_enable 'true'\n")
		_, err := LoadSnapshot(env.nginxPath)
		assertEntryErrorCode(t, err, "UNSUPPORTED_NGINX_CONFIG")
	})

	t.Run("multi-port _lan HTTP", func(t *testing.T) {
		raw := "config server '_lan'\n\tlist listen '80'\n\tlist listen '8080'\n"
		env := newTestEnv(t, raw)
		_, err := LoadSnapshot(env.nginxPath)
		assertEntryErrorCode(t, err, "UNSUPPORTED_NGINX_CONFIG")
	})

	t.Run("multi-port _lan HTTPS", func(t *testing.T) {
		raw := "config server '_lan'\n\tlist listen '443 ssl'\n\tlist listen '8443 ssl'\n"
		env := newTestEnv(t, raw)
		_, err := LoadSnapshot(env.nginxPath)
		assertEntryErrorCode(t, err, "UNSUPPORTED_NGINX_CONFIG")
	})

	t.Run("unparseable _lan listener", func(t *testing.T) {
		raw := "config server '_lan'\n\tlist listen 'badhost:80'\n"
		env := newTestEnv(t, raw)
		_, err := LoadSnapshot(env.nginxPath)
		assertEntryErrorCode(t, err, "UNSUPPORTED_NGINX_CONFIG")
	})

	t.Run("unsupported custom option in _redirect2ssl", func(t *testing.T) {
		raw := strings.Replace(sampleNginxUCI,
			"option return '302 https://$host$request_uri'",
			"option return '302 https://$host$request_uri'\n\toption proxy_pass 'http://198.51.100.10:8080'", 1)
		env := newTestEnv(t, raw)
		_, err := LoadSnapshot(env.nginxPath)
		assertEntryErrorCode(t, err, "UNSUPPORTED_NGINX_CONFIG")
	})

	t.Run("unsupported include in _redirect2ssl", func(t *testing.T) {
		raw := strings.Replace(sampleNginxUCI,
			"option return '302 https://$host$request_uri'",
			"option return '302 https://$host$request_uri'\n\tlist include 'conf.d/*.locations'", 1)
		env := newTestEnv(t, raw)
		_, err := LoadSnapshot(env.nginxPath)
		assertEntryErrorCode(t, err, "UNSUPPORTED_NGINX_CONFIG")
	})

	t.Run("valid snapshot deterministic version", func(t *testing.T) {
		env := newTestEnv(t, sampleNginxUCI)
		s1 := mustSnapshot(t, env.nginxPath)
		s2 := mustSnapshot(t, env.nginxPath)
		if s1.Version != s2.Version || len(s1.Version) != 64 {
			t.Fatalf("version mismatch or bad len: %q vs %q", s1.Version, s2.Version)
		}
		if !s1.Entry.HTTPEnabled || s1.Entry.HTTPPort != 80 ||
			!s1.Entry.HTTPSEnabled || s1.Entry.HTTPSPort != 443 ||
			!s1.Entry.RedirectHTTPS || !s1.Entry.IPv6 || !s1.Entry.LanOnly {
			t.Fatalf("unexpected parsed entry: %+v", s1.Entry)
		}
		if s1.Entry.CertPath != "/etc/nginx/conf.d/_lan.crt" || s1.Entry.KeyPath != "/etc/nginx/conf.d/_lan.key" {
			t.Fatalf("unexpected cert paths: %+v", s1.Entry)
		}
		if s1.Raw != sampleNginxUCI {
			t.Fatalf("Raw does not match original content")
		}
	})
}

func TestRenderManagedNginxUCI(t *testing.T) {
	t.Run("redirect HTTPS 443 omits port and enforces restrict_locally", func(t *testing.T) {
		entry := config.LuciEntryConfig{
			IPv6:          true,
			HTTPEnabled:   true,
			HTTPPort:      80,
			HTTPSEnabled:  true,
			HTTPSPort:     443,
			CertPath:      "/etc/ssl/acme/example.test.fullchain.crt",
			KeyPath:       "/etc/ssl/acme/example.test.key",
			RedirectHTTPS: true,
			LanOnly:       true,
		}
		out, err := RenderManagedNginxUCI(entry, sampleNginxUCI)
		if err != nil {
			t.Fatalf("RenderManagedNginxUCI: %v", err)
		}
		if !strings.Contains(out, "# OpenWrt nginx configuration preamble") {
			t.Fatalf("preamble comment lost:\n%s", out)
		}
		if !strings.Contains(out, "config server 'custom_app'") || !strings.Contains(out, "http://198.51.100.20:8080") {
			t.Fatalf("unrelated section lost:\n%s", out)
		}
		if !strings.Contains(out, "option client_max_body_size '16m' # custom extra") {
			t.Fatalf("unmanaged _lan extra lost:\n%s", out)
		}
		if strings.Contains(out, "uci_manage_ssl") {
			t.Fatalf("uci_manage_ssl should be removed:\n%s", out)
		}
		if !strings.Contains(out, "list listen '80 default_server'") || !strings.Contains(out, "list listen '[::]:80 default_server'") {
			t.Fatalf("_redirect2ssl listeners missing default_server:\n%s", out)
		}
		if strings.Count(out, "list include 'restrict_locally'") != 2 {
			t.Fatalf("expected restrict_locally in BOTH _lan and _redirect2ssl:\n%s", out)
		}
		if !strings.Contains(out, "option return '302 https://$host$request_uri'") {
			t.Fatalf("expected redirect without :443:\n%s", out)
		}
		if strings.Contains(out, ":443$request_uri") {
			t.Fatalf("redirect must omit :443:\n%s", out)
		}

		// Round-trip through LoadSnapshot.
		env := newTestEnv(t, out)
		snap := mustSnapshot(t, env.nginxPath)
		if snap.Entry != entry {
			t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", snap.Entry, entry)
		}
	})

	t.Run("redirect non-443 includes port and disables redirect cleanly", func(t *testing.T) {
		entry := config.LuciEntryConfig{
			ListenIP:      "198.51.100.1",
			HTTPEnabled:   true,
			HTTPPort:      8080,
			HTTPSEnabled:  true,
			HTTPSPort:     8443,
			CertPath:      "/etc/ssl/acme/example.test.fullchain.crt",
			KeyPath:       "/etc/ssl/acme/example.test.key",
			RedirectHTTPS: true,
			LanOnly:       false,
		}
		out, err := RenderManagedNginxUCI(entry, sampleNginxUCI)
		if err != nil {
			t.Fatalf("RenderManagedNginxUCI: %v", err)
		}
		if !strings.Contains(out, "option return '302 https://$host:8443$request_uri'") {
			t.Fatalf("expected redirect with :8443:\n%s", out)
		}
		if strings.Contains(out, "restrict_locally") {
			t.Fatalf("unexpected restrict_locally when LanOnly=false:\n%s", out)
		}
		if strings.Contains(out, "[::]") {
			t.Fatalf("unexpected IPv6 wildcard when ListenIP is set:\n%s", out)
		}

		entry.RedirectHTTPS = false
		out2, err := RenderManagedNginxUCI(entry, out)
		if err != nil {
			t.Fatalf("RenderManagedNginxUCI (no redirect): %v", err)
		}
		if strings.Contains(out2, "_redirect2ssl") {
			t.Fatalf("expected _redirect2ssl removed:\n%s", out2)
		}
		if !strings.Contains(out2, "list listen '198.51.100.1:8080 default_server'") ||
			!strings.Contains(out2, "list listen '198.51.100.1:8443 ssl default_server'") {
			t.Fatalf("expected both HTTP and HTTPS on _lan:\n%s", out2)
		}
	})

	t.Run("rejects unsafe chars in cert_path and listen_ip", func(t *testing.T) {
		badCases := []config.LuciEntryConfig{
			{HTTPEnabled: true, HTTPPort: 80, ListenIP: "198.51.100.1;drop"},
			{HTTPSEnabled: true, HTTPSPort: 443, CertPath: "/etc/ssl/a';b.crt", KeyPath: "/etc/ssl/a.key"},
			{HTTPSEnabled: true, HTTPSPort: 443, CertPath: "/etc/ssl/a\n.crt", KeyPath: "/etc/ssl/a.key"},
			{HTTPSEnabled: true, HTTPSPort: 443, CertPath: "/etc/ssl/a.crt", KeyPath: "/etc/ssl/a{}.key"},
		}
		for i, tc := range badCases {
			if _, err := RenderManagedNginxUCI(tc, sampleNginxUCI); err == nil {
				t.Fatalf("case %d: expected error for %+v", i, tc)
			}
		}
	})
}

func TestApplyValidationAndFailurePaths(t *testing.T) {
	t.Run("zero writes on nginx read failure", func(t *testing.T) {
		env := newTestEnv(t, "")
		d := env.deps()
		watchdogCalled := false
		d.StartWatchdog = func(string, int64) error { watchdogCalled = true; return nil }

		_, err := Apply(ApplyRequest{
			BaseVersion: "abc",
			Target:      config.LuciEntryConfig{HTTPEnabled: true, HTTPPort: 80},
		}, d)
		assertEntryErrorCode(t, err, "NGINX_READ_FAILED")
		if watchdogCalled {
			t.Fatalf("watchdog should not be called on read failure")
		}
		if _, err := os.Stat(env.pendingPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending file must not exist")
		}
		if _, err := os.Stat(env.locationsPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("locations file must not exist")
		}
	})

	t.Run("stale or empty base version", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		d := env.deps()
		_, err := Apply(ApplyRequest{
			BaseVersion: "",
			Target:      config.LuciEntryConfig{HTTPEnabled: true, HTTPPort: 8080},
		}, d)
		assertEntryErrorCode(t, err, "STALE_CONFIG")

		_, err = Apply(ApplyRequest{
			BaseVersion: "0000",
			Target:      config.LuciEntryConfig{HTTPEnabled: true, HTTPPort: 8080},
		}, d)
		assertEntryErrorCode(t, err, "STALE_CONFIG")
	})

	t.Run("port conflicts against configured and applied ports", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)

		d := env.deps()
		d.ConfiguredPorts = []int{8088}
		_, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{ListenIP: "198.51.100.1", HTTPEnabled: true, HTTPPort: 8088},
		}, d)
		assertEntryErrorCode(t, err, "PORT_CONFLICT")

		d.ConfiguredPorts = nil
		d.AppliedPorts = []int{8443}
		_, err = Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target: config.LuciEntryConfig{
				ListenIP:     "198.51.100.1",
				HTTPSEnabled: true,
				HTTPSPort:    8443,
				CertPath:     "/etc/ssl/acme/example.test.fullchain.crt",
				KeyPath:      "/etc/ssl/acme/example.test.key",
			},
		}, d)
		assertEntryErrorCode(t, err, "PORT_CONFLICT")
	})

	t.Run("watchdog start failure aborts before nginx write", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()
		d.StartWatchdog = func(string, int64) error { return errors.New("boom") }

		_, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		assertEntryErrorCode(t, err, "WATCHDOG_START_FAILED")
		if _, err := os.Stat(env.pendingPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending file should be cleaned up on watchdog failure")
		}
		if _, err := os.Stat(env.locationsPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("locations file must not be written on watchdog failure")
		}
		after, _ := os.ReadFile(env.nginxPath)
		if string(after) != sampleHTTPOnlyUCI {
			t.Fatalf("nginx UCI must remain unchanged on watchdog failure")
		}
	})

	t.Run("pending transaction blocks duplicate apply", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()
		res, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if res.State != StatePending || len(res.TxID) != 32 {
			t.Fatalf("unexpected ApplyResult: %+v", res)
		}
		locBytes, err := os.ReadFile(env.locationsPath)
		if err != nil {
			t.Fatalf("read locations file: %v", err)
		}
		if !strings.Contains(string(locBytes), `uwsgi_param GUARDLAB_ENTRY_TX "`+res.TxID+`";`) ||
			!strings.Contains(string(locBytes), "uwsgi_pass unix:////var/run/luci-webui.socket;") {
			t.Fatalf("unexpected locations content:\n%s", string(locBytes))
		}
		snap2 := mustSnapshot(t, env.nginxPath)
		_, err = Apply(ApplyRequest{
			BaseVersion: snap2.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8081, LanOnly: true},
		}, d)
		assertEntryErrorCode(t, err, "ENTRY_PENDING")
	})
}

func TestMintProofAndConfirm(t *testing.T) {
	t.Run("redirect enforces HTTPS and rejects HTTP", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()
		target := config.LuciEntryConfig{
			ListenIP:      "198.51.100.1",
			HTTPEnabled:   true,
			HTTPPort:      8080,
			HTTPSEnabled:  true,
			HTTPSPort:     8443,
			CertPath:      "/etc/ssl/acme/example.test.fullchain.crt",
			KeyPath:       "/etc/ssl/acme/example.test.key",
			RedirectHTTPS: true,
			LanOnly:       true,
		}
		res, err := Apply(ApplyRequest{BaseVersion: snap.Version, Target: target}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}

		// HTTP rejected when RedirectHTTPS is true.
		_, err = MintProof(ProofContext{
			TxID: res.TxID, SessionID: "sess1", GuardlabEntryTx: res.TxID,
			Scheme: "http", HTTPS: "off", ServerPort: 8080, ServerAddr: "198.51.100.1", RemoteAddr: "10.0.0.2",
		}, d)
		assertEntryErrorCode(t, err, "LISTENER_MISMATCH")

		// Wrong ServerPort rejected.
		_, err = MintProof(ProofContext{
			TxID: res.TxID, SessionID: "sess1", GuardlabEntryTx: res.TxID,
			Scheme: "https", HTTPS: "on", ServerPort: 443, ServerAddr: "198.51.100.1", RemoteAddr: "10.0.0.2",
		}, d)
		assertEntryErrorCode(t, err, "LISTENER_MISMATCH")

		// Wrong ServerAddr rejected.
		_, err = MintProof(ProofContext{
			TxID: res.TxID, SessionID: "sess1", GuardlabEntryTx: res.TxID,
			Scheme: "https", HTTPS: "on", ServerPort: 8443, ServerAddr: "198.51.100.2", RemoteAddr: "10.0.0.2",
		}, d)
		assertEntryErrorCode(t, err, "SERVER_ADDR_MISMATCH")

		// Public RemoteAddr rejected under LanOnly.
		_, err = MintProof(ProofContext{
			TxID: res.TxID, SessionID: "sess1", GuardlabEntryTx: res.TxID,
			Scheme: "https", HTTPS: "on", ServerPort: 8443, ServerAddr: "198.51.100.1", RemoteAddr: "203.0.113.9",
		}, d)
		assertEntryErrorCode(t, err, "LAN_ONLY_VIOLATION")

		// Valid context succeeds (also verifying RFC4193 ULA).
		pr, err := MintProof(ProofContext{
			TxID: res.TxID, SessionID: "sess1", GuardlabEntryTx: res.TxID,
			Scheme: "https", HTTPS: "on", ServerPort: 8443, ServerAddr: "198.51.100.1", RemoteAddr: "fd00::10",
		}, d)
		if err != nil {
			t.Fatalf("MintProof: %v", err)
		}
		if !pr.OK || len(pr.Proof) != 64 {
			t.Fatalf("unexpected ProofResult: %+v", pr)
		}

		// Wrong session rejected; proof stays unused.
		_, err = Confirm(res.TxID, pr.Proof, "wrong-sess", d)
		assertEntryErrorCode(t, err, "INVALID_PROOF")

		// Correct confirmation succeeds and cleans up proof + locations.
		out, err := Confirm(res.TxID, pr.Proof, "sess1", d)
		if err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		if out.State != StateConfirmed || out.TxID != res.TxID {
			t.Fatalf("unexpected outcome: %+v", out)
		}
		for _, p := range []string{env.proofPath, env.locationsPath, env.pendingPath} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s to be deleted after confirm", p)
			}
		}

		// Idempotent replay returns same terminal outcome with no side effects.
		reloaded := 0
		d.RunReload = func() error { reloaded++; return nil }
		out2, err := Confirm(res.TxID, pr.Proof, "sess1", d)
		if err != nil {
			t.Fatalf("Confirm replay: %v", err)
		}
		if out2 != out || reloaded != 0 {
			t.Fatalf("replay not idempotent: out2=%+v reloaded=%d", out2, reloaded)
		}

		// Confirmed tx must NEVER roll back.
		rbOut, err := Rollback(res.TxID, "timeout", d)
		if err != nil {
			t.Fatalf("Rollback after confirm: %v", err)
		}
		if rbOut.State != StateConfirmed || reloaded != 0 {
			t.Fatalf("confirmed tx rolled back: %+v reloaded=%d", rbOut, reloaded)
		}
	})

	t.Run("lan_only-only change requires matching GuardlabEntryTx and HTTP context", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()
		target := snap.Entry
		target.LanOnly = false

		res, err := Apply(ApplyRequest{BaseVersion: snap.Version, Target: target}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Missing GuardlabEntryTx rejected.
		_, err = MintProof(ProofContext{
			TxID: res.TxID, SessionID: "s1", GuardlabEntryTx: "",
			Scheme: "http", ServerPort: 80, ServerAddr: "198.51.100.1", RemoteAddr: "203.0.113.5",
		}, d)
		assertEntryErrorCode(t, err, "UNTRUSTED_PROOF_CONTEXT")

		// Wrong GuardlabEntryTx rejected.
		_, err = MintProof(ProofContext{
			TxID: res.TxID, SessionID: "s1", GuardlabEntryTx: "deadbeef",
			Scheme: "http", ServerPort: 80, ServerAddr: "198.51.100.1", RemoteAddr: "203.0.113.5",
		}, d)
		assertEntryErrorCode(t, err, "UNTRUSTED_PROOF_CONTEXT")

		// Valid proof context over HTTP succeeds (public IP allowed since LanOnly=false).
		pr, err := MintProof(ProofContext{
			TxID: res.TxID, SessionID: "s1", GuardlabEntryTx: res.TxID,
			Scheme: "http", ServerPort: 80, ServerAddr: "198.51.100.1", RemoteAddr: "203.0.113.5",
		}, d)
		if err != nil {
			t.Fatalf("MintProof: %v", err)
		}
		if _, err := Confirm(res.TxID, pr.Proof, "s1", d); err != nil {
			t.Fatalf("Confirm: %v", err)
		}
	})
}

func TestRollbackAndRecoverOnBoot(t *testing.T) {
	t.Run("preserves concurrent unmanaged section on rollback", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()
		res, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}

		// Simulate concurrent addition of an unmanaged section while tx is pending.
		curBytes, _ := os.ReadFile(env.nginxPath)
		concurrent := "\nconfig server 'concurrent_site'\n\tlist listen '10443 ssl'\n\toption server_name 'new.example.test'\n"
		if err := os.WriteFile(env.nginxPath, append(curBytes, []byte(concurrent)...), 0o600); err != nil {
			t.Fatalf("append concurrent section: %v", err)
		}

		out, err := Rollback(res.TxID, "timeout", d)
		if err != nil {
			t.Fatalf("Rollback: %v", err)
		}
		if out.State != StateRolledBack || out.Reason != "timeout" {
			t.Fatalf("unexpected rollback outcome: %+v", out)
		}
		after := mustSnapshot(t, env.nginxPath)
		if after.Entry != snap.Entry {
			t.Fatalf("restored entry mismatch:\ngot  %+v\nwant %+v", after.Entry, snap.Entry)
		}
		if !strings.Contains(after.Raw, "config server 'concurrent_site'") {
			t.Fatalf("concurrent unmanaged section was lost during rollback:\n%s", after.Raw)
		}
	})

	t.Run("cancel rollback and recover on boot", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()
		res, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		out, err := Rollback(res.TxID, "cancel", d)
		if err != nil {
			t.Fatalf("Rollback cancel: %v", err)
		}
		if out.State != StateRolledBack || out.Reason != "cancel" {
			t.Fatalf("unexpected outcome: %+v", out)
		}

		// Nothing pending -> empty outcome, nil error.
		bootOut, err := RecoverOnBoot(d)
		if err != nil || bootOut.State != "" {
			t.Fatalf("expected empty recovery outcome, got %+v err=%v", bootOut, err)
		}
	})

	t.Run("confirmed-then-crash completes cleanup without rolling back", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		d := env.deps()
		target := config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true}
		rendered, err := RenderManagedNginxUCI(target, sampleHTTPOnlyUCI)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		if err := os.WriteFile(env.nginxPath, []byte(rendered), 0o600); err != nil {
			t.Fatalf("write nginx: %v", err)
		}
		_ = os.WriteFile(env.proofPath, []byte(`{}`), 0o600)
		_ = os.WriteFile(env.locationsPath, []byte("# temp\n"), 0o644)

		pending := PendingTx{
			TxID:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			State:         StateConfirmed,
			Previous:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 80, LanOnly: true},
			Target:        target,
			TargetHash:    hashEntry(target),
			LocationsPath: env.locationsPath,
			NginxUCIPath:  env.nginxPath,
		}
		if err := writePending(env.pendingPath, pending); err != nil {
			t.Fatalf("write pending: %v", err)
		}

		out, err := RecoverOnBoot(d)
		if err != nil {
			t.Fatalf("RecoverOnBoot: %v", err)
		}
		if out.State != StateConfirmed {
			t.Fatalf("expected confirmed, got %+v", out)
		}
		if mustSnapshot(t, env.nginxPath).Entry.HTTPPort != 8080 {
			t.Fatalf("confirmed entry must not be rolled back")
		}
		for _, p := range []string{env.proofPath, env.locationsPath, env.pendingPath} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s cleaned up", p)
			}
		}
	})

	t.Run("rollback failure retains pending recovery file and allows retry", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()
		res, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}

		d.RunReload = func() error { return errors.New("reload failed") }
		_, err = Rollback(res.TxID, "timeout", d)
		assertEntryErrorCode(t, err, "ROLLBACK_FAILED")

		rawPending, err := os.ReadFile(env.pendingPath)
		if err != nil {
			t.Fatalf("pending file must be retained on ROLLBACK_FAILED: %v", err)
		}
		var p PendingTx
		if err := json.Unmarshal(rawPending, &p); err != nil {
			t.Fatalf("unmarshal pending: %v", err)
		}
		if p.State != StateRollbackFailed {
			t.Fatalf("pending state = %q, want %q", p.State, StateRollbackFailed)
		}

		// Recovery retry succeeds once reload works again.
		d.RunReload = func() error { return nil }
		out, err := RecoverOnBoot(d)
		if err != nil || out.State != StateRolledBack {
			t.Fatalf("RecoverOnBoot retry failed: out=%+v err=%v", out, err)
		}
		if _, err := os.Stat(env.pendingPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending file should be deleted after successful recovery")
		}
	})

	t.Run("race between Confirm and Rollback has single winner", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()
		res, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		pr, err := MintProof(ProofContext{
			TxID: res.TxID, SessionID: "s-race", GuardlabEntryTx: res.TxID,
			Scheme: "http", ServerPort: 8080, ServerAddr: "198.51.100.1", RemoteAddr: "10.0.0.2",
		}, d)
		if err != nil {
			t.Fatalf("MintProof: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		var cOut, rOut TxOutcome
		var cErr, rErr error
		go func() {
			defer wg.Done()
			cOut, cErr = Confirm(res.TxID, pr.Proof, "s-race", d)
		}()
		go func() {
			defer wg.Done()
			rOut, rErr = Rollback(res.TxID, "timeout", d)
		}()
		wg.Wait()

		if cErr != nil || rErr != nil {
			t.Fatalf("unexpected race errors: confirm=%v rollback=%v", cErr, rErr)
		}
		if cOut.State != rOut.State {
			t.Fatalf("divergent terminal outcomes: confirm=%+v rollback=%+v", cOut, rOut)
		}
		if cOut.State != StateConfirmed && cOut.State != StateRolledBack {
			t.Fatalf("unexpected winner state: %q", cOut.State)
		}
	})
}

func TestParseProcNetTCPAndVerifyListeners(t *testing.T) {
	tcp4Sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0
   1: 016433C6:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0 100 0 0 10 0
   2: 016433C6:20FC 097100CB:C123 01 00000000:00000000 00:00000000 00000000     0        0 1003 1 0 100 0 0 10 0
`
	tcp6Sample := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0 100 0 0 10 0
   1: B80D0120000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0 100 0 0 10 0
   2: 00000000000000000000000001000000:2328 00000000000000000000000000000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 2003 1 0 100 0 0 10 0
`

	l4 := ParseProcNetTCP(strings.NewReader(tcp4Sample), false)
	if len(l4) != 2 {
		t.Fatalf("expected 2 IPv4 LISTEN sockets, got %d: %+v", len(l4), l4)
	}
	if l4[0].Addr != netip.MustParseAddr("0.0.0.0") || l4[0].Port != 80 || l4[0].IsV6 {
		t.Fatalf("unexpected l4[0]: %+v", l4[0])
	}
	if l4[1].Addr != netip.MustParseAddr("198.51.100.1") || l4[1].Port != 8443 {
		t.Fatalf("unexpected l4[1]: %+v", l4[1])
	}

	l6 := ParseProcNetTCP(strings.NewReader(tcp6Sample), true)
	if len(l6) != 2 {
		t.Fatalf("expected 2 IPv6 LISTEN sockets, got %d: %+v", len(l6), l6)
	}
	if l6[0].Addr != netip.MustParseAddr("::") || l6[0].Port != 80 || !l6[0].IsV6 {
		t.Fatalf("unexpected l6[0]: %+v", l6[0])
	}
	if l6[1].Addr != netip.MustParseAddr("2001:db8::1") || l6[1].Port != 443 {
		t.Fatalf("unexpected l6[1]: %+v", l6[1])
	}

	dir := t.TempDir()
	p4 := filepath.Join(dir, "tcp")
	p6 := filepath.Join(dir, "tcp6")
	_ = os.WriteFile(p4, []byte(tcp4Sample), 0o600)
	_ = os.WriteFile(p6, []byte(tcp6Sample), 0o600)

	if err := VerifyProcListeners(config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 80}, p4, p6); err != nil {
		t.Fatalf("VerifyProcListeners wildcard dual-stack: %v", err)
	}
	if err := VerifyProcListeners(config.LuciEntryConfig{ListenIP: "198.51.100.1", HTTPSEnabled: true, HTTPSPort: 8443}, p4, p6); err != nil {
		t.Fatalf("VerifyProcListeners specific IPv4: %v", err)
	}
	if err := VerifyProcListeners(config.LuciEntryConfig{ListenIP: "2001:db8::1", HTTPSEnabled: true, HTTPSPort: 443}, p4, p6); err != nil {
		t.Fatalf("VerifyProcListeners specific IPv6: %v", err)
	}
	if err := VerifyProcListeners(config.LuciEntryConfig{ListenIP: "198.51.100.1", HTTPEnabled: true, HTTPPort: 8444}, p4, p6); err == nil {
		t.Fatalf("expected error for ESTABLISHED-only port")
	}
}

func TestDefaultValidateCertRejectsExpired(t *testing.T) {
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    now.Add(-48 * time.Hour),
		NotAfter:     now.Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath := filepath.Join(dir, "expired.crt")
	keyPath := filepath.Join(dir, "expired.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	assertEntryErrorCode(t, defaultValidateCert(certPath, keyPath), "CERT_EXPIRED")
}

func TestConfirmWithProof(t *testing.T) {
	t.Run("valid single-use proof confirms, replays idempotently, deletes ProofPath, and fails on new tx", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()

		res, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}

		pr, err := MintProof(ProofContext{
			TxID:            res.TxID,
			SessionID:       "sess-ucode-1",
			GuardlabEntryTx: res.TxID,
			Scheme:          "http",
			ServerPort:      8080,
			ServerAddr:      "198.51.100.1",
			RemoteAddr:      "10.0.0.2",
		}, d)
		if err != nil {
			t.Fatalf("MintProof: %v", err)
		}

		out, err := ConfirmWithProof(res.TxID, pr.Proof, d)
		if err != nil {
			t.Fatalf("ConfirmWithProof: %v", err)
		}
		if out.State != StateConfirmed || out.Reason != "confirmed" || out.TxID != res.TxID {
			t.Fatalf("unexpected outcome: %+v", out)
		}
		for _, p := range []string{env.proofPath, env.locationsPath, env.pendingPath} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s to be deleted after ConfirmWithProof", p)
			}
		}

		reloaded := 0
		d.RunReload = func() error { reloaded++; return nil }
		out2, err := ConfirmWithProof(res.TxID, pr.Proof, d)
		if err != nil {
			t.Fatalf("ConfirmWithProof replay: %v", err)
		}
		if out2 != out || reloaded != 0 {
			t.Fatalf("replay not idempotent: out2=%+v reloaded=%d", out2, reloaded)
		}

		// Start a different pending transaction and verify old proof cannot confirm it.
		snap2 := mustSnapshot(t, env.nginxPath)
		res2, err := Apply(ApplyRequest{
			BaseVersion: snap2.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8081, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("second Apply: %v", err)
		}
		_, err = ConfirmWithProof(res2.TxID, pr.Proof, d)
		assertEntryErrorCode(t, err, "INVALID_PROOF")

		pending, exists, err := readPending(env.pendingPath)
		if err != nil || !exists || pending.State != StatePending {
			t.Fatalf("expected second tx to remain pending, exists=%v state=%q err=%v", exists, pending.State, err)
		}
	})

	t.Run("rejects empty session_id in proof file", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()

		res, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}

		proofHex := strings.Repeat("a", 64)
		for _, badSession := range []string{"", "   "} {
			rec := ProofRecord{
				TxID:       res.TxID,
				Proof:      proofHex,
				SessionID:  badSession,
				TargetHash: res.TargetHash,
				ExpiresAt:  res.DeadlineUnix,
			}
			b, err := json.Marshal(rec)
			if err != nil {
				t.Fatalf("marshal proof: %v", err)
			}
			if err := os.WriteFile(env.proofPath, b, 0o600); err != nil {
				t.Fatalf("write proof: %v", err)
			}

			_, err = ConfirmWithProof(res.TxID, proofHex, d)
			assertEntryErrorCode(t, err, "INVALID_PROOF")
		}

		pending, exists, err := readPending(env.pendingPath)
		if err != nil || !exists || pending.State != StatePending {
			t.Fatalf("expected tx to remain pending, exists=%v state=%q err=%v", exists, pending.State, err)
		}
		if _, err := os.Stat(env.resultPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no terminal result file after rejected confirm")
		}
	})

	t.Run("rejects wrong proof, mismatched txID, mismatched TargetHash, and expired proof without confirming", func(t *testing.T) {
		env := newTestEnv(t, sampleHTTPOnlyUCI)
		snap := mustSnapshot(t, env.nginxPath)
		d := env.deps()

		res, err := Apply(ApplyRequest{
			BaseVersion: snap.Version,
			Target:      config.LuciEntryConfig{IPv6: true, HTTPEnabled: true, HTTPPort: 8080, LanOnly: true},
		}, d)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}

		pr, err := MintProof(ProofContext{
			TxID:            res.TxID,
			SessionID:       "sess-ucode-2",
			GuardlabEntryTx: res.TxID,
			Scheme:          "http",
			ServerPort:      8080,
			ServerAddr:      "198.51.100.1",
			RemoteAddr:      "10.0.0.2",
		}, d)
		if err != nil {
			t.Fatalf("MintProof: %v", err)
		}

		origRec, err := readProof(env.proofPath)
		if err != nil {
			t.Fatalf("readProof: %v", err)
		}
		writeRec := func(rec ProofRecord) {
			t.Helper()
			b, err := json.Marshal(rec)
			if err != nil {
				t.Fatalf("marshal proof: %v", err)
			}
			if err := os.WriteFile(env.proofPath, b, 0o600); err != nil {
				t.Fatalf("write proof: %v", err)
			}
		}

		// Wrong proof (both valid-length 64-hex and non-64-hex).
		wrongProof := strings.Repeat("0", 64)
		if wrongProof == pr.Proof {
			wrongProof = strings.Repeat("1", 64)
		}
		_, err = ConfirmWithProof(res.TxID, wrongProof, d)
		assertEntryErrorCode(t, err, "INVALID_PROOF")

		_, err = ConfirmWithProof(res.TxID, "not-64-hex", d)
		assertEntryErrorCode(t, err, "INVALID_PROOF")

		// Mismatched txID against pending tx.
		_, err = ConfirmWithProof("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", pr.Proof, d)
		assertEntryErrorCode(t, err, "TX_MISMATCH")

		// Mismatched txID inside ProofRecord.
		badTxRec := origRec
		badTxRec.TxID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		writeRec(badTxRec)
		_, err = ConfirmWithProof(res.TxID, pr.Proof, d)
		assertEntryErrorCode(t, err, "INVALID_PROOF")

		// Mismatched TargetHash inside ProofRecord.
		badTargetRec := origRec
		badTargetRec.TargetHash = strings.Repeat("f", 64)
		writeRec(badTargetRec)
		_, err = ConfirmWithProof(res.TxID, pr.Proof, d)
		assertEntryErrorCode(t, err, "INVALID_PROOF")

		// Expired proof inside ProofRecord (even while pending deadline has not elapsed).
		expiredRec := origRec
		expiredRec.ExpiresAt = env.now.Add(-1 * time.Second).Unix()
		writeRec(expiredRec)
		_, err = ConfirmWithProof(res.TxID, pr.Proof, d)
		assertEntryErrorCode(t, err, "INVALID_PROOF")

		// Verify transaction is still pending and unconfirmed.
		pending, exists, err := readPending(env.pendingPath)
		if err != nil || !exists || pending.State != StatePending {
			t.Fatalf("expected tx to remain pending, exists=%v state=%q err=%v", exists, pending.State, err)
		}
		if _, err := os.Stat(env.resultPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no terminal result file after rejected confirms")
		}

		// Restoring valid proof confirms cleanly.
		writeRec(origRec)
		out, err := ConfirmWithProof(res.TxID, pr.Proof, d)
		if err != nil || out.State != StateConfirmed {
			t.Fatalf("expected clean confirm after restoring valid proof, out=%+v err=%v", out, err)
		}
	})
}

func TestDefaultValidateCertRejectsNotYetValid(t *testing.T) {
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "future.example.test"},
		DNSNames:     []string{"future.example.test"},
		NotBefore:    now.Add(48 * time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath := filepath.Join(dir, "future.crt")
	keyPath := filepath.Join(dir, "future.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	err = defaultValidateCert(certPath, keyPath)
	var entryErr *EntryError
	if !errors.As(err, &entryErr) {
		t.Fatalf("expected *EntryError, got %v", err)
	}
	if entryErr.Code != "CERT_NOT_YET_VALID" {
		t.Fatalf("Code = %q, want CERT_NOT_YET_VALID", entryErr.Code)
	}
}
