//go:build !windows

package watch

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"guardlab/internal/config"
)

func TestRunOnSocketsReady(t *testing.T) {
	for _, outcome := range []string{"success", "failure", "cancel"} {
		t.Run(outcome, func(t *testing.T) {
			dir := t.TempDir()
			dgram, ipc := filepath.Join(dir, "n"), filepath.Join(dir, "w")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			entered, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			cfg := config.Default()
			eng := NewEngine(cfg, Options{
				NginxSockPath: dgram, WatchSockPath: ipc,
				OnSocketsReady: func(ctx context.Context) error {
					if calls.Add(1) != 1 {
						return nil
					}
					close(entered)
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-release:
						if outcome == "failure" {
							return errors.New("private command output")
						}
						return nil
					}
				},
			})
			done := make(chan error, 1)
			go func() { done <- eng.Run(ctx) }()
			defer func() {
				cancel()
				select {
				case err := <-done:
					if err != nil || eng.Stats().Running {
						t.Errorf("unclean shutdown: %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("Run did not stop on cancellation")
				}
				for _, p := range []string{dgram, ipc} {
					if _, err := os.Stat(p); !os.IsNotExist(err) {
						t.Errorf("socket %s not cleaned up: %v", p, err)
					}
				}
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("startup hook did not run")
			}
			for _, p := range []string{dgram, ipc} {
				info, err := os.Stat(p)
				if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
					t.Fatalf("socket %s not ready at hook: %v, %v", p, info, err)
				}
			}
			if outcome == "cancel" {
				return // Cancel while the hook is still waiting.
			}
			sender, err := net.Dial("unixgram", dgram)
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			if _, err := sender.Write([]byte(`{"ip":"198.51.100.42"}`)); err != nil {
				t.Fatal(err)
			}
			for eng.Stats().Received == 0 && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			if st := eng.Stats(); st.Received != 1 || st.Running {
				t.Fatalf("expected datagrams before readiness, got %+v", st)
			}
			client, err := net.Dial("unix", ipc)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err := client.Write([]byte(`{"op":"stats"}` + "\n")); err != nil {
				t.Fatal(err)
			}
			client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if n, err := client.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("IPC answered during hook: n=%d err=%v", n, err)
			}
			close(release)
			client.SetDeadline(time.Now().Add(2 * time.Second))
			reader := json.NewDecoder(client)
			for _, op := range []string{"stats", "reload"} {
				if op == "reload" {
					eng.ReloadSnapshot(cfg, nil, true, true)
					if _, err := client.Write([]byte(`{"op":"reload"}` + "\n")); err != nil {
						t.Fatal(err)
					}
				}
				var reply struct {
					OK    bool
					Stats Stats
				}
				if err := reader.Decode(&reply); err != nil || !reply.OK || !reply.Stats.Running || calls.Load() != 1 {
					t.Fatalf("%s after hook: %+v err=%v calls=%d", op, reply, err, calls.Load())
				}
			}
		})
	}
}

func TestRunUnixSockets(t *testing.T) {
	dir, err := os.MkdirTemp("", "gl-watch-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	nginxSock := filepath.Join(dir, "nginx.sock")
	watchSock := filepath.Join(dir, "watch.sock")

	// Create stale files to verify Run removes them before binding.
	for _, p := range []string{nginxSock, watchSock} {
		if err := os.WriteFile(p, []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Default()
	cfg.Linkage.Mode = "active"
	cfg.Linkage.ProbeThreshold = 1
	cfg.Sites = []config.SiteConfig{
		{
			ID:          "app",
			Enabled:     true,
			AccessScope: "public",
			LinkageMode: "inherit",
			ProbeBlock:  true,
		},
	}

	bannedCh := make(chan string, 1)
	eng := NewEngine(cfg, Options{
		NginxSockPath: nginxSock,
		WatchSockPath: watchSock,
		LoadState: func() (bool, []netip.Addr, bool) {
			return true, []netip.Addr{netip.MustParseAddr("198.51.100.1")}, true
		},
		BanFunc: func(ip string, timeoutSec int) error {
			bannedCh <- ip
			return nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- eng.Run(ctx)
	}()

	// Wait for Run to finish bind, chmod 0600, and mark Running=true.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if eng.Stats().Running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !eng.Stats().Running {
		t.Fatal("timed out waiting for watch engine to start")
	}

	for _, p := range []string{nginxSock, watchSock} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("socket %s missing: %v", p, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("expected %s perm 0600, got %04o", p, mode)
		}
	}

	// Send V2 syslog datagram to nginx.sock.
	dgramConn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: nginxSock, Net: "unixgram"})
	if err != nil {
		t.Fatalf("dial unixgram failed: %v", err)
	}
	defer dgramConn.Close()
	msg := `<134>Dec 30 01:00:00 guardlab_sec: {"ip":"198.51.100.70","site":"app","host":"app.example.test","port":"8443","status":403,"method":"GET","uri_cat":"probe:env","probe":1,"limit":"PASSED"}`
	if _, err := dgramConn.Write([]byte(msg)); err != nil {
		t.Fatalf("write unixgram failed: %v", err)
	}

	select {
	case ip := <-bannedCh:
		if ip != "198.51.100.70" {
			t.Fatalf("unexpected banned ip %q", ip)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for BanFunc from unixgram datagram")
	}

	// Query watch.sock for stats, polling briefly until Triggered==1 is committed.
	ipcConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: watchSock, Net: "unix"})
	if err != nil {
		t.Fatalf("dial unix stream failed: %v", err)
	}
	defer ipcConn.Close()
	reader := bufio.NewReader(ipcConn)
	var resp struct {
		OK    bool  `json:"ok"`
		Stats Stats `json:"stats"`
	}
	pollDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(pollDeadline) {
		if _, err := ipcConn.Write([]byte(`{"op":"stats"}` + "\n")); err != nil {
			t.Fatalf("write ipc failed: %v", err)
		}
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read ipc failed: %v", err)
		}
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("unmarshal ipc response failed: %v", err)
		}
		if resp.OK && resp.Stats.Running && resp.Stats.Triggered == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !resp.OK || !resp.Stats.Running || resp.Stats.Triggered != 1 || resp.Stats.EffectiveMode != "active" || !resp.Stats.WanVerified {
		t.Fatalf("unexpected ipc stats response: %+v", resp)
	}

	// Reload snapshot to monitor mode (degraded wan_unverified) and verify IPC reflects it.
	eng.ReloadSnapshot(cfg, nil, false, true)
	if _, err := ipcConn.Write([]byte(`{"op":"stats"}` + "\n")); err != nil {
		t.Fatalf("write ipc reload stats failed: %v", err)
	}
	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read ipc reload stats failed: %v", err)
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("unmarshal ipc reload stats failed: %v", err)
	}
	if resp.Stats.EffectiveMode != "monitor" || resp.Stats.DegradedReason != "wan_unverified" {
		t.Fatalf("expected degraded stats after ReloadSnapshot, got %+v", resp.Stats)
	}

	// Cancel while ipcConn is still open to verify Run closes active IPC connections immediately.
	shutdownStart := time.Now()
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
		if elapsed := time.Since(shutdownStart); elapsed > 2*time.Second {
			t.Fatalf("Run shutdown stalled on open IPC connection: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Run to shut down with open IPC connection")
	}

	// Verify sockets are cleaned up on exit.
	for _, p := range []string{nginxSock, watchSock} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected socket %s to be removed on exit, err=%v", p, err)
		}
	}
}
