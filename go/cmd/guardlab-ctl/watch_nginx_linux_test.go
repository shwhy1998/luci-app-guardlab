package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"guardlab/internal/nginxgen"
)

func TestWatchNginxWorkerGeneration(t *testing.T) {
	before := []string{"11", "12"}
	for _, after := range [][]string{nil, before, {"11"}, {"11", "13"}, {"13", "12"}} {
		if workerGenerationReplaced(before, after) {
			t.Fatalf("premature readiness with workers %v", after)
		}
	}
	if !workerGenerationReplaced(before, []string{"13", "14"}) {
		t.Fatal("new worker generation not detected")
	}
}

func TestWatchNginxManagedLog(t *testing.T) {
	oldRun, oldConf := runDir, nginxConfDir
	runDir, nginxConfDir = t.TempDir(), t.TempDir()
	defer func() { runDir, nginxConfDir = oldRun, oldConf }()
	conn, err := net.ListenPacket("unixgram", nginxSockPath())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	log := "access_log syslog:server=unix:" + nginxSockPath() + ",tag=guardlab_sec,nohostname guardlab_sec if=$gl_sec_log;"
	for _, tc := range []struct {
		title, line string
		want        bool
	}{
		{nginxgen.ManagedHeader, log, true},
		{"# unmanaged", log, false},
		{nginxgen.ManagedHeader, "# " + log, false},
		{nginxgen.ManagedHeader, "access_log off;", false},
		{nginxgen.ManagedHeader, strings.Replace(log, "nginx.sock", "nginx.sock.old", 1), false},
	} {
		if err := os.WriteFile(filepath.Join(nginxConfDir, nginxgen.ManagedConfName), []byte(tc.title+"\n    "+tc.line+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if watchNginxLogEnabled() != tc.want {
			t.Errorf("unexpected log detection: %+v", tc)
		}
	}
}

func TestWatchNginxRejectsUnrelatedProcess(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "nginx.pid")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if watchNginxMaster(binary, "/etc/nginx/uci.conf", pidFile) != 0 {
		t.Fatal("matching exe without matching process title must be rejected")
	}
}

func TestWatchNginxLockAndRateLimit(t *testing.T) {
	prev := runDir
	runDir = t.TempDir()
	defer func() { runDir = prev }()
	lock, err := lockWatchNginx(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := lockWatchNginx(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("contended lock: %v", err)
	}
	for range 3 {
		if err := reserveWatchNginxRefresh(); err != nil {
			t.Fatal(err)
		}
	}
	if reserveWatchNginxRefresh() == nil {
		t.Fatal("respawn loop not limited")
	}
	past := time.Now().Add(-time.Minute)
	if err := os.Chtimes(filepath.Join(runDir, "watch-nginx.refresh.1"), past, past); err != nil {
		t.Fatal(err)
	}
	if err := reserveWatchNginxRefresh(); err != nil {
		t.Fatal(err)
	}
}
