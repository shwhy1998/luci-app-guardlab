package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"guardlab/internal/nginxgen"
)

// A custom GuardLab environment must never reload the host's Nginx.
func refreshWatchNginx(ctx context.Context) error {
	if runDir != "/var/run/guardlab" || dataDir != "/etc/guardlab" ||
		nginxConfDir != "/etc/nginx/conf.d" || nginxUCIPath != "/etc/config/nginx" ||
		uciPath != "/etc/config/guardlab" || certDir != "/etc/ssl/acme" || cronPath != "/etc/crontabs/root" {
		return nil
	}
	return refreshWatchNginxInstance(ctx, "/usr/sbin/nginx", "/etc/nginx/uci.conf", "/var/run/nginx.pid")
}

func watchNginxLogEnabled() bool {
	sock, err := os.Lstat(nginxSockPath())
	if err != nil || sock.Mode()&os.ModeSocket == 0 {
		return false
	}
	path := filepath.Join(nginxConfDir, nginxgen.ManagedConfName)
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}
	raw, err := os.ReadFile(path)
	header, body, ok := strings.Cut(string(raw), "\n")
	if err != nil || !ok || header != nginxgen.ManagedHeader {
		return false
	}
	want := "access_log syslog:server=unix:" + nginxSockPath() + ",tag=guardlab_sec,nohostname guardlab_sec if=$gl_sec_log;"
	for line := range strings.SplitSeq(body, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func watchNginxMaster(binary, conf, pidFile string) int {
	raw, err := os.ReadFile(pidFile)
	pid, parseErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || parseErr != nil || pid <= 1 {
		return 0
	}
	proc := "/proc/" + strconv.Itoa(pid)
	exe, err := os.Readlink(proc + "/exe")
	if err != nil || exe != binary {
		return 0
	}
	cmd, err := os.ReadFile(proc + "/cmdline")
	if err != nil || strings.TrimRight(string(cmd), "\x00") != "nginx: master process "+binary+" -c "+conf+" -g daemon off;" {
		return 0
	}
	return pid
}

// Only count active workers parented by our master. OpenWrt need not expose
// /proc/PID/task/PID/children, and other Nginx instances can run concurrently.
func watchNginxWorkers(master int) []string {
	var workers []string
	entries, _ := os.ReadDir("/proc")
	parent := "\nPPid:\t" + strconv.Itoa(master) + "\n"
	for _, ent := range entries {
		if _, err := strconv.Atoi(ent.Name()); err != nil {
			continue
		}
		proc := "/proc/" + ent.Name()
		cmd, err := os.ReadFile(proc + "/cmdline")
		if err != nil || strings.TrimRight(string(cmd), "\x00") != "nginx: worker process" {
			continue
		}
		status, err := os.ReadFile(proc + "/status")
		if err == nil && strings.Contains(string(status), parent) {
			workers = append(workers, ent.Name())
		}
	}
	return workers
}

func lockWatchNginx(ctx context.Context) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(runDir, nginxLockName), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0644)
	if err != nil {
		return nil, errors.New("cannot open nginx lock")
	}
	for {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return f, nil
		}
		if err != syscall.EWOULDBLOCK {
			f.Close()
			return nil, errors.New("cannot acquire nginx lock")
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Three timestamps in tmpfs bound reloads across procd respawns. Caller holds nginx.lock.
func reserveWatchNginxRefresh() error {
	for i := range 3 {
		path := filepath.Join(runDir, "watch-nginx.refresh."+strconv.Itoa(i))
		if info, err := os.Lstat(path); err == nil {
			if age := time.Since(info.ModTime()); age >= 0 && age < 30*time.Second {
				continue
			}
			if !info.Mode().IsRegular() || os.Remove(path) != nil {
				return errors.New("cannot expire nginx refresh marker")
			}
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return errors.New("cannot record nginx refresh")
		}
		f.Close()
		return nil
	}
	return errors.New("nginx refresh rate limited")
}

// A connected syslog datagram socket still targets the old watch after its
// pathname is rebound. A graceful worker change gives each log a fresh peer.
func refreshWatchNginxInstance(ctx context.Context, binary, conf, pidFile string) error {
	ctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()
	pid := watchNginxMaster(binary, conf, pidFile)
	if pid == 0 || !watchNginxLogEnabled() {
		return nil
	}
	master, err := os.FindProcess(pid)
	if err != nil {
		return errors.New("nginx master unavailable")
	}
	defer master.Release()
	lock, err := lockWatchNginx(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := os.Lstat(entryPendingPath()); !errors.Is(err, os.ErrNotExist) {
		return errors.New("nginx refresh blocked by entry transaction")
	}
	if !watchNginxLogEnabled() || watchNginxMaster(binary, conf, pidFile) != pid {
		return nil
	}

	if err := reserveWatchNginxRefresh(); err != nil {
		return err
	}
	if err := exec.CommandContext(ctx, binary, "-t", "-c", conf, "-g", "daemon off;").Run(); err != nil {
		return errors.New("nginx configuration test failed")
	}
	before := watchNginxWorkers(pid)
	if len(before) == 0 || watchNginxMaster(binary, conf, pidFile) != pid {
		return errors.New("nginx instance unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := master.Signal(syscall.SIGHUP); err != nil {
		return errors.New("cannot signal nginx master")
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			// New workers may start before the old generation stops accepting.
			// Draining workers have a different process title and may live on.
			after := watchNginxWorkers(pid)
			if workerGenerationReplaced(before, after) && watchNginxMaster(binary, conf, pidFile) == pid {
				return nil
			}
		}
	}
}

func workerGenerationReplaced(before, after []string) bool {
	return len(after) > 0 && !slices.ContainsFunc(after, func(pid string) bool {
		return slices.Contains(before, pid)
	})
}
