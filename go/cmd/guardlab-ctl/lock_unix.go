//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

func acquireLock(dir string) func() {
	return acquireNamedLock(dir, "guardlab.lock")
}

func acquireNamedLock(dir, name string) func() {
	if name == "" {
		name = "guardlab.lock"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		printErr("create lock directory failed: " + err.Error())
		os.Exit(1)
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		printErr("open lock " + name + " failed: " + err.Error())
		os.Exit(1)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		printErr("acquire lock " + name + " failed: " + err.Error())
		os.Exit(1)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}
