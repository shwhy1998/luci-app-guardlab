//go:build windows

package main

func acquireLock(dir string) func() {
	return acquireNamedLock(dir, "guardlab.lock")
}

func acquireNamedLock(_, _ string) func() {
	return func() {}
}
