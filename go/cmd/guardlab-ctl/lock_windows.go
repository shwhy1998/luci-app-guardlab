//go:build windows

package main

func acquireLock(_ string) func() {
	return func() {}
}
