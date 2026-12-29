//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func setupWatchSignals() (stopCh <-chan os.Signal, reloadCh <-chan os.Signal, cleanup func()) {
	stop := make(chan os.Signal, 2)
	reload := make(chan os.Signal, 2)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	signal.Notify(reload, syscall.SIGHUP)
	return stop, reload, func() {
		signal.Stop(stop)
		signal.Stop(reload)
	}
}
