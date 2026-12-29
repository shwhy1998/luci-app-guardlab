//go:build windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func setupWatchSignals() (stopCh <-chan os.Signal, reloadCh <-chan os.Signal, cleanup func()) {
	stop := make(chan os.Signal, 2)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	return stop, nil, func() {
		signal.Stop(stop)
	}
}
