//go:build !linux

package main

import "context"

func refreshWatchNginx(context.Context) error { return nil }
