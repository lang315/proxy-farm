//go:build !pfarmtest

package main

import (
	"runtime"

	"github.com/lang315/proxy-farm/cli/internal/daemon"
	"github.com/lang315/proxy-farm/cli/internal/singbox"
)

func release() singbox.Release { return singbox.Pinned(runtime.GOOS, runtime.GOARCH) }

// options is empty: the shipped binary only talks to the real services and
// always keeps its limits.
func options() daemon.Options { return daemon.Options{} }
