//go:build !pfarmtest

package main

import (
	"runtime"

	"github.com/lang315/proxy-farm/cli/internal/singbox"
)

func release() singbox.Release { return singbox.Pinned(runtime.GOOS, runtime.GOARCH) }
