package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/daemon"
	"github.com/lang315/proxy-farm/cli/internal/rpc"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

func rotate(dir string, number int, sameCountry, asJSON bool) error {
	ctx, cancel := context.WithCancel(context.Background())
	said := make(chan struct{})
	go func() {
		defer close(said)
		sayWaiting(ctx, dir, number)
	}()
	var result daemon.RotateResult
	err := call(dir, "rotate", daemon.RotateRequest{Number: number, SameCountry: sameCountry}, &result)
	cancel()
	<-said
	if err != nil {
		return err
	}
	if result.Problem != "" {
		return errors.New(result.Problem)
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	was := "was " + result.OldExitIP
	if result.OldExitIP == "" {
		was = "it was not online before"
	}
	fmt.Printf("Port %d is online in %s, Exit IP %s (%s)\n", result.Number, result.Location, result.ExitIP, was)
	return nil
}

// sayWaiting says once that the Port waits for the attempt bucket. serve answers
// rotate only at the end, so this asks ls meanwhile, until ctx ends.
func sayWaiting(ctx context.Context, dir string, number int) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
		var ports []daemon.Port
		// An error here is the command's to report.
		_ = rpc.Call(ctx, store.SocketPath(dir), "ls", struct{}{}, &ports)
		i := slices.IndexFunc(ports, func(p daemon.Port) bool { return p.Number == number })
		if i >= 0 && strings.HasPrefix(ports[i].LastError, "rate-limited") {
			fmt.Fprintf(os.Stderr, "Port %d is waiting: %s\n", number, ports[i].LastError)
			return
		}
	}
}
