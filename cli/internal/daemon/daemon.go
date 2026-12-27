// Package daemon is what `pfarm serve` runs: the one process that owns the
// state directory.
package daemon

import (
	"context"
	"log"
	"net/http"

	"github.com/lang315/proxy-farm/cli/internal/rpc"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// Port is one row of `ls`.
type Port struct {
	Number    int    `json:"port"`
	State     string `json:"state"`
	Location  string `json:"location"`
	ExitIP    string `json:"exitIp"`
	LastError string `json:"lastError"`
}

// Run serves commands on the state directory until ctx ends.
func Run(ctx context.Context, dir string) error {
	if err := store.Prepare(dir); err != nil {
		return err
	}
	lock, err := store.Lock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	state, err := store.Load(dir)
	if err != nil {
		return err
	}
	if err := store.Save(dir, state); err != nil {
		return err
	}
	listener, err := rpc.Listen(store.SocketPath(dir))
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	if err := handleAccount(mux, dir, state); err != nil {
		return err
	}
	rpc.Handle(mux, "ls", func(context.Context, struct{}) ([]Port, error) {
		return []Port{}, nil
	})
	log.Printf("listening on %s", store.SocketPath(dir))
	defer log.Print("stopped")
	return rpc.Serve(ctx, listener, mux)
}
