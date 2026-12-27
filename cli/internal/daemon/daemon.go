// Package daemon is what `pfarm serve` runs: the one process that owns the
// state directory.
package daemon

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/rpc"
	"github.com/lang315/proxy-farm/cli/internal/singbox"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// Options are what the tests replace. The shipped binary has no way to set
// them (cmd/pfarm/release.go), so they cannot weaken the account protection.
type Options struct {
	HMAURL         string   // the fake backend; see hma.New
	ExitIPServices []string // instead of engine.ExitIPServices
	FirstPort      int      // instead of 31001
	Speed          int      // divides the waits between connections and for them
}

// Run serves commands on the state directory until ctx ends.
func Run(ctx context.Context, dir string, sb singbox.Source, o Options) error {
	log.SetOutput(redact.Writer(os.Stderr))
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
	// Before the socket: no command is accepted without a usable sing-box.
	bin, err := sb.Ensure(ctx, dir)
	if ctx.Err() != nil {
		return nil // stopped during the download
	}
	if err != nil {
		return err
	}
	log.Printf("using sing-box at %s", bin)
	listener, err := rpc.Listen(store.SocketPath(dir))
	if err != nil {
		return err
	}
	a, err := openAccount(dir, state, o.HMAURL)
	if err != nil {
		return err
	}
	l := &locations{account: a}
	p := newPorts(ctx, a, l, bin, o)
	defer p.close() // before the lock is released
	mux := http.NewServeMux()
	rpc.Handle(mux, "login", a.login)
	rpc.Handle(mux, "logout", a.logout)
	rpc.Handle(mux, "locations", l.list)
	rpc.Handle(mux, "add", p.add)
	rpc.Handle(mux, "ls", p.list)
	log.Printf("listening on %s", store.SocketPath(dir))
	defer log.Print("stopped")
	return rpc.Serve(ctx, listener, mux)
}
