// Package daemon is what `pfarm serve` runs: the one process that owns the
// state directory.
package daemon

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/rpc"
	"github.com/lang315/proxy-farm/cli/internal/singbox"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// Options are what the tests replace. The shipped binary has no way to set
// them (cmd/pfarm/release.go), so they cannot weaken the account protection.
type Options struct {
	HMAURL         string   // the fake backend; see hma.New
	NordVPNURL     string   // the fake backend; see nordvpn.New
	ExitIPServices []string // instead of engine.ExitIPServices
	FirstPort      int      // instead of 31001
	Speed          int      // divides the waits between connections and for them
}

// DefaultMaxPorts is how many Ports may be switched on unless serve is told
// otherwise.
const DefaultMaxPorts = 12

// DefaultListen keeps the proxies to this machine.
const DefaultListen = "127.0.0.1"

// Run serves commands on the state directory until ctx ends. It then stops the
// Ports; when hurry ends too, it kills their processes instead.
func Run(ctx, hurry context.Context, dir string, sb singbox.Source, listen string, maxPorts int, o Options) error {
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
	// Before any Port starts: what a killed serve left holds their numbers.
	processes := engine.OpenRegistry(filepath.Join(dir, "processes.json"))
	processes.Reap()
	defer context.AfterFunc(hurry, processes.Kill)()
	defer context.AfterFunc(ctx, func() { log.Print("stopping the Ports; a second signal kills them at once") })()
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
	if a.nord, err = nordvpn.New(o.NordVPNURL); err != nil {
		return err
	}
	l := &locations{account: a}
	p := newPorts(ctx, a, l, bin, listen, maxPorts, o)
	p.processes = processes
	defer p.close() // before the lock is released
	mux := http.NewServeMux()
	rpc.Handle(mux, "login", a.login)
	rpc.Handle(mux, "logout", p.logout)
	// Names of their own: a serve from before NordVPN ignores fields it does not
	// know, and would send a Nord token to HMA, or sign out of HMA instead.
	rpc.Handle(mux, "login-nordvpn", a.loginNordVPN)
	rpc.Handle(mux, "logout-nordvpn", p.logoutNordVPN)
	rpc.Handle(mux, "locations", p.listLocations)
	rpc.Handle(mux, "add", p.add)
	rpc.Handle(mux, "ls", p.list)
	rpc.Handle(mux, "start", p.start)
	rpc.Handle(mux, "stop", p.stop)
	rpc.Handle(mux, "rm", p.remove)
	rpc.Handle(mux, "rotate", p.rotate)
	rpc.Handle(mux, "export", p.export)
	if listen != DefaultListen {
		log.Printf("warning: the proxies accept connections from other machines (--listen %s); SOCKS5 and HTTP send the proxy password unencrypted: use a firewall or an SSH tunnel", listen)
	}
	p.recover()
	p.wg.Go(func() { p.rediscover(p.discover) })
	log.Printf("listening on %s", store.SocketPath(dir))
	defer log.Print("stopped")
	return rpc.Serve(ctx, listener, mux)
}
