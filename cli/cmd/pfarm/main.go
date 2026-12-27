// Command pfarm runs Proxy Farm headless: `serve` holds the Ports, every other
// command asks it over a Unix socket.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"text/tabwriter"

	"github.com/lang315/proxy-farm/cli/internal/daemon"
	"github.com/lang315/proxy-farm/cli/internal/rpc"
	"github.com/lang315/proxy-farm/cli/internal/singbox"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

const usage = `Usage: pfarm <command>

Commands:
  serve         run the main process that holds the Ports, in the foreground
  add <location>
                add one Port in the Location with this name and wait until it is
                online or has failed; for the names see: pfarm locations
  ls [--json]   show every Port
  locations [--json] [filter]
                list the Locations; filter by country code, or by the start of a
                word of the country or city
  login         sign in with an HMA license key, asked for or read from standard input
  logout        delete the license key and credentials
  help          show this text

Flags of serve:
  --sing-box <path>   use this sing-box 1.14.2 (with gVisor, WireGuard and
                      OpenVPN) instead of downloading the official release
                      into the state directory on first use

Environment:
  PFARM_STATE_DIR   state directory to use instead of the per-user default
`

var errUsage = errors.New("usage")

func main() {
	err := run(os.Args[1:])
	switch {
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, "pfarm:", err)
		os.Exit(1)
	}
}

func checkPlatform(goos, goarch string) error {
	if (goos == "linux" || goos == "darwin") && (goarch == "amd64" || goarch == "arm64") {
		return nil
	}
	return fmt.Errorf("%s/%s is not supported; pfarm runs on linux and darwin, amd64 and arm64", goos, goarch)
}

func run(args []string) error {
	if err := checkPlatform(runtime.GOOS, runtime.GOARCH); err != nil {
		return err
	}
	if len(args) == 0 {
		return errUsage
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	var asJSON bool
	var singboxPath, location string
	switch command {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "serve":
		flags.StringVar(&singboxPath, "sing-box", "", "")
	case "login", "logout", "add":
	case "ls", "locations":
		flags.BoolVar(&asJSON, "json", false, "print JSON")
	default:
		return errUsage
	}
	flags.Usage = func() {}
	err := flags.Parse(args[1:])
	if err == nil && (command == "locations" || command == "add") && flags.NArg() > 0 {
		// Flag parsing stops at the Location; flags may follow it too.
		location = flags.Arg(0)
		err = flags.Parse(flags.Args()[1:])
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return nil
	} else if err != nil || flags.NArg() > 0 || command == "add" && location == "" {
		return errUsage
	}
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	switch command {
	case "serve":
		return serve(dir, singbox.Source{Path: singboxPath, Release: release()})
	case "login":
		return login(dir)
	case "logout":
		return logout(dir)
	case "locations":
		return locations(dir, location, asJSON)
	case "add":
		return add(dir, location)
	}
	return ls(dir, asJSON)
}

func serve(dir string, sb singbox.Source) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // a second signal kills at once
	return daemon.Run(ctx, dir, sb, options())
}

// call sends a command to serve.
func call(dir, name string, in, out any) error {
	err := rpc.Call(context.Background(), store.SocketPath(dir), name, in, out)
	if errors.Is(err, rpc.ErrNotRunning) {
		return fmt.Errorf("%w (state directory %s); start it with: pfarm serve", err, dir)
	}
	return err
}

func add(dir, location string) error {
	var port daemon.Port
	if err := call(dir, "add", daemon.AddRequest{Location: location}, &port); err != nil {
		return err
	}
	fmt.Printf("Port %d is online in %s, Exit IP %s\n", port.Number, port.Location, cmp.Or(port.ExitIP, "unknown"))
	return nil
}

func ls(dir string, asJSON bool) error {
	var ports []daemon.Port
	if err := call(dir, "ls", struct{}{}, &ports); err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(ports)
	}
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "PORT\tSTATE\tLOCATION\tEXIT IP\tLAST ERROR")
	for _, p := range ports {
		fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\n", p.Number, p.State, p.Location, p.ExitIP, p.LastError)
	}
	return table.Flush()
}
