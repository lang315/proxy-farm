// Command pfarm runs Proxy Farm headless: `serve` holds the Ports, every other
// command asks it over a Unix socket.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/daemon"
	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/rpc"
	"github.com/lang315/proxy-farm/cli/internal/singbox"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

const usage = `Usage: pfarm <command>

Commands:
  serve         run the main process that holds the Ports, in the foreground
  add <location> [-n N] [--json]
                add one Port, or N, in the Location with this name and wait until
                each is online or has failed once; every Port gets its own Server;
                exit code 1 if fewer than N are online; for the names see:
                pfarm locations
  ls [--json]   show every Port; one that is not online keeps retrying, after 30 s
                at first and up to 30 minutes later on, except with a NordLynx
                key that has never worked: that one is stopped after 3 attempts
  start <port number>|all [--json]
                switch Ports on again and wait; a Port keeps its number, and its
                Server unless another Port has taken it or it does not work; one
                that is retrying is tried now; a NordLynx key that was stopped
                gets one more attempt; exit code 1 if one of them is not online
                afterwards
  stop <port number>|all
                switch Ports off; they stay in the list
  rm <port number>|all
                switch Ports off and remove them
  rotate <port number> [--same-country] [--json]
                change the IP: move the Port to another Server of its Location
                and print the old and new Exit IP; exit code 1 if the change is
                not confirmed; with no other free Server the Port is left as is,
                or with --same-country moves to another Location of the country
  export [--json] [--host <name or address>]
                print socks5://user:password@host:port for every switched-on
                Port, stopped ones left out; host is what serve listens on, or
                with --listen 0.0.0.0 the first address of a network interface;
                --host prints another one
  locations [--json] [filter]
                list the Locations of every Provider you are signed in to, those
                of NordVPN named nordvpn:...; filter by country code, or by the
                start of a word of the country or city; SERVERS is how many
                there are, "?" for HMA before the first Port; (virtual) marks
                Servers that stand in another country
  login [hma|nordvpn]
                sign in, to HMA if not named, with its license key, or to
                NordVPN with an access token of your Nord Account or your
                NordLynx private key; asked for or read from standard input
  logout [hma|nordvpn]
                stop the Ports of one Provider and delete its sign-in; without a
                name, of the only one signed in to
  help          show this text

Flags of serve:
  --sing-box <path>   use this sing-box 1.14.2 (with gVisor, WireGuard and
                      OpenVPN) instead of downloading the official release
                      into the state directory on first use
  --max-ports <n>     how many Ports may be switched on; 12 if not given; of
                      NordVPN at most 6 in any case
  --listen <address>  where the proxies listen: 127.0.0.1 (the default, this
                      machine only) or 0.0.0.0 (other machines too; the proxy
                      password then travels unencrypted)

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
	var asJSON, sameCountry bool
	var singboxPath, argument, listen, host string
	var count, maxPorts int
	var selection daemon.Selection
	switch command {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "serve":
		flags.StringVar(&singboxPath, "sing-box", "", "")
		flags.IntVar(&maxPorts, "max-ports", daemon.DefaultMaxPorts, "")
		flags.StringVar(&listen, "listen", daemon.DefaultListen, "")
	case "add":
		flags.IntVar(&count, "n", 1, "")
		flags.BoolVar(&asJSON, "json", false, "print JSON")
	case "login", "logout", "stop", "rm":
	case "ls", "locations", "start", "export", "rotate":
		flags.BoolVar(&asJSON, "json", false, "print JSON")
		if command == "export" {
			flags.StringVar(&host, "host", "", "")
		} else if command == "rotate" {
			flags.BoolVar(&sameCountry, "same-country", false, "")
		}
	default:
		return errUsage
	}
	flags.Usage = func() {}
	takesArgument := slices.Contains([]string{"locations", "add", "start", "stop", "rm", "rotate", "login", "logout"}, command)
	err := flags.Parse(args[1:])
	if err == nil && takesArgument && flags.NArg() > 0 {
		// Flag parsing stops at the argument; flags may follow it too.
		argument = flags.Arg(0)
		err = flags.Parse(flags.Args()[1:])
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return nil
	} else if err != nil || flags.NArg() > 0 {
		return errUsage
	}
	switch command {
	case "login", "logout":
		if !slices.Contains([]string{"", daemon.HMA, daemon.NordVPN}, argument) {
			return errUsage // without the argument: it may be a key
		}
	case "serve":
		if maxPorts < 1 {
			return errUsage
		}
		if err := engine.CheckListen(listen); err != nil {
			return err
		}
	case "export":
		if err := checkHost(host); err != nil {
			return err
		}
	case "add":
		if argument == "" || count < 1 {
			return errUsage
		}
	case "start", "stop", "rm", "rotate":
		if argument == "all" {
			if command == "rotate" {
				return errors.New("rotate takes one Port number; rotate the Ports one at a time")
			}
			selection.All = true
		} else if selection.Number, err = strconv.Atoi(argument); err != nil || selection.Number < 1 {
			return errUsage
		}
	}
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	switch command {
	case "serve":
		return serve(dir, singbox.Source{Path: singboxPath, Release: release()}, listen, maxPorts)
	case "login":
		return login(dir, argument)
	case "logout":
		return logout(dir, argument)
	case "locations":
		return locations(dir, argument, asJSON)
	case "add":
		return add(dir, argument, count, asJSON)
	case "start":
		return start(dir, selection, asJSON)
	case "stop":
		return halt(dir, "stop", "stopped", selection)
	case "rm":
		return halt(dir, "rm", "removed", selection)
	case "rotate":
		return rotate(dir, selection.Number, sameCountry, asJSON)
	case "export":
		return export(dir, host, asJSON)
	}
	return ls(dir, asJSON)
}

func serve(dir string, sb singbox.Source, listen string, maxPorts int) error {
	// Signals stay handled until serve returns, so that no second one ends it
	// while sing-box still runs.
	ctx, stop := context.WithCancel(context.Background())
	hurry, kill := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	if !signal.Ignored(syscall.SIGHUP) { // it is under nohup
		signal.Notify(signals, syscall.SIGHUP)
	}
	go func() {
		<-signals
		stop()
		<-signals
		kill()
	}()
	return daemon.Run(ctx, hurry, dir, sb, listen, maxPorts, options())
}

// call sends a command to serve.
func call(dir, name string, in, out any) error {
	err := rpc.Call(context.Background(), store.SocketPath(dir), name, in, out)
	if errors.Is(err, rpc.ErrNotRunning) {
		return fmt.Errorf("%w (state directory %s); start it with: pfarm serve", err, dir)
	}
	return err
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
	fmt.Fprintln(table, "PORT\tSTATE\tLOCATION\tEXIT IP\tNEXT ATTEMPT\tLAST ERROR")
	for _, p := range ports {
		var next string
		if !p.NextAttempt.IsZero() {
			next = "in " + max(time.Until(p.NextAttempt), 0).Round(time.Second).String()
		}
		fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\t%s\n", p.Number, p.State, p.Location, p.ExitIP, next, p.LastError)
	}
	return table.Flush()
}
