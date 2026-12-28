package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"

	"github.com/lang315/proxy-farm/cli/internal/daemon"
)

const nothingToDo = "There are no Ports; nothing to do."

// report prints result as JSON, or the Ports that are online as text, and returns
// why the others are not.
func report(ports []daemon.Outcome, result any, asJSON bool) error {
	if asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			return err
		}
	}
	var problems []error
	for _, p := range ports {
		if p.Problem != "" {
			problems = append(problems, errors.New(p.Problem))
			continue
		}
		if asJSON {
			continue
		}
		fmt.Printf("Port %d is online in %s, Exit IP %s\n", p.Number, p.Location, cmp.Or(p.ExitIP, "unknown"))
	}
	return errors.Join(problems...)
}

func add(dir, location string, count int, asJSON bool) error {
	var result daemon.AddResult
	if err := call(dir, "add", daemon.AddRequest{Location: location, Count: count}, &result); err != nil {
		return err
	}
	err := report(result.Ports, result, asJSON)
	if result.Short != "" {
		err = errors.Join(err, fmt.Errorf("added %d of %d Ports: %s", len(result.Ports), count, result.Short))
	}
	return err
}

func start(dir string, selection daemon.Selection, asJSON bool) error {
	var ports []daemon.Outcome
	if err := call(dir, "start", selection, &ports); err != nil {
		return err
	}
	if len(ports) == 0 && !asJSON {
		fmt.Println(nothingToDo)
	}
	return report(ports, ports, asJSON)
}

// hostPattern is a host name or an IPv4 address: what can stand in a URL as is.
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func checkHost(host string) error {
	if _, err := netip.ParseAddr(host); err == nil || host == "" || hostPattern.MatchString(host) {
		return nil
	}
	return fmt.Errorf("--host %q is not a host name or an IP address; give it without scheme and port", host)
}

// halt is stop and rm.
func halt(dir, command, done string, selection daemon.Selection) error {
	var numbers []int
	if err := call(dir, command, selection, &numbers); err != nil {
		return err
	}
	if len(numbers) == 0 {
		fmt.Println(nothingToDo)
	}
	for _, number := range numbers {
		fmt.Printf("Port %d is %s\n", number, done)
	}
	return nil
}

func export(dir, host string, asJSON bool) error {
	var proxies []daemon.Proxy
	if err := call(dir, "export", daemon.ExportRequest{Host: host}, &proxies); err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(proxies)
	}
	for _, p := range proxies {
		fmt.Println(p.URL)
	}
	return nil
}
