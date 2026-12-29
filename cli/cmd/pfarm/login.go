package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/lang315/proxy-farm/cli/internal/daemon"
	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
)

// A license key or token is never an argument: it would end up in the shell
// history and the process list.
func login(dir, provider string) error {
	command, prompt, done := "login", "HMA license key", "Signed in."
	if provider == daemon.NordVPN {
		command, prompt, done = "login-nordvpn", "Nord access token or NordLynx private key", "Signed in to NordVPN."
	}
	key, err := readKey(os.Stdin, prompt)
	if err != nil {
		return err
	}
	// Refused here, before serve: it would go to HMA as a license key.
	if command == "login" && (nordvpn.IsToken(key) || nordvpn.IsKey(key)) {
		return errors.New("that looks like a Nord access token or a NordLynx private key, not like an HMA license key, and was sent nowhere; to sign in to NordVPN run: pfarm login nordvpn")
	}
	if err := call(dir, command, daemon.LoginRequest{Key: key}, &struct{}{}); err != nil {
		return err
	}
	fmt.Println(done)
	return nil
}

func logout(dir, provider string) error {
	var result daemon.LogoutResult
	// Without a name, serve says which one it signed out of.
	command := "logout"
	if provider == daemon.NordVPN {
		command = "logout-nordvpn"
	}
	if err := call(dir, command, daemon.LogoutRequest{Provider: provider}, &result); err != nil {
		return err
	}
	if result.Provider == daemon.NordVPN {
		fmt.Println("Signed out of NordVPN: the NordLynx key was deleted.")
	} else {
		fmt.Println("Signed out: the license key and credentials were deleted.")
	}
	switch {
	case !result.Remaining:
		fmt.Println("All Ports are stopped; the list of Ports is kept.")
	case result.Provider == daemon.NordVPN:
		fmt.Println("NordVPN's Ports are stopped; the list of Ports is kept. You are still signed in to HMA.")
	default:
		fmt.Println("HMA's Ports are stopped; the list of Ports is kept. You are still signed in to NordVPN.")
	}
	if result.Provider != daemon.NordVPN {
		fmt.Println("The Device slot at HMA is not released; pfarm keeps its fingerprint, so the next login reuses it.")
	}
	return nil
}

// readKey asks without echo on a terminal and otherwise takes the first line.
func readKey(in *os.File, what string) (string, error) {
	var key string
	if fd := int(in.Fd()); term.IsTerminal(fd) {
		state, err := term.GetState(fd)
		if err != nil {
			return "", err
		}
		// A signal would leave the terminal with echo off.
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
		defer func() {
			signal.Stop(signals)
			close(signals)
		}()
		go func() {
			if _, ok := <-signals; ok {
				term.Restore(fd, state)
				fmt.Fprintln(os.Stderr)
				os.Exit(130)
			}
		}()
		fmt.Fprint(os.Stderr, what+": ")
		data, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		key = string(data)
	} else {
		line, err := bufio.NewReader(io.LimitReader(in, 1<<10)).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		key = line
	}
	if key = strings.TrimSpace(key); key == "" {
		return "", errors.New("no " + strings.TrimPrefix(what, "HMA ") + " given")
	}
	return key, nil
}
