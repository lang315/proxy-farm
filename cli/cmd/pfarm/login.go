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
)

// The license key is never an argument: it would end up in the shell history
// and the process list.
func login(dir string) error {
	key, err := readKey(os.Stdin)
	if err != nil {
		return err
	}
	if err := call(dir, "login", daemon.LoginRequest{Key: key}, &struct{}{}); err != nil {
		return err
	}
	fmt.Println("Signed in.")
	return nil
}

func logout(dir string) error {
	if err := call(dir, "logout", struct{}{}, &struct{}{}); err != nil {
		return err
	}
	fmt.Println("Signed out: the license key and credentials were deleted.")
	fmt.Println("All Ports are stopped; the list of Ports is kept.")
	fmt.Println("The Device slot at HMA is not released; pfarm keeps its fingerprint, so the next login reuses it.")
	return nil
}

// readKey asks without echo on a terminal and otherwise takes the first line.
func readKey(in *os.File) (string, error) {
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
		fmt.Fprint(os.Stderr, "HMA license key: ")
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
		return "", errors.New("no license key given")
	}
	return key, nil
}
