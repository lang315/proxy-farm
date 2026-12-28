// Package rpc carries one command per HTTP request over a Unix socket. There is
// no time limit on an answer: some commands wait minutes for their result.
// Parameters travel in the request body, which is never logged.
package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// ErrNotRunning means nothing is listening on the socket.
var ErrNotRunning = errors.New("pfarm serve is not running")

type failure struct {
	Error string `json:"error"`
}

func checkPath(path string) error {
	// The kernel's address field, including the terminating NUL.
	if limit := len(syscall.RawSockaddrUnix{}.Path) - 1; len(path) > limit {
		return fmt.Errorf("socket path %s is %d bytes long, this system allows %d; set PFARM_STATE_DIR to a shorter directory", path, len(path), limit)
	}
	return nil
}

// Listen opens the socket for its owner only. The caller must already be the
// only server for path, because a socket left by a crash is removed.
func Listen(path string) (net.Listener, error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// The 0700 state directory covers the moment before this.
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Handle registers a command. The context of fn ends when the caller goes away
// or the server stops.
func Handle[In, Out any](mux *http.ServeMux, name string, fn func(context.Context, In) (Out, error)) {
	mux.HandleFunc("POST /"+name, func(w http.ResponseWriter, r *http.Request) {
		var in In
		// Reading to the end lets net/http notice a disconnect.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err == nil {
			err = json.Unmarshal(body, &in)
		}
		var out Out
		if err == nil {
			out, err = fn(r.Context(), in)
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(failure{redact.String(err.Error())})
			return
		}
		json.NewEncoder(w).Encode(out)
	})
}

// Serve answers requests until ctx ends, then lets running commands reply.
func Serve(ctx context.Context, l net.Listener, h http.Handler) error {
	server := &http.Server{
		Handler:           h,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 5 * time.Second,
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	grace, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(grace); err != nil {
		return server.Close()
	}
	return nil
}

// Call sends one command and decodes its result into out. The directory of the
// socket must be the user's alone: another user's serve could collect the
// parameters, which may be the license key.
func Call(ctx context.Context, path, name string, in, out any) error {
	if err := checkPath(path); err != nil {
		return err
	}
	if err := store.Check(filepath.Dir(path)); errors.Is(err, fs.ErrNotExist) {
		return ErrNotRunning
	} else if err != nil {
		return err
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pfarm/"+name, bytes.NewReader(body))
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
	response, err := client.Do(request)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return ErrNotRunning
	}
	if err != nil {
		return fmt.Errorf("talking to pfarm serve: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		var f failure
		if json.NewDecoder(response.Body).Decode(&f) != nil || f.Error == "" {
			// Not from Handle: typically a serve older than this command.
			return fmt.Errorf("pfarm serve answered %q to %s; restart it if pfarm was updated", response.Status, name)
		}
		return errors.New(f.Error)
	}
	if err := json.NewDecoder(response.Body).Decode(out); err != nil {
		return fmt.Errorf("reading the answer of pfarm serve: %w", err)
	}
	return nil
}
