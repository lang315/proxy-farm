package rpc

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type echo struct {
	Text string `json:"text"`
}

func start(t *testing.T, mux *http.ServeMux) (path string, stop func()) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path = filepath.Join(dir, "s")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, mux) }()
	stop = func() {
		cancel()
		select {
		case err := <-done:
			done <- err
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("server did not stop")
		}
	}
	t.Cleanup(stop)
	return path, stop
}

func TestCall(t *testing.T) {
	mux := http.NewServeMux()
	Handle(mux, "echo", func(_ context.Context, in echo) (echo, error) { return in, nil })
	Handle(mux, "fail", func(context.Context, struct{}) (struct{}, error) { return struct{}{}, errors.New("no such thing") })
	path, _ := start(t, mux)
	ctx := context.Background()

	var out echo
	if err := Call(ctx, path, "echo", echo{"secret"}, &out); err != nil || out.Text != "secret" {
		t.Errorf("echo = %+v, %v", out, err)
	}
	if err := Call(ctx, path, "fail", struct{}{}, &struct{}{}); err == nil || err.Error() != "no such thing" {
		t.Errorf("fail = %v", err)
	}
	if err := Call(ctx, path, "absent", struct{}{}, &struct{}{}); err == nil {
		t.Error("unknown command succeeded")
	}
	if err := Call(ctx, path+"x", "echo", echo{}, &out); !errors.Is(err, ErrNotRunning) {
		t.Errorf("no server = %v", err)
	}
}

// Somebody else may have made the directory, with a socket of their own in it.
func TestCallRefusesOpenDirectory(t *testing.T) {
	asked := false
	mux := http.NewServeMux()
	Handle(mux, "login", func(context.Context, echo) (struct{}, error) { asked = true; return struct{}{}, nil })
	path, stop := start(t, mux)
	if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	err := Call(t.Context(), path, "login", echo{"key"}, &struct{}{})
	stop()
	if err == nil || !strings.Contains(err.Error(), "open to other users") || asked {
		t.Errorf("err = %v, asked %v", err, asked)
	}
	if err := Call(t.Context(), filepath.Join(t.TempDir(), "none", "s"), "login", echo{}, &struct{}{}); !errors.Is(err, ErrNotRunning) {
		t.Errorf("no directory: %v", err)
	}
}

// A slow handler must learn that nobody waits any more, either because the
// client left or because the server is stopping.
func TestHandlerCancelled(t *testing.T) {
	entered, left := make(chan struct{}), make(chan struct{})
	mux := http.NewServeMux()
	Handle(mux, "wait", func(ctx context.Context, _ echo) (struct{}, error) {
		entered <- struct{}{}
		<-ctx.Done()
		left <- struct{}{}
		return struct{}{}, errors.New("cancelled")
	})
	path, stop := start(t, mux)
	wait := func(c chan struct{}) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out")
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- Call(ctx, path, "wait", echo{"a"}, &struct{}{}) }()
	wait(entered)
	cancel()
	wait(left)
	<-result

	go func() { result <- Call(context.Background(), path, "wait", echo{"b"}, &struct{}{}) }()
	wait(entered)
	go stop()
	wait(left)
	if err := <-result; err == nil || err.Error() != "cancelled" {
		t.Errorf("caller of a stopping server got %v", err)
	}
}
