package main_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// release is a sing-box release served from this machine, with the fake as the
// binary inside the archive.
type release struct {
	url                   string
	archiveSHA, binarySHA string
	requests              atomic.Int32
	// mode is "" to serve the archive, "truncate" to drop the connection half
	// way, "stall" to stop sending half way.
	mode atomic.Value
}

func newRelease(t *testing.T) *release {
	t.Helper()
	binary, err := os.ReadFile(fakeSingbox)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	// The real Linux archives hold more than the binary.
	for _, f := range []struct {
		name string
		data []byte
	}{{"sing-box-1.14.2-x/LICENSE", []byte("GPL")}, {"sing-box-1.14.2-x/sing-box", binary}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	body := archive.Bytes()
	r := &release{archiveSHA: sum(body), binarySHA: sum(binary)}
	r.mode.Store("")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		mode := r.mode.Load()
		if mode == "" {
			w.Write(body)
			return
		}
		w.Write(body[:len(body)/2])
		w.(http.Flusher).Flush()
		if mode == "stall" {
			<-req.Context().Done()
		}
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(server.Close)
	r.url = server.URL + "/sing-box.tar.gz"
	return r
}

// serve prepares a serve that has to get sing-box from r.
func (r *release) serve(dir string) *exec.Cmd {
	cmd := command(dir, "serve")
	cmd.Args = []string{binary, "serve"}
	cmd.Env = append(cmd.Env, "PFARM_TEST_RELEASE_URL="+r.url,
		"PFARM_TEST_ARCHIVE_SHA256="+r.archiveSHA, "PFARM_TEST_BINARY_SHA256="+r.binarySHA)
	return cmd
}

func stored(dir string) string { return filepath.Join(dir, "sing-box", "sing-box-1.14.2") }

// wantEmpty checks that a failed download left nothing that could be run later.
func wantEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "sing-box"))
	if err != nil || len(entries) != 0 {
		t.Errorf("sing-box directory = %v, %v; want empty", entries, err)
	}
}

func TestDownloadOnce(t *testing.T) {
	t.Parallel()
	r := newRelease(t)
	dir := stateDir(t)
	startServe(t, r.serve(dir)).stop(t, syscall.SIGTERM)
	info, err := os.Stat(stored(dir))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("stored binary: %v, %v", info, err)
	}
	startServe(t, r.serve(dir)).stop(t, syscall.SIGTERM)
	if n := r.requests.Load(); n != 1 {
		t.Errorf("%d downloads, want 1", n)
	}

	// A stored binary that no longer matches its pin is never run.
	// Removed first: Linux may call a file that ran a moment ago busy.
	if err := os.Remove(stored(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stored(dir), []byte("#!/bin/sh\ntouch \"$0.ran\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	startServe(t, r.serve(dir))
	if n := r.requests.Load(); n != 2 {
		t.Errorf("%d downloads, want 2", n)
	}
	if got, err := os.ReadFile(stored(dir)); err != nil || sum(got) != r.binarySHA {
		t.Errorf("stored binary not replaced: %v", err)
	}
	if _, err := os.Stat(stored(dir) + ".ran"); !os.IsNotExist(err) {
		t.Error("the tampered binary was run")
	}
}

func TestChecksumMismatch(t *testing.T) {
	t.Parallel()
	for name, spoil := range map[string]func(*release){
		"archive": func(r *release) { r.archiveSHA = sum(nil) },
		"binary":  func(r *release) { r.binarySHA = sum(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRelease(t)
			spoil(r)
			dir := stateDir(t)
			wantFailure(t, finish(t, r.serve(dir)), "checksum mismatch")
			wantEmpty(t, dir)
		})
	}
}

func TestTruncatedDownload(t *testing.T) {
	t.Parallel()
	r := newRelease(t)
	r.mode.Store("truncate")
	dir := stateDir(t)
	wantFailure(t, finish(t, r.serve(dir)), "--sing-box") // the way out without GitHub
	wantEmpty(t, dir)
	r.mode.Store("")
	startServe(t, r.serve(dir))
}

// halfDownloaded waits until a stalled download has written part of the file.
func halfDownloaded(t *testing.T, dir string) {
	t.Helper()
	for deadline := time.Now().Add(patience); ; time.Sleep(5 * time.Millisecond) {
		files, err := filepath.Glob(filepath.Join(dir, "sing-box", "*.tmp"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 1 {
			if info, err := os.Stat(files[0]); err == nil && info.Size() > 0 {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("download did not start")
		}
	}
}

func TestInterruptedDownload(t *testing.T) {
	t.Parallel()
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, os.Kill} {
		t.Run(sig.String(), func(t *testing.T) {
			t.Parallel()
			r := newRelease(t)
			r.mode.Store("stall")
			dir := stateDir(t)
			cmd := r.serve(dir)
			var stderr buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Process.Kill()
			halfDownloaded(t, dir)
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			timer := time.AfterFunc(patience, func() { cmd.Process.Kill() })
			defer timer.Stop()
			cmd.Wait()
			if sig != os.Kill {
				if code := cmd.ProcessState.ExitCode(); code != 0 {
					t.Errorf("exit code %d\n%s", code, stderr.String())
				}
				wantEmpty(t, dir)
			}
			if _, err := os.Stat(stored(dir)); !os.IsNotExist(err) {
				t.Errorf("partial download stored as the binary: %v", err)
			}

			r.mode.Store("")
			startServe(t, r.serve(dir))
			if files, _ := filepath.Glob(filepath.Join(dir, "sing-box", "*.tmp")); len(files) != 0 {
				t.Errorf("leftovers: %v", files)
			}
		})
	}
}

func TestSelectedBinary(t *testing.T) {
	t.Parallel()
	r := newRelease(t)
	selected := func(dir, path, version string) *exec.Cmd {
		cmd := r.serve(dir)
		cmd.Args = append(cmd.Args, "--sing-box", path)
		cmd.Env = append(cmd.Env, "FAKE_SINGBOX_VERSION="+version)
		return cmd
	}
	good, err := os.ReadFile("testdata/fakesingbox/version.txt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if n := r.requests.Load(); n != 0 {
			t.Errorf("%d downloads with a selected binary", n)
		}
	})

	t.Run("accepted", func(t *testing.T) {
		t.Parallel()
		startServe(t, selected(stateDir(t), fakeSingbox, ""))
	})
	for name, c := range map[string]struct{ path, version, want string }{
		"version":      {fakeSingbox, strings.Replace(string(good), "1.14.2", "1.14.1", 1), "1.14.1"},
		"gvisor":       {fakeSingbox, strings.Replace(string(good), "with_gvisor,", "", 1), "with_gvisor"},
		"missing":      {"/nonexistent/sing-box", "", "/nonexistent/sing-box"},
		"not sing-box": {"/bin/echo", "", "/bin/echo"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantFailure(t, finish(t, selected(stateDir(t), c.path, c.version)), c.want)
		})
	}
}
