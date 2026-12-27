package main_test

// End-to-end harness: the real binary, built once, against a real serve in a
// temporary state directory.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const patience = 20 * time.Second

var binary, fakeSingbox string

func TestMain(m *testing.M) {
	flag.Parse()
	// The tests mostly wait, so more of them fit side by side than there are CPUs.
	// A -parallel on the command line that differs from the default wins.
	if p := flag.Lookup("test.parallel"); p.Value.String() == p.DefValue {
		p.Value.Set(strconv.Itoa(2 * runtime.GOMAXPROCS(0)))
	}
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "pfbin")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer os.RemoveAll(dir)
		binary = filepath.Join(dir, "pfarm")
		fakeSingbox = filepath.Join(dir, "sing-box")
		// A path under testdata is only built when named.
		if out, err := exec.Command("go", "build", "-o", fakeSingbox, "./testdata/fakesingbox").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "go build fakesingbox: %v\n%s", err, out)
			return 1
		}
		// pfarmtest lets a test point the download at a local server; see release_pfarmtest.go.
		args := []string{"build", "-tags", "pfarmtest", "-o", binary}
		if raceEnabled {
			args = append(args, "-race") // a race in serve makes it exit non-zero
		}
		if out, err := exec.Command("go", append(args, ".")...).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "go build: %v\n%s", err, out)
			return 1
		}
		return m.Run()
	}())
}

// stateDir returns a state directory that does not exist yet. It is under /tmp,
// not t.TempDir(), because Unix socket paths are limited to about 100 bytes.
func stateDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

// command prepares one pfarm run; callers may add Stdin or Env before using it.
// A plain "serve" gets the fake sing-box; see singbox_test.go for the download.
func command(dir string, args ...string) *exec.Cmd {
	if len(args) == 1 && args[0] == "serve" {
		args = []string{"serve", "--sing-box", fakeSingbox}
	}
	cmd := exec.Command(binary, args...)
	// HOME too, so that no bug can reach the real state directory.
	cmd.Env = append(os.Environ(), "PFARM_STATE_DIR="+dir, "HOME="+filepath.Dir(dir), "XDG_STATE_HOME=")
	return cmd
}

type result struct {
	stdout, stderr string
	code           int
}

// finish runs a command that is expected to end by itself.
func finish(t *testing.T, cmd *exec.Cmd) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(patience, func() { cmd.Process.Kill() })
	defer timer.Stop()
	var exit *exec.ExitError
	if err := cmd.Wait(); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return result{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

func pfarm(t *testing.T, dir string, args ...string) result {
	t.Helper()
	return finish(t, command(dir, args...))
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type server struct {
	cmd            *exec.Cmd
	stdout, stderr buffer
	exited         chan struct{}
}

// startServe starts serve and returns once it accepts commands.
func startServe(t *testing.T, cmd *exec.Cmd) *server {
	t.Helper()
	s := &server{cmd: cmd, exited: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = &s.stdout, &s.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		cmd.Wait()
		close(s.exited)
	}()
	t.Cleanup(func() {
		select {
		case <-s.exited:
		default:
			if code := s.stop(t, syscall.SIGTERM); code != 0 {
				t.Errorf("serve exit code %d\n%s", code, s.stderr.String())
			}
		}
	})
	for deadline := time.Now().Add(patience); !strings.Contains(s.stderr.String(), "listening on"); {
		select {
		case <-s.exited:
			t.Fatalf("serve exited early:\n%s", s.stderr.String())
		case <-time.After(5 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			t.Fatalf("serve not ready:\n%s", s.stderr.String())
		}
	}
	return s
}

// stop signals serve and returns its exit code.
func (s *server) stop(t *testing.T, sig os.Signal) int {
	t.Helper()
	if err := s.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.exited:
	case <-time.After(patience):
		s.cmd.Process.Kill()
		t.Fatalf("serve ignored %v:\n%s", sig, s.stderr.String())
	}
	return s.cmd.ProcessState.ExitCode()
}
