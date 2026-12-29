package main_test

// The fakes behind a Port: a private copy of the fake sing-box for each test,
// and the Exit IP service that sees through which Server a request came.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type fakePorts struct {
	dir    string // of the fake sing-box; see testdata/fakesingbox/run.go
	exitIP *httptest.Server

	mu      sync.Mutex
	lookups []string // path and the Server it came through, "" for none
	broken  map[string]string
	exits   map[string]string // the Exit IP of a Server, if not its own address
}

func newFakePorts(t *testing.T) *fakePorts {
	t.Helper()
	f := &fakePorts{dir: t.TempDir(), broken: map[string]string{}, exits: map[string]string{}}
	for _, d := range []string{"script", "conns"} {
		if err := os.Mkdir(filepath.Join(f.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(fakeSingbox, filepath.Join(f.dir, "sing-box")); err != nil {
		t.Fatal(err)
	}
	f.exitIP = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(r.RemoteAddr)
		server, _ := os.ReadFile(filepath.Join(f.dir, "conns", port))
		f.mu.Lock()
		defer f.mu.Unlock()
		f.lookups = append(f.lookups, r.URL.Path+" "+string(server))
		if answer, ok := f.broken[r.URL.Path]; ok {
			fmt.Fprint(w, answer)
			return
		}
		if ip, ok := f.exits[string(server)]; ok {
			reply(w, object{"ip": ip})
			return
		}
		// HMA's Exit IP is the Server's own address.
		reply(w, object{"ip": string(server)})
	}))
	t.Cleanup(f.exitIP.Close)
	return f
}

// script sets what the runs against a Server do, in turn.
func (f *fakePorts) script(t *testing.T, server string, behaviours ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "script", server), []byte(strings.Join(behaviours, ",")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// breakExitIP makes an Exit IP service answer with this text.
func (f *fakePorts) breakExitIP(path, answer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broken[path] = answer
}

// letGo brings up the tunnels of the "slow" runs.
func (f *fakePorts) letGo(t *testing.T) { f.signal(t, "go") }

// drop ends the tunnels of the "drop" and "reconnect" runs.
func (f *fakePorts) drop(t *testing.T) { f.signal(t, "drop") }

func (f *fakePorts) signal(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

type run struct {
	Server, Control, Secret string
	Port, Pid, Group        int
	At                      int64 // Unix ms
	Args, Env               []string
	Config                  json.RawMessage // of a WireGuard tunnel
}

// runs returns every start of sing-box so far.
func (f *fakePorts) runs(t *testing.T) []run {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "runs"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var runs []run
	for line := range strings.Lines(string(data)) {
		var r run
		if !strings.HasSuffix(line, "\n") {
			break // still being written
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		runs = append(runs, r)
	}
	return runs
}

func (f *fakePorts) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lookups...)
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// farm is a running, signed-in serve with all its fakes.
type farm struct {
	*fakePorts
	dir   string
	hma   *fakeHMA
	serve *server
	first int // its first Port number
	env   []string
	args  []string // more flags of serve
}

// Tests run side by side, so each gets its own Port numbers, below the range
// from which systems pick ports by themselves.
var portBlock atomic.Int32

// newFarm starts serve 20 times faster than real: 90 s become 4.5 s, a token
// comes back after 0.5 s, starts are 0.1 to 0.25 s apart, probes come every 1.5 s
// and the first back-off takes 1.2 to 1.8 s. Later env entries
// win.
func newFarm(t *testing.T, env ...string) *farm {
	t.Helper()
	f := &farm{fakePorts: newFakePorts(t), dir: stateDir(t), hma: newFakeHMA(t), first: 21000 + 50*int(portBlock.Add(1))}
	f.env = append([]string{"PFARM_TEST_SPEED=20", "PFARM_TEST_FIRST_PORT=" + strconv.Itoa(f.first)}, env...)
	f.start(t)
	if r := login(t, f.dir, licenseKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	f.hma.take()
	return f
}

func (f *farm) start(t *testing.T) {
	t.Helper()
	cmd := command(f.dir, "serve", "--sing-box", filepath.Join(f.fakePorts.dir, "sing-box"))
	cmd.Args = append(cmd.Args, f.args...)
	_, port, _ := net.SplitHostPort(f.exitIP.Listener.Addr().String())
	cmd.Env = append(cmd.Env, "PFARM_TEST_HMA_URL="+f.hma.server.URL, "PFARM_TEST_EXIT_IP_URL=http://exit-ip.test:"+port)
	cmd.Env = append(cmd.Env, f.env...)
	f.serve = startServe(t, cmd)
}

type row struct {
	Port                               int
	State, Location, ExitIP, LastError string
	NextAttempt                        time.Time
}

func (f *farm) ls(t *testing.T) []row {
	t.Helper()
	r := pfarm(t, f.dir, "ls", "--json")
	var rows []row
	if err := json.Unmarshal([]byte(r.stdout), &rows); err != nil || r.code != 0 {
		t.Fatalf("ls = %+v, %v", r, err)
	}
	return rows
}

// until polls ls for a condition.
func (f *farm) until(t *testing.T, what string, ok func([]row) bool) []row {
	t.Helper()
	for deadline := time.Now().Add(patience); ; time.Sleep(20 * time.Millisecond) {
		rows := f.ls(t)
		if ok(rows) {
			return rows
		}
		if time.Now().After(deadline) {
			t.Fatalf("not %s: %+v\n%s", what, rows, f.serve.stderr.String())
		}
	}
}
