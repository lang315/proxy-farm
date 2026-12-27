package main_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const ny = "us-ny-new-york"

// ok runs a command that must succeed and returns its output.
func ok(t *testing.T, f *farm, args ...string) string {
	t.Helper()
	r := pfarm(t, f.dir, args...)
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("%v = %+v\n%s", args, r, f.serve.stderr.String())
	}
	return r.stdout
}

func (f *farm) running(t *testing.T) (pids []int) {
	t.Helper()
	for _, r := range f.runs(t) {
		if alive(r.Pid) {
			pids = append(pids, r.Pid)
		}
	}
	return pids
}

type proxy struct {
	Port          int
	Location, URL string
}

func (f *farm) export(t *testing.T) (proxies []proxy) {
	t.Helper()
	if err := json.Unmarshal([]byte(ok(t, f, "export", "--json")), &proxies); err != nil {
		t.Fatal(err)
	}
	return proxies
}

func TestManagePorts(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	for _, verb := range []string{"start", "stop", "rm"} {
		if got := ok(t, f, verb, "all"); !strings.Contains(got, "nothing to do") {
			t.Errorf("%s all = %q", verb, got)
		}
	}
	if got := ok(t, f, "export"); got != "" {
		t.Errorf("export = %q", got)
	}

	out := ok(t, f, "add", ny, "-n", "3")
	for i := range 3 {
		if !strings.Contains(out, fmt.Sprintf("Port %d is online", f.first+i)) {
			t.Errorf("add = %q", out)
		}
	}
	// Four Servers: one is left of the two asked for.
	r := pfarm(t, f.dir, "add", "-n", "2", ny)
	if r.code != 1 || !strings.Contains(r.stdout, fmt.Sprintf("Port %d is online", f.first+3)) || !strings.Contains(r.stderr, "added 1 of 2") || !strings.Contains(r.stderr, "no other free Server") {
		t.Fatalf("add = %+v", r)
	}
	ips := map[string]bool{}
	for _, row := range f.ls(t) {
		ips[row.ExitIP] = true
	}
	if len(ips) != 4 {
		t.Errorf("rows = %+v", f.ls(t))
	}
	wantFailure(t, pfarm(t, f.dir, "add", ny, "-n", "2"), "nothing was added")

	number := func(i int) string { return strconv.Itoa(f.first + i) }
	ok(t, f, "stop", number(1))
	ok(t, f, "stop", number(1)) // again
	if n := len(f.running(t)); n != 3 {
		t.Errorf("%d processes after stop", n)
	}
	wantRow(t, f.ls(t)[1], row{Port: f.first + 1, State: "stopped", Location: ny})

	// Only switched-on Ports are exported.
	lines := strings.Split(strings.TrimSpace(ok(t, f, "export")), "\n")
	exported := f.export(t)
	if len(lines) != 3 || len(exported) != 3 {
		t.Fatalf("export = %q, %+v", lines, exported)
	}
	for i, p := range exported {
		u, err := url.Parse(lines[i])
		if err != nil || lines[i] != p.URL || u.Scheme != "socks5" || u.User.Username() != "pfarm" || u.Host != "127.0.0.1:"+strconv.Itoa(p.Port) || p.Port == f.first+1 || p.Location != ny {
			t.Errorf("export line %q, %+v, %v", lines[i], p, err)
		}
	}

	// The same number and Server again.
	if got := ok(t, f, "start", number(1)); !strings.Contains(got, "Port "+number(1)+" is online") {
		t.Errorf("start = %q", got)
	}
	wantRow(t, f.ls(t)[1], row{Port: f.first + 1, State: "online", Location: ny, ExitIP: "203.0.113.2"})
	starts := len(f.runs(t))
	ok(t, f, "start", number(1))
	ok(t, f, "start", "all")
	if n := len(f.runs(t)); n != starts {
		t.Errorf("starting online Ports made %d processes", n-starts)
	}

	// Its Server was taken while it was stopped: another free one, asked once.
	ok(t, f, "stop", number(1))
	ok(t, f, "rm", number(0))
	ok(t, f, "add", ny) // reuses the number of the removed Port, on the free Server that worked last
	rows := f.ls(t)
	if rows[0].Port != f.first || rows[0].ExitIP != "203.0.113.2" {
		t.Fatalf("rows = %+v", rows)
	}
	f.hma.take()
	ok(t, f, "start", number(1))
	wantRow(t, f.ls(t)[1], row{Port: f.first + 1, State: "online", Location: ny, ExitIP: "203.0.113.1"})
	if calls := f.hma.take(); len(calls) != 1 || calls[0].path != discoverPath {
		t.Errorf("calls = %+v", calls)
	}

	// No Server is left for a stopped Port.
	ok(t, f, "add", "us-or-portland")
	ok(t, f, "stop", number(4))
	ok(t, f, "add", "us-or-portland")
	wantFailure(t, pfarm(t, f.dir, "start", number(4)), "no free Server")

	for _, args := range [][]string{{"start", "1"}, {"stop", "31999"}, {"rm", "65000"}} {
		wantFailure(t, pfarm(t, f.dir, args...), "there is no Port")
	}
	for _, args := range [][]string{{"start"}, {"stop", "x"}, {"rm", "0"}, {"rm", "1", "2"}, {"add", ny, "-n", "0"}, {"add", ny, "-n", "x"}, {"add", "-n", "-1", ny}} {
		if r := pfarm(t, f.dir, args...); r.code != 2 {
			t.Errorf("%v = %+v", args, r)
		}
	}

	ok(t, f, "rm", "all")
	if rows := f.ls(t); len(rows) != 0 || len(f.running(t)) != 0 {
		t.Errorf("rows = %+v, processes = %v", rows, f.running(t))
	}
}

func TestPortLimit(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	f.serve.stop(t, os.Interrupt)
	f.args = []string{"--max-ports", "2"}
	f.start(t)
	r := pfarm(t, f.dir, "add", ny, "-n", "3")
	if r.code != 1 || !strings.Contains(r.stderr, "added 2 of 3") || !strings.Contains(r.stderr, "limit of 2") {
		t.Fatalf("add = %+v", r)
	}
	wantFailure(t, pfarm(t, f.dir, "add", ny), "limit of 2")
	first, second := strconv.Itoa(f.first), strconv.Itoa(f.first+1)
	ok(t, f, "stop", first)
	ok(t, f, "add", ny)
	wantFailure(t, pfarm(t, f.dir, "start", first), "limit of 2")
	ok(t, f, "stop", second)
	ok(t, f, "stop", strconv.Itoa(f.first+2))
	r = pfarm(t, f.dir, "start", "all")
	if r.code != 1 || strings.Count(r.stdout, "is online") != 2 || !strings.Contains(r.stderr, "limit of 2") {
		t.Fatalf("start all = %+v", r)
	}
	if n := len(f.running(t)); n != 2 {
		t.Errorf("%d processes", n)
	}

	// The same as JSON, with what failed.
	type outcome struct {
		row
		Problem string
	}
	r = pfarm(t, f.dir, "start", "all", "--json")
	var started []outcome
	if err := json.Unmarshal([]byte(r.stdout), &started); err != nil || r.code != 1 || !strings.Contains(r.stderr, "limit of 2") || len(started) != 3 {
		t.Fatalf("start all --json = %+v, %v", r, err)
	}
	for i, o := range started {
		if online := i < 2; o.Port != f.first+i || (o.State == "online") != online || (o.ExitIP != "") != online || (o.Problem == "") != online {
			t.Errorf("start all --json: %+v", o)
		}
	}
	ok(t, f, "rm", "all")
	if got := ok(t, f, "start", "all", "--json"); got != "[]\n" {
		t.Errorf("start all --json without Ports = %q", got)
	}
	r = pfarm(t, f.dir, "add", "--json", ny, "-n", "3")
	var added struct {
		Ports []outcome
		Short string
	}
	if err := json.Unmarshal([]byte(r.stdout), &added); err != nil || r.code != 1 || !strings.Contains(r.stderr, "added 2 of 3") || len(added.Ports) != 2 || added.Ports[0].State != "online" || !strings.Contains(added.Short, "limit of 2") {
		t.Errorf("add --json = %+v, %v", r, err)
	}

	for _, bad := range []string{"0", "-1", "x"} {
		cmd := command(stateDir(t), "serve", "--sing-box", fakeSingbox, "--max-ports", bad)
		if r := finish(t, cmd); r.code != 2 {
			t.Errorf("--max-ports %s = %+v", bad, r)
		}
	}
}

// The default limit, and a count far above the bucket of 6.
func TestAddManyObeysLimits(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	f.hma.mu.Lock()
	for i := 5; i <= 14; i++ {
		f.hma.servers["US-NY-NEW-YORK"] = append(f.hma.servers["US-NY-NEW-YORK"], fmt.Sprintf("203.0.113.%d", i))
	}
	f.hma.mu.Unlock()
	r := pfarm(t, f.dir, "add", ny, "-n", "1000000")
	if r.code != 1 || strings.Count(r.stdout, "is online") != 12 || !strings.Contains(r.stderr, "added 12 of 1000000") || !strings.Contains(r.stderr, "limit of 12") {
		t.Fatalf("add = %+v", r)
	}
	runs := f.runs(t)
	// 6 tokens, then one every 0.5 s at this speed.
	if took := runs[len(runs)-1].At - runs[0].At; took < 2500 {
		t.Errorf("12 starts in %d ms", took)
	}
}

func TestStopWhileQueued(t *testing.T) {
	t.Parallel()
	f := newFarm(t, "PFARM_TEST_SPEED=1")
	f.serve.stop(t, os.Interrupt)
	f.emptyBucket(t) // 10 s for the next token
	f.start(t)
	fullAt := readJSON(t, filepath.Join(f.dir, "state.json"))["attemptsFullAt"]
	done := make(chan result, 1)
	go func() { done <- pfarm(t, f.dir, "add", ny, "-n", "4") }()
	f.until(t, "queued", func(rows []row) bool { return len(rows) == 4 })
	ok(t, f, "stop", "all")
	wantFailure(t, <-done, "was stopped before it was online")
	if got := readJSON(t, filepath.Join(f.dir, "state.json"))["attemptsFullAt"]; got != fullAt || len(f.runs(t)) != 0 {
		t.Errorf("bucket %v, was %v; %d starts", got, fullAt, len(f.runs(t)))
	}
}

// A start right after a stop waits until the old process is gone.
func TestStartWhileStopping(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	f.script(t, "203.0.113.1", "stubborn", "ok") // killed after 6 s
	ok(t, f, "add", ny)
	old := f.runs(t)[0].Pid
	number := strconv.Itoa(f.first)
	stopped := make(chan result, 1)
	go func() { stopped <- pfarm(t, f.dir, "stop", number) }()
	for deadline := time.Now().Add(patience); ; time.Sleep(5 * time.Millisecond) {
		state, _ := os.ReadFile(filepath.Join(f.dir, "state.json"))
		if strings.Contains(string(state), `"on":false`) {
			break // the stop is saved before the process is gone
		}
		if time.Now().After(deadline) {
			t.Fatal("not switched off")
		}
	}
	if !alive(old) {
		t.Fatal("the old process ended too soon to test anything")
	}
	ok(t, f, "start", number)
	if alive(old) {
		syscall.Kill(old, syscall.SIGKILL)
		t.Error("two processes for one Port")
	}
	if r := <-stopped; r.code != 0 {
		t.Errorf("stop = %+v", r)
	}
	wantRow(t, f.ls(t)[0], row{Port: f.first, State: "online", Location: ny, ExitIP: "203.0.113.1"})
}

func TestCommandsAtTheSameTime(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	ok(t, f, "add", ny, "-n", "2")
	var wg sync.WaitGroup
	for _, verb := range []string{"stop", "start", "stop", "start", "rm", "start"} {
		wg.Go(func() { pfarm(t, f.dir, verb, strconv.Itoa(f.first)) })
		wg.Go(func() { pfarm(t, f.dir, verb, strconv.Itoa(f.first+1)) })
	}
	wg.Go(func() { pfarm(t, f.dir, "add", ny, "-n", "2") })
	wg.Wait()
	// One process at most for each Port that is left switched on.
	on := f.export(t)
	f.until(t, "settled", func(rows []row) bool {
		return !slices.ContainsFunc(rows, func(r row) bool { return r.State != "online" && r.State != "stopped" })
	})
	if running := f.running(t); len(running) != len(on) {
		t.Errorf("%d processes for %+v\n%s", len(running), on, f.serve.stderr.String())
	}
	ok(t, f, "stop", "all")
	if running := f.running(t); len(running) != 0 {
		t.Errorf("processes left: %v", running)
	}
}

func TestLogoutStopsPorts(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	ok(t, f, "add", ny, "-n", "2")
	ok(t, f, "logout")
	if running := f.running(t); len(running) != 0 {
		t.Errorf("processes left: %v", running)
	}
	want := []row{{Port: f.first, State: "stopped", Location: ny}, {Port: f.first + 1, State: "stopped", Location: ny}}
	if rows := f.ls(t); !slices.Equal(rows, want) {
		t.Errorf("rows = %+v", rows)
	}
	if got := f.export(t); len(got) != 0 {
		t.Errorf("export = %+v", got)
	}
	wantFailure(t, pfarm(t, f.dir, "start", "all"), "pfarm login")
	if r := login(t, f.dir, licenseKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	ok(t, f, "start", "all")
	// logout deleted the proxy password; the Ports must not come back open.
	for _, proxy := range f.export(t) {
		u, err := url.Parse(proxy.URL)
		if err != nil {
			t.Fatal(err)
		}
		if password, _ := u.User.Password(); len(password) < 20 {
			t.Errorf("Port %d has the password %q", proxy.Port, password)
		}
	}
}

func TestExportEscapesPassword(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	const password = "p@ss:w/rd?#% 1234567890"
	f.serve.stop(t, os.Interrupt)
	path := filepath.Join(f.dir, "secrets.json")
	secrets := readJSON(t, path)
	secrets["proxyPassword"] = password
	data, _ := json.Marshal(secrets)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	ok(t, f, "add", ny)
	line := strings.TrimSpace(ok(t, f, "export"))
	u, err := url.Parse(line)
	if got, _ := u.User.Password(); err != nil || got != password {
		t.Errorf("%q has password %q, %v", line, got, err)
	}
	if strings.Contains(f.serve.stderr.String(), password) || strings.Contains(f.serve.stderr.String(), u.User.String()) {
		t.Error("serve logged the password")
	}
}
