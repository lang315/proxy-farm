package main_test

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRotate(t *testing.T) {
	t.Parallel()
	// Slower than usual: a Port stays "connecting" for 9 s, through two commands.
	f := newFarm(t, "PFARM_TEST_SPEED=10")
	ok(t, f, "add", ny, "-n", "2")
	number := strconv.Itoa(f.first)
	serverOf := func() string { return f.ls(t)[0].ExitIP } // HMA's Exit IP is the Server
	runsOf := func(port int) (runs []run) {
		for _, r := range f.runs(t) {
			if r.Port == port {
				runs = append(runs, r)
			}
		}
		return runs
	}

	// As from cron: nothing on standard input and next to no environment.
	cmd := command(f.dir, "rotate", number)
	cmd.Env = []string{"PFARM_STATE_DIR=" + f.dir}
	want := "Port " + number + " is online in " + ny + ", Exit IP 203.0.113.3 (was 203.0.113.1)\n"
	if r := finish(t, cmd); r.code != 0 || r.stdout != want || r.stderr != "" {
		t.Fatalf("rotate = %+v, want %q", r, want)
	}
	if got := serverOf(); got != "203.0.113.3" {
		t.Errorf("on %s", got)
	}

	// Round the pool, not back and forth; .2 is the other Port's.
	for _, step := range [][2]string{{"203.0.113.3", "203.0.113.4"}, {"203.0.113.4", "203.0.113.1"}} {
		var got struct {
			Port                int
			OldExitIP, ExitIP   string
			Location, LastError string
		}
		if err := json.Unmarshal([]byte(ok(t, f, "rotate", number, "--json")), &got); err != nil ||
			got.Port != f.first || got.OldExitIP != step[0] || got.ExitIP != step[1] || got.Location != ny {
			t.Errorf("rotate --json = %+v, %v; want %v", got, err, step)
		}
	}
	if n := len(runsOf(f.first + 1)); n != 1 {
		t.Errorf("the other Port was started %d times", n)
	}

	// The new Server does not come up: the Port goes on by its own rules.
	f.script(t, "203.0.113.3", "refused")
	wantFailure(t, pfarm(t, f.dir, "rotate", number), "is not online there: the Server refused the credentials")
	f.until(t, "failed over", func(rows []row) bool { return rows[0].State == "online" && rows[0].ExitIP != "203.0.113.3" })

	// The Exit IP stays the same, then is unknown.
	old := serverOf()
	next := map[string]string{"203.0.113.1": "203.0.113.4", "203.0.113.4": "203.0.113.1"}[old]
	f.mu.Lock()
	f.exits[next] = old
	f.mu.Unlock()
	wantFailure(t, pfarm(t, f.dir, "rotate", number), "its Exit IP is still "+old)
	for _, path := range []string{"/first", "/second", "/third"} {
		f.breakExitIP(path, "no")
	}
	wantFailure(t, pfarm(t, f.dir, "rotate", number), "the new Exit IP is unknown")
	f.mu.Lock()
	clear(f.broken)
	clear(f.exits)
	f.mu.Unlock()
	wantFailure(t, pfarm(t, f.dir, "rotate", number), "the old Exit IP was unknown")

	// One rotation at a time; stop wins over it, and a client that goes away
	// does not end it.
	for server := range 4 {
		f.script(t, "203.0.113."+strconv.Itoa(server+1), "slow")
	}
	connecting := func(rows []row) bool { return rows[0].State == "connecting" }
	begin := func() (stderr *buffer, interrupt func(), done chan error) {
		cmd := command(f.dir, "rotate", number)
		stderr, done = &buffer{}, make(chan error, 1)
		cmd.Stderr = stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill() })
		go func() { done <- cmd.Wait() }()
		return stderr, func() { cmd.Process.Signal(os.Interrupt) }, done
	}
	stderr, _, done := begin()
	f.until(t, "connecting", connecting)
	wantFailure(t, pfarm(t, f.dir, "rotate", number), "is being rotated already")
	ok(t, f, "stop", number)
	if err := <-done; err == nil || !strings.Contains(stderr.String(), "was stopped") {
		t.Errorf("rotate = %v, %s", err, stderr)
	}
	for _, r := range runsOf(f.first) {
		if alive(r.Pid) {
			t.Errorf("sing-box %d still runs", r.Pid)
		}
	}
	wantFailure(t, pfarm(t, f.dir, "rotate", number), "is stopped")
	wantFailure(t, pfarm(t, f.dir, "rotate", "1"), "there is no Port 1")
	wantFailure(t, pfarm(t, f.dir, "rotate", "all"), "one at a time")

	f.letGo(t)
	ok(t, f, "start", number)
	if err := os.Remove(f.fakePorts.dir + "/go"); err != nil {
		t.Fatal(err)
	}
	_, interrupt, done := begin()
	f.until(t, "connecting", connecting)
	interrupt()
	<-done
	f.letGo(t)
	f.until(t, "online without a client", func(rows []row) bool { return rows[0].State == "online" })

	// Waiting for the attempt bucket is said.
	f.serve.stop(t, os.Interrupt)
	f.emptyBucket(t)
	f.start(t)
	r := pfarm(t, f.dir, "rotate", number)
	if r.code != 0 || !strings.Contains(r.stderr, "waiting: rate-limited") {
		t.Errorf("rotate with an empty bucket = %+v", r)
	}
}

// A Location with one Server: HMA is asked once, and the connection stays.
func TestRotateNoOtherServer(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	ok(t, f, "add", "us-or-portland")
	number := strconv.Itoa(f.first)
	f.hma.take()
	wantFailure(t, pfarm(t, f.dir, "rotate", number), "has no other free Server at the moment; Port "+number+" is left as it is")
	asked := 0
	for _, call := range f.hma.take() {
		if call.path == discoverPath {
			asked++
		}
	}
	if rows := f.ls(t); asked != 1 || len(f.runs(t)) != 1 || rows[0].State != "online" || !alive(f.runs(t)[0].Pid) {
		t.Errorf("asked %d times, %d starts, %+v", asked, len(f.runs(t)), rows)
	}
	// The next answer has another one.
	f.hma.mu.Lock()
	f.hma.servers["US-OR-PORTLAND"] = []string{"198.51.100.1", "198.51.100.2"}
	f.hma.mu.Unlock()
	start := time.Now()
	if got := ok(t, f, "rotate", number); !strings.Contains(got, "Exit IP 198.51.100.2 (was 198.51.100.1)") {
		t.Errorf("rotate = %q after %v", got, time.Since(start))
	}
}

// With --same-country the Port leaves a Location that has no other free Server,
// but not the country, and HMA is asked about few Locations.
func TestRotateSameCountry(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	const portland = "us-or-portland" // the last of the country in the list
	ok(t, f, "add", portland)
	ok(t, f, "add", ny)
	number := strconv.Itoa(f.first)
	discovered := func() (keys []string) {
		for _, call := range f.hma.take() {
			if call.path == discoverPath {
				keys = append(keys, call.query)
			}
		}
		return keys
	}

	discovered()
	want := "Port " + number + " is online in " + ny + ", Exit IP 203.0.113.2 (was 198.51.100.1)\n"
	if got := ok(t, f, "rotate", number, "--same-country"); got != want {
		t.Errorf("rotate = %q, want %q", got, want)
	}
	if keys := discovered(); len(keys) != 2 {
		t.Errorf("asked HMA about %q, want its own Location and the next one", keys)
	}
	if rows := f.ls(t); rows[0].Location != ny || rows[0].State != "online" || rows[1].ExitIP != "203.0.113.1" {
		t.Errorf("ls = %+v", rows)
	}
	// A Location with free Servers is not left.
	if got := ok(t, f, "rotate", "--same-country", number); !strings.Contains(got, "in "+ny+", Exit IP 203.0.113.3") {
		t.Errorf("rotate = %q", got)
	}
	if got := ok(t, f, "locations", "york"); !strings.HasSuffix(strings.TrimSpace(got), " 4") {
		t.Errorf("locations = %q, want 4 Servers", got)
	}
}

func TestRotateSameCountryFull(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	f.hma.mu.Lock()
	f.hma.servers = map[string][]string{"US-OR-PORTLAND": {"198.51.100.1"}, "AU-2-SYDNEY": {"198.51.100.9"}}
	f.hma.mu.Unlock()
	ok(t, f, "add", "us-or-portland")
	ok(t, f, "add", "au-2-sydney")
	american, australian := strconv.Itoa(f.first), strconv.Itoa(f.first+1)
	wantFailure(t, pfarm(t, f.dir, "rotate", american, "--same-country"),
		"us-or-portland has no other free Server at the moment, nor has us-ny-new-york, nor has us-me-portland; Port "+american+" is left as it is")
	wantFailure(t, pfarm(t, f.dir, "rotate", australian, "--same-country"), "is the only Location of its country; Port "+australian)
	for i, row := range f.ls(t) {
		if row.State != "online" || row.Location != []string{"us-or-portland", "au-2-sydney"}[i] {
			t.Errorf("row = %+v", row)
		}
	}
	if n := len(f.runs(t)); n != 2 {
		t.Errorf("%d starts, want the connections left alone", n)
	}
	wantFailure(t, pfarm(t, f.dir, "rotate", american, "--same-country", "x"), "Usage")
}
