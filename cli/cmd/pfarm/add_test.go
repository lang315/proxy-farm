package main_test

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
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

func wantRow(t *testing.T, got, want row) {
	t.Helper()
	if got != want {
		t.Errorf("row = %+v, want %+v", got, want)
	}
}

// through fetches a page of this machine through a Port's proxy.
func through(scheme string, port int, password string) (string, error) {
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello "+r.URL.Path) }))
	defer page.Close()
	proxy := &url.URL{Scheme: scheme, User: url.UserPassword("pfarm", password), Host: "127.0.0.1:" + strconv.Itoa(port)}
	client := &http.Client{Timeout: patience, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	res, err := client.Get(page.URL + "/page")
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return res.Status + " " + string(body), err
}

func TestAddGivesWorkingProxy(t *testing.T) {
	t.Parallel()
	// serve must not send its lookups to a proxy of the environment.
	f := newFarm(t, "HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1", "ALL_PROXY=http://127.0.0.1:1")
	r := pfarm(t, f.dir, "add", "US-ny-new-york")
	if r.code != 0 || r.stderr != "" || !strings.Contains(r.stdout, strconv.Itoa(f.first)) || !strings.Contains(r.stdout, "203.0.113.1") {
		t.Fatalf("add = %+v\n%s", r, f.serve.stderr.String())
	}
	rows := f.ls(t)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	wantRow(t, rows[0], row{Port: f.first, State: "online", Location: "us-ny-new-york", ExitIP: "203.0.113.1"})

	password, _ := readJSON(t, filepath.Join(f.dir, "secrets.json"))["proxyPassword"].(string)
	if len(password) < 20 {
		t.Fatalf("proxy password = %q", password)
	}
	for _, scheme := range []string{"socks5", "http"} {
		if got, err := through(scheme, f.first, password); err != nil || got != "200 OK hello /page" {
			t.Errorf("%s: %q, %v", scheme, got, err)
		}
		if got, err := through(scheme, f.first, "wrong"); err == nil && !strings.HasPrefix(got, "407") {
			t.Errorf("%s with a wrong password: %q", scheme, got)
		}
	}

	// Only this Location was discovered, once, with the token of the login.
	var discovered []hmaCall
	for _, c := range f.hma.take() {
		if c.path != geosPath {
			discovered = append(discovered, c)
		}
	}
	if len(discovered) != 1 || discovered[0].path != discoverPath || discovered[0].query != "location_key=US-NY-NEW-YORK" {
		t.Fatalf("calls = %+v", discovered)
	}
	wantHeaders(t, discovered[0], seHeaders(tenant, map[string]string{"Authorization": "Bearer " + accessToken}))

	// The lookup went through the Port, and its name was resolved there.
	if got := f.seen(); !slices.Equal(got, []string{"/first 203.0.113.1"}) {
		t.Errorf("lookups = %v", got)
	}

	// sing-box gets nothing but its standard input.
	run := f.runs(t)[0]
	if !slices.Equal(run.Args, []string{"run", "-c", "stdin"}) {
		t.Errorf("arguments = %v", run.Args)
	}
	for _, v := range run.Env {
		if !strings.HasPrefix(v, "__CF") { // macOS adds this one by itself
			t.Errorf("environment has %q", v)
		}
	}
	if run.Group != run.Pid {
		t.Error("sing-box shares the process group of serve, so Ctrl-C reaches it")
	}
	host, _, _ := net.SplitHostPort(run.Control)
	if host != "127.0.0.1" || len(run.Secret) < 32 {
		t.Errorf("control API at %s, secret of %d characters", run.Control, len(run.Secret))
	}
	for _, s := range []string{password, run.Secret, devicePassword, udid} {
		if strings.Contains(f.serve.stderr.String(), s) {
			t.Errorf("serve log contains %q", s)
		}
	}
}

func TestStoppingServeStopsPorts(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		signal    os.Signal
		behaviour string
		wait      string
	}{
		"interrupt":      {os.Interrupt, "ok", "online"},
		"terminate":      {syscall.SIGTERM, "ok", "online"},
		"connecting":     {os.Interrupt, "silent", "connecting"},
		"ignores SIGINT": {os.Interrupt, "stubborn", "online"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFarm(t, "PFARM_TEST_SPEED=1") // no timeout while connecting
			f.script(t, "203.0.113.1", c.behaviour)
			done := make(chan result, 1)
			go func() { done <- pfarm(t, f.dir, "add", "us-ny-new-york") }()
			f.until(t, c.wait, func(rows []row) bool { return len(rows) == 1 && rows[0].State == c.wait })
			for len(f.runs(t)) == 0 {
				time.Sleep(10 * time.Millisecond)
			}
			pid := f.runs(t)[0].Pid
			if !alive(pid) {
				t.Fatal("sing-box is not running")
			}
			if c.wait == "online" {
				<-done
			}
			if code := f.serve.stop(t, c.signal); code != 0 {
				t.Errorf("exit code %d\n%s", code, f.serve.stderr.String())
			}
			if alive(pid) {
				syscall.Kill(pid, syscall.SIGKILL)
				t.Error("sing-box outlived serve")
			}
			if c.wait != "online" {
				wantFailure(t, <-done, "stopped waiting for Port")
			}

			// Kept, and not started by itself (recovery is not part of this yet).
			f.start(t)
			wantRow(t, f.ls(t)[0], row{Port: f.first, State: "stopped", Location: "us-ny-new-york"})
			if n := len(f.runs(t)); n != 1 {
				t.Errorf("%d starts", n)
			}
		})
	}
}

func TestAddFailures(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		behaviours []string
		want       string
	}{
		"refused":    {[]string{"refused"}, "refused the credentials"},
		"timeout":    {[]string{"silent"}, "no connection within 90 s"},
		"port taken": {[]string{"port-taken"}, "Port number is in use"},
		"crash":      {[]string{"crash"}, "sing-box exited"},
		"no traffic": {[]string{"dead"}, "no traffic passes"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFarm(t)
			f.script(t, "203.0.113.1", c.behaviours...)
			r := pfarm(t, f.dir, "add", "us-ny-new-york")
			wantFailure(t, r, c.want)
			if !strings.Contains(r.stderr, "Port "+strconv.Itoa(f.first)) {
				t.Errorf("the message does not name the Port: %s", r.stderr)
			}
			rows := f.ls(t)
			if len(rows) != 1 || rows[0].State != "failed" || rows[0].Port != f.first || rows[0].ExitIP != "" || !strings.Contains(rows[0].LastError, c.want) {
				t.Errorf("rows = %+v", rows)
			}
			// Stopped, and never tried again: several back-offs' worth of time.
			time.Sleep(500 * time.Millisecond)
			runs := f.runs(t)
			if len(runs) != 1 || alive(runs[0].Pid) {
				t.Errorf("%d starts, still running: %v", len(runs), alive(runs[0].Pid))
			}
			for _, s := range []string{devicePassword, udid} {
				if strings.Contains(r.stderr+rows[0].LastError+f.serve.stderr.String(), s) {
					t.Errorf("%q leaked", s)
				}
			}

			// The failed Port keeps its number and Server.
			if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
				t.Fatalf("second add = %+v", r)
			}
			wantRow(t, f.ls(t)[1], row{Port: f.first + 1, State: "online", Location: "us-ny-new-york", ExitIP: "203.0.113.2"})
		})
	}
}

// An online Port whose sing-box dies is failed, not online for ever.
func TestCrashWhileOnline(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	syscall.Kill(f.runs(t)[0].Pid, syscall.SIGKILL)
	rows := f.until(t, "failed", func(rows []row) bool { return rows[0].State == "failed" })
	if rows[0].ExitIP != "" || !strings.Contains(rows[0].LastError, "sing-box exited") {
		t.Errorf("rows = %+v", rows)
	}
}

func TestExitIPFallback(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	f.breakExitIP("/first", "<html>")
	f.breakExitIP("/second", `{"status":429,"error":{}}`)
	if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 || !strings.Contains(r.stdout, "203.0.113.1") {
		t.Errorf("add = %+v", r)
	}
	if got := f.seen(); !slices.Equal(got, []string{"/first 203.0.113.1", "/second 203.0.113.1", "/third 203.0.113.1"}) {
		t.Errorf("lookups = %v", got)
	}

	// No service answers, but the tunnel works: online, Exit IP unknown.
	f.script(t, "203.0.113.2", "blind")
	if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 || !strings.Contains(r.stdout, "unknown") {
		t.Errorf("add = %+v", r)
	}
	if got := f.ls(t)[1]; got.State != "online" || got.ExitIP != "" || !strings.Contains(got.LastError, "Exit IP is unknown") {
		t.Errorf("row = %+v", got)
	}
	if n := len(f.seen()); n != 3 {
		t.Errorf("%d lookups: one went around the proxy", n)
	}
}

func TestControlPortRace(t *testing.T) {
	t.Parallel()
	f := newFarm(t, "PFARM_TEST_SPEED=5")
	f.script(t, "203.0.113.1", "control-taken", "control-taken", "ok")
	if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	runs := f.runs(t)
	if len(runs) != 3 || runs[0].Control == runs[1].Control || runs[1].Control == runs[2].Control || runs[0].Secret == runs[1].Secret {
		t.Errorf("runs = %+v", runs)
	}
	// Retries are spaced and paid for like any other start.
	wantSpacing(t, runs)
}

// wantSpacing checks the 2 s between starts, at 5 times the speed: 400 ms, of
// which a slow process start-up may hide a part.
func wantSpacing(t *testing.T, runs []run) {
	t.Helper()
	slices.SortFunc(runs, func(a, b run) int { return int(a.At - b.At) })
	for i := 1; i < len(runs); i++ {
		if gap := runs[i].At - runs[i-1].At; gap < 200 {
			t.Errorf("start %d came %d ms after the one before", i+1, gap)
		}
	}
}

func TestAddUnknownLocation(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	for name, want := range map[string][]string{
		"portland":        {"us-me-portland", "us-or-portland"}, // ambiguous
		"us":              {"us-ny-new-york", "us-or-portland"},
		"new york":        {"us-ny-new-york"},
		"us-or":           {"us-or-portland"},
		"us-ny-new-yrok":  {"us-ny-new-york"},
		"Sidney":          {"au-2-sydney"},
		"atlantis":        {"pfarm locations"},
		"zz-1-lost":       {"pfarm locations"}, // known to HMA, but inactive
		"us-xx-gone-gone": {"pfarm locations"},
	} {
		r := pfarm(t, f.dir, "add", name)
		wantFailure(t, r, "no Location is named")
		for _, w := range want {
			if !strings.Contains(r.stderr, w) {
				t.Errorf("%s: %q is missing in %s", name, w, r.stderr)
			}
		}
	}
	if rows := f.ls(t); len(rows) != 0 {
		t.Errorf("rows = %+v", rows)
	}
	for _, c := range f.hma.take() {
		if c.path != geosPath {
			t.Errorf("unexpected call %+v", c)
		}
	}
	// A Location without a Server for us adds nothing either.
	wantFailure(t, pfarm(t, f.dir, "add", "au-2-sydney"), "no free Server")
	if r := pfarm(t, f.dir, "add", "us-or-portland"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	wantFailure(t, pfarm(t, f.dir, "add", "us-or-portland"), "no free Server") // it has one, now in use
	if rows := f.ls(t); len(rows) != 1 {
		t.Errorf("rows = %+v", rows)
	}
	for _, args := range [][]string{{"add"}, {"add", ""}, {"add", "a", "b"}} {
		if r := pfarm(t, f.dir, args...); r.code != 2 {
			t.Errorf("%v = %+v", args, r)
		}
	}
}

func TestAddAtTheSameTime(t *testing.T) {
	t.Parallel()
	f := newFarm(t, "PFARM_TEST_SPEED=5")
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
				t.Errorf("add = %+v", r)
			}
		})
	}
	wg.Wait()
	rows := f.ls(t)
	ips := map[string]bool{}
	for i, r := range rows {
		ips[r.ExitIP] = true
		if r.Port != f.first+i || r.State != "online" {
			t.Errorf("row = %+v", r)
		}
	}
	if len(rows) != 4 || len(ips) != 4 {
		t.Errorf("rows = %+v", rows)
	}
	wantSpacing(t, f.runs(t))
}

func TestAtMostThreeConnecting(t *testing.T) {
	t.Parallel()
	f := newFarm(t, "PFARM_TEST_SPEED=5") // time to look before the first timeout, after 18 s
	var wg sync.WaitGroup
	for i := range 4 {
		f.script(t, fmt.Sprintf("203.0.113.%d", i+1), "silent")
		wg.Go(func() { pfarm(t, f.dir, "add", "us-ny-new-york") })
	}
	count := func(rows []row, state string) (n int) {
		for _, r := range rows {
			if r.State == state {
				n++
			}
		}
		return n
	}
	f.until(t, "three connecting", func(rows []row) bool { return count(rows, "connecting") == 3 })
	time.Sleep(1200 * time.Millisecond) // longer than any gap between starts
	if rows := f.ls(t); count(rows, "connecting") != 3 || count(rows, "queued") != 1 {
		t.Errorf("rows = %+v", rows)
	}
	f.serve.stop(t, os.Interrupt) // ends the waiting clients
	wg.Wait()
}

func TestClientInterrupted(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	f.script(t, "203.0.113.1", "slow")
	add := command(f.dir, "add", "us-ny-new-york")
	if err := add.Start(); err != nil {
		t.Fatal(err)
	}
	f.until(t, "connecting", func(rows []row) bool { return len(rows) == 1 && rows[0].State == "connecting" })
	add.Process.Kill()
	add.Wait()
	f.letGo(t)
	f.until(t, "online", func(rows []row) bool { return rows[0].State == "online" })
}

// The default number, with another program on the first ones. The listener on
// the wildcard address is the trap of desktop spec §6.2.
func TestPortNumbersFrom31001(t *testing.T) {
	t.Parallel()
	f := newFarm(t, "PFARM_TEST_FIRST_PORT=")
	for port, host := range map[string]string{"31001": "0.0.0.0", "31002": "127.0.0.1"} {
		if l, err := net.Listen("tcp4", net.JoinHostPort(host, port)); err == nil {
			defer l.Close()
		} // else someone else has it, which serves as well
	}
	if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	number := f.ls(t)[0].Port
	if number < 31003 || number > 31100 {
		t.Errorf("Port number %d, want the first free one after 31002", number)
	}
}

// Another program takes the number while the Port waits for its turn.
func TestPortNumberTakenWhileQueued(t *testing.T) {
	t.Parallel()
	f := newFarm(t, "PFARM_TEST_SPEED=4")
	f.serve.stop(t, os.Interrupt)
	f.emptyBucket(t) // so that it waits 2.5 s
	f.start(t)
	done := make(chan result, 1)
	go func() { done <- pfarm(t, f.dir, "add", "us-ny-new-york") }()
	// Not with ls, which is slow to start on a busy machine.
	for deadline := time.Now().Add(patience); readJSON(t, filepath.Join(f.dir, "state.json"))["ports"] == nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no Port was added")
		}
	}
	l, err := net.Listen("tcp4", "0.0.0.0:"+strconv.Itoa(f.first))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	wantFailure(t, <-done, "Port number is in use")
	if n := len(f.runs(t)); n != 0 {
		t.Errorf("%d starts: sing-box started on a taken number", n)
	}
}

func TestAttemptsSurviveRestart(t *testing.T) {
	t.Parallel()
	f := newFarm(t, "PFARM_TEST_SPEED=1")
	fullAt := func() time.Time {
		ms, _ := readJSON(t, filepath.Join(f.dir, "state.json"))["attemptsFullAt"].(float64)
		return time.UnixMilli(int64(ms))
	}
	for i := range 3 {
		if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
			t.Fatalf("add = %+v", r)
		}
		f.serve.stop(t, os.Interrupt)
		// Each start put it off by 10 s, from the first one on.
		want := time.UnixMilli(f.runs(t)[0].At).Add(time.Duration(i+1) * 10 * time.Second)
		if d := fullAt().Sub(want).Abs(); d > 3*time.Second {
			t.Errorf("after %d starts the bucket is full at %v, want about %v", i+1, fullAt(), want)
		}
		f.start(t)
	}

	// Used up before the restart: the next start has to wait for a token, which
	// takes 0.5 s at this speed.
	f.serve.stop(t, os.Interrupt)
	f.emptyBucket(t)
	f.env = append(f.env, "PFARM_TEST_SPEED=20")
	f.start(t)
	before := time.Now()
	if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	if waited := time.UnixMilli(f.runs(t)[3].At).Sub(before); waited < 500*time.Millisecond {
		t.Errorf("started after %v without a token", waited)
	}
}

// emptyBucket leaves no attempt for the next serve. The date is far ahead, as
// after the clock was set back; the wait for a token is the same.
func (f *farm) emptyBucket(t *testing.T) {
	t.Helper()
	path := filepath.Join(f.dir, "state.json")
	state := readJSON(t, path)
	state["attemptsFullAt"] = time.Now().Add(1000 * time.Hour).UnixMilli()
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNothingSensitiveOnDisk(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	home := filepath.Dir(f.dir)
	f.serve.stop(t, os.Interrupt)
	f.env = append(f.env, "TMPDIR="+home) // so that a temporary file would show too
	f.start(t)
	secrets := func() (password string) {
		password, _ = readJSON(t, filepath.Join(f.dir, "secrets.json"))["proxyPassword"].(string)
		return password
	}
	scan := func(when string) {
		t.Helper()
		words := []string{"clash_api", "external_controller", "openvpn-client", devicePassword, accessToken, secrets()}
		for _, r := range f.runs(t) {
			words = append(words, r.Secret)
		}
		err := filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() || d.Name() == "secrets.json" {
				return nil // a temporary file may be gone by now
			}
			data, _ := os.ReadFile(path)
			for _, w := range words {
				if strings.Contains(string(data), w) {
					t.Errorf("%s: %s contains %q", when, path, w)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	f.script(t, "203.0.113.1", "slow")
	done := make(chan result, 1)
	go func() { done <- pfarm(t, f.dir, "add", "us-ny-new-york") }()
	f.until(t, "connecting", func(rows []row) bool { return len(rows) == 1 && rows[0].State == "connecting" })
	scan("connecting")
	f.letGo(t)
	if r := <-done; r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	scan("online")

	// Another login keeps the proxy password, which other programs have stored.
	password := secrets()
	if r := login(t, f.dir, licenseKey); r.code != 0 || secrets() != password {
		t.Errorf("login = %+v; the proxy password changed: %v", r, secrets() != password)
	}
	f.serve.stop(t, os.Interrupt)
	scan("stopped")
}

func TestTokenAfterRestart(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	if r := pfarm(t, f.dir, "locations"); r.code != 0 {
		t.Fatalf("locations = %+v", r)
	}
	paths := func() (paths []string) {
		for _, c := range f.hma.take() {
			paths = append(paths, c.path)
		}
		return paths
	}
	paths()
	restart := func() { f.serve.stop(t, os.Interrupt); f.start(t) }
	saved := func() any { return readJSON(t, filepath.Join(f.dir, "secrets.json"))["refreshToken"] }

	// No token in memory: associate again, with the same fingerprint, and save
	// the refresh token before the access token is used.
	restart()
	f.hma.setSession(udid, expiredToken, "refresh-second")
	savedFirst := make(chan any, 1)
	f.hma.setFail(discoverPath, func(w http.ResponseWriter, r *http.Request) {
		savedFirst <- saved()
		w.WriteHeader(503)
	})
	wantFailure(t, pfarm(t, f.dir, "add", "us-ny-new-york"), "network problem")
	if got := paths(); !slices.Equal(got, []string{associatePath, discoverPath}) {
		t.Fatalf("calls = %v", got)
	}
	if got := <-savedFirst; got != "refresh-second" {
		t.Errorf("refresh token at discovery: %v", got)
	}
	if rows := f.ls(t); len(rows) != 0 {
		t.Errorf("rows = %+v", rows)
	}

	// That token has expired, so the next add gets another one, and keeps it.
	f.hma.setFail("", nil)
	f.hma.setSession(udid, accessToken, "refresh-second")
	for i, want := range [][]string{{associatePath, discoverPath}, {discoverPath}} {
		if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
			t.Fatalf("add = %+v", r)
		}
		if got := paths(); !slices.Equal(got, want) {
			t.Errorf("add %d: calls = %v, want %v", i+1, got, want)
		}
	}

	// Another Device: its credentials are not ours.
	restart()
	f.hma.setSession(strings.Replace(udid, "ABAB", "CDCD", 1), accessToken, "refresh-third")
	wantFailure(t, pfarm(t, f.dir, "add", "us-ny-new-york"), "different Device")
	if saved() != "refresh-second" || len(f.ls(t)) != 2 {
		t.Errorf("refresh token = %v, rows = %+v", saved(), f.ls(t))
	}
}

func TestAddNeedsLogin(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	pfarm(t, f.dir, "logout")
	wantFailure(t, pfarm(t, f.dir, "add", "us-ny-new-york"), "pfarm login")
	if rows := f.ls(t); len(rows) != 0 {
		t.Errorf("rows = %+v", rows)
	}
}
