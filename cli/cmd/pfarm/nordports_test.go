package main_test

// NordVPN Ports beside HMA's, against the fake sing-box.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	hanoi  = "nordvpn:vn-hanoi"
	hcmc   = "nordvpn:vn-ho-chi-minh-city"
	brazil = "nordvpn:br-sao-paulo"
)

// The Servers of the recorded list that can be used.
var hanoiServers, hcmcServers = []string{"192.0.2.1", "192.0.2.3"}, []string{"198.51.100.45", "198.51.100.111", "198.51.100.67"}

func newNordFarm(t *testing.T, speed string) (*farm, *fakeNord) {
	t.Helper()
	nord := newFakeNord(t)
	f := newFarm(t, "PFARM_TEST_NORDVPN_URL="+nord.url, "PFARM_TEST_SPEED="+speed)
	if r := loginNord(t, f.dir, nordToken); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	return f, nord
}

// nordRuns returns the starts with a NordLynx tunnel.
func (f *farm) nordRuns(t *testing.T) (runs []run) {
	t.Helper()
	for _, r := range f.runs(t) {
		if r.Config != nil {
			runs = append(runs, r)
		}
	}
	return runs
}

// wantKeyHidden checks that the key is in secrets.json only, and that serve has not
// shown it in any form.
func (f *farm) wantKeyHidden(t *testing.T, said ...string) {
	t.Helper()
	if found := filesWith(t, f.dir, nordKey); !slices.Equal(found, []string{"secrets.json"}) {
		t.Errorf("the key is in %v", found)
	}
	raw, err := base64.StdEncoding.DecodeString(nordKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append(said, f.serve.stderr.String()) {
		if strings.Contains(s, nordKey) || strings.Contains(s, hex.EncodeToString(raw)) {
			t.Errorf("the key was shown:\n%s", s)
		}
	}
}

func TestNordPorts(t *testing.T) {
	t.Parallel()
	f, nord := newNordFarm(t, "8") // 30 s become 3.75 s
	number := func(i int) string { return strconv.Itoa(f.first + i) }
	nord.take()
	f.mu.Lock()
	f.exits[hanoiServers[0]] = "192.0.2.77" // NordVPN's Exit IP is not the Server's address
	f.mu.Unlock()
	ok(t, f, "add", ny)
	ok(t, f, "add", hanoi, "-n", "2")
	ok(t, f, "add", hcmc, "-n", "2")
	rows := f.ls(t)
	wantRow(t, rows[0], row{Port: f.first, State: "online", Location: ny, ExitIP: "203.0.113.1"})
	wantRow(t, rows[1], row{Port: f.first + 1, State: "online", Location: hanoi, ExitIP: "192.0.2.77"})
	wantRow(t, rows[2], row{Port: f.first + 2, State: "online", Location: hanoi, ExitIP: hanoiServers[1]})
	if calls := nord.take(); !slices.Equal(calls, []string{"/v1/servers"}) {
		t.Errorf("calls = %v", calls)
	}
	wantSpacing(t, f.runs(t))

	// The tunnel leads to the Server, with its key and the user's.
	var config struct{ Endpoints []object }
	first := f.nordRuns(t)[0]
	if err := json.Unmarshal(first.Config, &config); err != nil || len(config.Endpoints) != 1 {
		t.Fatalf("config: %+v, %v", config, err)
	}
	e := config.Endpoints[0]
	peer := e["peers"].([]any)[0].(map[string]any)
	if e["private_key"] != nordKey || peer["address"] != first.Server || !slices.Contains(hanoiServers, first.Server) || !strings.HasPrefix(peer["public_key"].(string), "AAAA") {
		t.Errorf("endpoint = %v", e)
	}

	// One password and one kind of URL for all.
	password, _ := readJSON(t, filepath.Join(f.dir, "secrets.json"))["proxyPassword"].(string)
	exported := f.export(t)
	for i, p := range exported {
		if p.URL != fmt.Sprintf("socks5://pfarm:%s@127.0.0.1:%d", password, f.first+i) {
			t.Errorf("export = %+v", p)
		}
	}
	if got, err := through("socks5", f.first+1, password); err != nil || got != "200 OK hello /page" || len(exported) != 5 {
		t.Errorf("through the proxy: %q, %v; %d exported", got, err, len(exported))
	}

	// At most 6, of 12.
	r := pfarm(t, f.dir, "add", hcmc)
	if r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	wantFailure(t, pfarm(t, f.dir, "add", hanoi), "known, including those that did not answer lately)")
	ok(t, f, "add", brazil)
	wantFailure(t, pfarm(t, f.dir, "add", brazil), "the limit of 6 NordVPN Ports")

	ok(t, f, "stop", number(1))
	wantRow(t, f.ls(t)[1], row{Port: f.first + 1, State: "stopped", Location: hanoi})
	ok(t, f, "start", number(1))
	wantRow(t, f.ls(t)[1], row{Port: f.first + 1, State: "online", Location: hanoi, ExitIP: "192.0.2.77"})
	ok(t, f, "rm", number(6))
	before := f.ls(t)
	if states(before) != "online online online online online online" {
		t.Fatalf("rows = %+v", before)
	}

	// All of them come back, with the Servers' keys from the state file. The proven
	// key is not counted again.
	f.serve.stop(t, syscall.SIGTERM)
	if n := len(f.running(t)); n != 0 {
		t.Errorf("%d processes after serve", n)
	}
	f.wantKeyHidden(t)
	// Nor is NordVPN's list needed for that.
	if err := os.Remove(filepath.Join(f.dir, "nordvpn-servers.json")); err != nil {
		t.Fatal(err)
	}
	nord.setDown(true)
	nord.take()
	started := len(f.runs(t))
	f.start(t)
	f.until(t, "as before", func(rows []row) bool { return slices.Equal(rows, before) })
	if calls := nord.take(); len(calls) != 0 {
		t.Errorf("calls = %v", calls)
	}
	wantSpacing(t, f.runs(t)[started:])
	key := f.nordKey(t)
	if key["proven"] != true || key["attempts"] != nil {
		t.Errorf("key = %v", key)
	}
	f.wantKeyHidden(t)
}

// nordKey is the one record there is of a key on disk.
func (f *farm) nordKey(t *testing.T) map[string]any {
	t.Helper()
	keys, _ := readJSON(t, filepath.Join(f.dir, "state.json"))["nordKeys"].(map[string]any)
	if len(keys) != 1 {
		t.Fatalf("keys = %v", keys)
	}
	for _, key := range keys {
		return key.(map[string]any)
	}
	return nil
}

func TestNordKeyLockout(t *testing.T) {
	t.Parallel()
	f, _ := newNordFarm(t, "20") // 30 s become 1.5 s
	number := func(i int) string { return strconv.Itoa(f.first + i) }
	const locked = "stopped to protect your NordVPN account"
	for _, s := range hcmcServers {
		f.script(t, s, "silent")
	}
	attempts := func() any {
		key := f.nordKey(t)
		return key["attempts"]
	}

	// serve is killed in the middle of the first attempts: they count.
	add := command(f.dir, "add", hcmc, "-n", "2")
	if err := add.Start(); err != nil {
		t.Fatal(err)
	}
	f.until(t, "connecting", func([]row) bool { return len(f.nordRuns(t)) == 2 })
	f.killServe(t)
	add.Wait()
	if attempts() != 2.0 || len(f.nordRuns(t)) != 2 {
		t.Fatalf("%v attempts on file, %d runs", attempts(), len(f.nordRuns(t)))
	}
	f.start(t)
	rows := f.until(t, "locked", func(rows []row) bool { return states(rows) == "failed failed" })
	for _, r := range rows {
		if !strings.Contains(r.LastError, locked) || !r.NextAttempt.IsZero() {
			t.Errorf("row = %+v", r)
		}
	}
	runs := f.nordRuns(t)
	if len(runs) != 3 || len(f.running(t)) != 0 {
		t.Fatalf("%d runs, running %v", len(runs), f.running(t))
	}
	add2 := pfarm(t, f.dir, "add", hanoi, "-n", "2")
	wantFailure(t, add2, "nothing was added")
	if !strings.Contains(add2.stderr, locked) {
		t.Errorf("add = %+v", add2)
	}

	// HMA goes on, and nothing of NordVPN starts, also after another restart.
	ok(t, f, "add", ny)
	f.serve.stop(t, syscall.SIGTERM)
	f.start(t)
	f.until(t, "locked beside HMA", func(rows []row) bool { return states(rows) == "failed failed online" })
	time.Sleep(3 * time.Second) // two of the first back-offs
	if n := len(f.nordRuns(t)); n != 3 {
		t.Errorf("%d runs", n)
	}

	// The user allows one, for all Ports together. It ends within its time.
	r := pfarm(t, f.dir, "start", "all")
	if r.code != 1 || strings.Count(r.stderr, locked) != 2 || !strings.Contains(r.stdout, "Port "+number(2)+" is online") {
		t.Errorf("start all = %+v", r)
	}
	// 30 s, not HMA's 90, which are 4.5 s here.
	runs = f.nordRuns(t)
	if took := time.Since(time.UnixMilli(runs[len(runs)-1].At)); took < 1400*time.Millisecond || took > 4*time.Second {
		t.Errorf("the attempt took %v", took)
	}
	if len(runs) != 4 || len(f.running(t)) != 1 {
		t.Errorf("%d runs, running %v", len(runs), f.running(t))
	}
	// So does rotate, on another Server.
	wantFailure(t, pfarm(t, f.dir, "rotate", number(1)), "was moved to another Server but is not online there: no connection within 30 s: no traffic passes through the tunnel; "+locked)
	runs = f.nordRuns(t)
	held := func(r run) bool { return r.Port == f.first+1 && r.Server == runs[len(runs)-1].Server }
	if len(runs) != 5 || runs[4].Port != f.first+1 || slices.ContainsFunc(runs[:4], held) || states(f.ls(t)) != "failed failed online" {
		t.Errorf("%d runs, the last one %+v; %+v", len(runs), runs[len(runs)-1], f.ls(t))
	}
	if r := loginNord(t, f.dir, nordKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	f.until(t, "locked again", func(rows []row) bool { return len(f.nordRuns(t)) == 6 && states(rows) == "failed failed online" })

	// A sing-box that quotes the key and ends has cost the attempt too.
	for _, s := range hcmcServers {
		f.script(t, s, "crash")
	}
	r = pfarm(t, f.dir, "start", number(0))
	wantFailure(t, r, "sing-box exited")
	if !strings.Contains(r.stderr, "[redacted]") || !strings.Contains(r.stderr, locked) {
		t.Errorf("start = %+v", r)
	}
	f.wantKeyHidden(t, r.stderr, pfarm(t, f.dir, "ls").stdout)
	if n := len(f.nordRuns(t)); n != 7 {
		t.Errorf("%d runs", n)
	}

	// The cause is gone: the other Port follows by itself.
	for _, s := range hcmcServers {
		f.script(t, s, "ok")
	}
	ok(t, f, "start", number(1))
	f.until(t, "online", func(rows []row) bool { return states(rows) == "online online online" })
	if attempts() != nil {
		t.Errorf("%v attempts on file", attempts())
	}
	f.wantKeyHidden(t)
}

func TestNordRotate(t *testing.T) {
	t.Parallel()
	f, nord := newNordFarm(t, "20")
	first, second, third := strconv.Itoa(f.first), strconv.Itoa(f.first+1), strconv.Itoa(f.first+2)
	exit := func(server, ip string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.exits[server] = ip
	}
	starts := func(want int) {
		t.Helper()
		if n := len(f.nordRuns(t)); n != want {
			t.Errorf("%d starts, want %d", n, want)
		}
	}
	rotated := func(want string, args ...string) {
		t.Helper()
		if got := ok(t, f, append([]string{"rotate", first}, args...)...); got != "Port "+first+" is online in "+want+"\n" {
			t.Errorf("rotate = %q, want %q", got, want)
		}
	}
	ok(t, f, "add", hanoi)
	nord.take()
	rotated(hanoi + ", Exit IP 192.0.2.3 (was 192.0.2.1)")

	// Another Server with the same Exit IP is no success, and is not tried again; the
	// same Server with another one is.
	exit(hanoiServers[0], "192.0.2.3")
	wantFailure(t, pfarm(t, f.dir, "rotate", first), "is online on another Server, but its Exit IP is still 192.0.2.3")
	starts(3)
	exit(hanoiServers[1], "192.0.2.50")
	rotated(hanoi + ", Exit IP 192.0.2.50 (was 192.0.2.3)")

	// The Location is full: only --same-country leaves it, without a request.
	exit(hanoiServers[0], "192.0.2.51")
	ok(t, f, "add", hanoi)
	wantFailure(t, pfarm(t, f.dir, "rotate", first), hanoi+" has no other free Server at the moment; Port "+first+" is left as it is")
	starts(5)
	rotated(hcmc+", Exit IP 198.51.100.45 (was 192.0.2.50)", "--same-country")
	if calls := nord.take(); len(calls) != 0 {
		t.Errorf("calls = %v", calls)
	}

	// The new Server is dead: the Port leaves it for the one that worked last.
	f.script(t, hcmcServers[1], "silent")
	wantFailure(t, pfarm(t, f.dir, "rotate", first), "is not online there: no connection within 30 s")
	f.until(t, "failed over", func(rows []row) bool { return rows[0].State == "online" && rows[0].ExitIP == hcmcServers[0] })

	// The list is old and NordVPN is down: a rotation asks once, for all it does.
	ok(t, f, "add", brazil)
	f.serve.stop(t, syscall.SIGTERM) // it has the list in memory too
	list := filepath.Join(f.dir, "nordvpn-servers.json")
	data, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, regexp.MustCompile(`"fetchedAt":\d+`).ReplaceAll(data, []byte(`"fetchedAt":1`)), 0o600); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	f.until(t, "online again", func(rows []row) bool { return states(rows) == "online online online" })
	nord.setDown(true)
	wantFailure(t, pfarm(t, f.dir, "rotate", third, "--same-country"), "is the only Location of its country; Port "+third+" is left as it is")
	ok(t, f, "rotate", second) // to the Server that the first Port left
	if calls := nord.take(); !slices.Equal(calls, []string{"/v1/servers"}) {
		t.Errorf("calls = %v", calls)
	}
	if rows := f.ls(t); states(rows) != "online online online" || rows[0].Location != hcmc || rows[1].Location != hanoi {
		t.Errorf("rows = %+v", rows)
	}
}
