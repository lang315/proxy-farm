package main_test

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A Port leaves a Server that refuses it, then one whose Exit IP another Port
// has. What it learned outlives serve.
func TestFailover(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	f.script(t, "203.0.113.2", "refused")
	f.mu.Lock()
	f.exits["203.0.113.3"] = "203.0.113.1"
	f.mu.Unlock()
	ok(t, f, "add", ny)
	wantFailure(t, pfarm(t, f.dir, "add", ny), "refused the credentials; another Server is next")
	f.until(t, "the same Exit IP", func(rows []row) bool {
		return rows[1].State == "retrying" && strings.Contains(rows[1].LastError, "the same as that of Port "+strconv.Itoa(f.first))
	})
	want := []row{{Port: f.first, State: "online", Location: ny, ExitIP: "203.0.113.1"}, {Port: f.first + 1, State: "online", Location: ny, ExitIP: "203.0.113.4"}}
	isWant := func(rows []row) bool { return slices.Equal(rows, want) }
	f.until(t, "on the last Server", isWant)
	tried := func() (servers []string) {
		for _, r := range f.runs(t) {
			servers = append(servers, strings.TrimPrefix(r.Server, "203.0.113."))
		}
		return servers
	}
	if got := tried(); !slices.Equal(got, []string{"1", "2", "3", "4"}) {
		t.Errorf("tried %v", got)
	}
	f.serve.stop(t, os.Interrupt)
	f.start(t)
	f.until(t, "as before", isWant)
	ok(t, f, "stop", "all")
	// .1 and .4 are the ones that worked, .3 is not known to be bad after the
	// restart, and .2 is still refused.
	if r := pfarm(t, f.dir, "add", ny, "-n", "4"); r.code != 1 || !strings.Contains(r.stderr, "added 3 of 4") {
		t.Errorf("add = %+v", r)
	}
	if got := tried(); slices.Contains(got[4:], "2") {
		t.Errorf("tried %v: the refusal was forgotten", got)
	}
	ok(t, f, "rm", "all")

	// The only Server of a Location refuses.
	f.script(t, "198.51.100.1", "refused", "ok")
	wantFailure(t, pfarm(t, f.dir, "add", "us-or-portland"), "no other free Server")
	number := strconv.Itoa(f.first)
	wantFailure(t, pfarm(t, f.dir, "start", number), "no other free Server")
	if r := f.ls(t)[0]; r.State != "failed" || !strings.Contains(r.LastError, "refused the credentials") {
		t.Errorf("row = %+v", r)
	}
	ok(t, f, "stop", number)
	r := pfarm(t, f.dir, "start", number)
	wantFailure(t, r, "was not started: the Server refused the credentials")
	if r := f.ls(t)[0]; r.State != "stopped" {
		t.Errorf("row = %+v", r)
	}
	// Another login brings new credentials, for which it gets a new chance.
	if r := login(t, f.dir, licenseKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	ok(t, f, "start", number)
	pools, _ := readJSON(t, filepath.Join(f.dir, "state.json"))["pools"].(map[string]any)
	if len(pools) != 2 {
		t.Errorf("pools = %v", pools)
	}
}
