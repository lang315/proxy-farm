package main_test

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// recorded returns the process ids that serve has on file.
func recorded(t *testing.T, dir string) (pids []int) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "processes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var all []struct{ Pid int }
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		pids = append(pids, r.Pid)
	}
	slices.Sort(pids)
	return pids
}

// killServe ends serve as a crash does, and ends what it leaves behind when the
// test is over.
func (f *farm) killServe(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		for _, r := range f.runs(t) {
			if alive(r.Pid) {
				syscall.Kill(r.Pid, syscall.SIGKILL)
			}
		}
	})
	f.serve.stop(t, syscall.SIGKILL)
}

func states(rows []row) string {
	var all []string
	for _, r := range rows {
		all = append(all, r.State)
	}
	return strings.Join(all, " ")
}

func TestRecoverAfterCrashAndStop(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	if r := pfarm(t, f.dir, "add", "us-ny-new-york", "-n", "3"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	if r := pfarm(t, f.dir, "stop", strconv.Itoa(f.first+1)); r.code != 0 {
		t.Fatalf("stop = %+v", r)
	}
	before := f.ls(t)
	orphans := recorded(t, f.dir)
	if len(orphans) != 2 {
		t.Fatalf("%d records", len(orphans))
	}
	f.killServe(t)
	for _, pid := range orphans {
		if !alive(pid) {
			t.Fatal("no process was left behind: the test proves nothing")
		}
	}

	check := func() {
		t.Helper()
		f.until(t, "as before", func(rows []row) bool { return slices.Equal(rows, before) })
		now := recorded(t, f.dir)
		if len(now) != 2 {
			t.Errorf("records: %v", now)
		}
	}
	f.start(t)
	check()
	for _, pid := range orphans {
		if alive(pid) {
			t.Errorf("orphan %d is still running", pid)
		}
	}
	// Same Number and Server, and no HMA call was needed for that.
	if calls := f.hma.take(); slices.ContainsFunc(calls, func(c hmaCall) bool { return c.path == associatePath }) {
		t.Errorf("calls = %+v", calls)
	}

	// Stopping serve switches nothing off.
	f.serve.stop(t, syscall.SIGTERM)
	if left := recorded(t, f.dir); len(left) != 0 {
		t.Errorf("records after a clean stop: %v", left)
	}
	f.start(t)
	check()
}

// The state directory of a signed-in version 1, as the released pfarm wrote it.
func TestUpgradeFromVersion1(t *testing.T) {
	t.Parallel()
	f := &farm{fakePorts: newFakePorts(t), dir: stateDir(t), hma: newFakeHMA(t), first: 21000 + 50*int(portBlock.Add(1))}
	f.env = []string{"PFARM_TEST_SPEED=20"}
	state := `{"version":1,"fingerprint":"` + strings.Repeat("ab", 32) + `","device":{"tenant":"` + tenant + `","containerId":"` + licenseID + `","udid":"` + udid +
		`","ca":"-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----","credentialsAt":1798500000000},"ports":[{"number":` + strconv.Itoa(f.first) +
		`,"location":"us-ny-new-york","locationKey":"US-NY-NEW-YORK","server":"203.0.113.2","proven":true,"on":true},{"number":` + strconv.Itoa(f.first+1) +
		`,"location":"us-or-portland","locationKey":"US-OR-PORTLAND","server":"198.51.100.1","proven":false,"on":false}],` +
		`"pools":{"US-NY-NEW-YORK":[{"ip":"203.0.113.1","seenAt":1798500000001},{"ip":"203.0.113.2","seenAt":1798500000001,"okAt":1798500000002}],"US-OR-PORTLAND":[{"ip":"198.51.100.1","seenAt":1798500000003}]},"attemptsFullAt":1798500060000}`
	secrets := `{"version":1,"licenseKey":"` + licenseKey + `","devicePassword":"` + devicePassword + `","refreshToken":"` + refreshToken + `","proxyPassword":"PROXYPASSWORD"}`
	if err := os.Mkdir(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"state.json": state, "secrets.json": secrets} {
		if err := os.WriteFile(filepath.Join(f.dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.start(t)
	rows := f.until(t, "online", func(rows []row) bool { return states(rows) == "online stopped" })
	if rows[0].Port != f.first || rows[0].ExitIP != "203.0.113.2" || rows[1].Port != f.first+1 || rows[1].Location != "us-or-portland" {
		t.Errorf("rows = %+v", rows)
	}
	if r := pfarm(t, f.dir, "export"); !strings.HasPrefix(r.stdout, "socks5://pfarm:PROXYPASSWORD@") {
		t.Errorf("export = %+v", r)
	}
	if calls := f.hma.take(); len(calls) != 0 {
		t.Errorf("the upgrade called HMA: %+v", calls)
	}
	f.serve.stop(t, syscall.SIGTERM)
	was, is := map[string]any{}, readJSON(t, filepath.Join(f.dir, "state.json"))
	if err := json.Unmarshal([]byte(state), &was); err != nil {
		t.Fatal(err)
	}
	if is["version"] != 2.0 {
		t.Errorf("version = %v", is["version"])
	}
	for _, key := range []string{"fingerprint", "device", "ports"} {
		if !reflect.DeepEqual(is[key], was[key]) {
			t.Errorf("%s = %v, want %v", key, is[key], was[key])
		}
	}
	if data, err := os.ReadFile(filepath.Join(f.dir, "secrets.json")); err != nil || string(data) != secrets {
		t.Errorf("secrets.json changed: %v", err)
	}
}

func TestRecoveryStaysWithinBucket(t *testing.T) {
	t.Parallel()
	const refill, ports = time.Second, 4
	f := newFarm(t, "PFARM_TEST_SPEED=10")
	if r := pfarm(t, f.dir, "add", "us-ny-new-york", "-n", strconv.Itoa(ports)); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	f.killServe(t)
	restarts := 0
	for end := time.Now().Add(7 * time.Second); time.Now().Before(end); restarts++ {
		f.start(t)
		time.Sleep(700 * time.Millisecond) // long enough for two or three starts
		if restarts%3 == 2 {
			f.serve.stop(t, syscall.SIGTERM)
		} else {
			f.killServe(t)
		}
	}
	runs := f.runs(t)
	slices.SortFunc(runs, func(a, b run) int { return int(a.At - b.At) })
	// The bucket must have been what held them back, or nothing is shown.
	if len(runs) <= 6 || len(runs) >= ports+2*restarts {
		t.Fatalf("%d starts in %d restarts", len(runs), restarts)
	}
	// No span of time holds more than 6 starts and one for each refill. A slow
	// process start-up may hide up to half a refill.
	for i := range runs {
		for j := i + 6; j < len(runs); j++ {
			got, least := time.Duration(runs[j].At-runs[i].At)*time.Millisecond, time.Duration(j-i+1-6)*refill-refill/2
			if got < least {
				t.Errorf("starts %d to %d came within %v, want %v", i+1, j+1, got, least)
			}
		}
	}
}

func TestRecoverUnderLowerLimit(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	if r := pfarm(t, f.dir, "add", "us-ny-new-york", "-n", "3"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	f.serve.stop(t, syscall.SIGTERM)
	before := len(f.runs(t))
	f.args = []string{"--max-ports", "1"}
	f.start(t)
	rows := f.until(t, "one online", func(rows []row) bool { return states(rows) == "online failed failed" })
	if !strings.Contains(rows[1].LastError, "limit of 1") {
		t.Errorf("rows = %+v", rows)
	}
	if r := pfarm(t, f.dir, "export"); strings.Count(r.stdout, "socks5://") != 3 {
		t.Errorf("they were switched off: %+v", r)
	}
	wantFailure(t, pfarm(t, f.dir, "start", strconv.Itoa(f.first+1)), "limit of 1")
	// "all" reports the one that runs as online.
	if r := pfarm(t, f.dir, "start", "all"); r.code != 1 || strings.Count(r.stderr, "limit of 1") != 2 {
		t.Errorf("start all = %+v", r)
	}
	time.Sleep(2 * time.Second) // more than the first back-off
	if got := states(f.ls(t)); got != "online failed failed" {
		t.Errorf("states = %s", got)
	}
	// Not the number of starts: on a busy machine the first may need a second try.
	for _, r := range f.runs(t)[before:] {
		if r.Port != f.first {
			t.Errorf("Port %d was held back and tried by itself", r.Port)
		}
	}
	// A free place can be taken by one of them.
	if r := pfarm(t, f.dir, "stop", strconv.Itoa(f.first)); r.code != 0 {
		t.Fatalf("stop = %+v", r)
	}
	if r := pfarm(t, f.dir, "start", strconv.Itoa(f.first+2)); r.code != 0 {
		t.Fatalf("start = %+v", r)
	}
	wantFailure(t, pfarm(t, f.dir, "start", strconv.Itoa(f.first+1)), "limit of 1")
}

func TestRecoveryThatCannotStart(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	if r := pfarm(t, f.dir, "add", "us-ny-new-york", "-n", "2"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	f.serve.stop(t, syscall.SIGTERM)

	// Another program has one of the numbers. The other Port never connects, and
	// commands are answered all the same.
	f.script(t, "203.0.113.2", "silent")
	l, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(f.first))
	if err != nil {
		t.Fatal(err)
	}
	f.start(t)
	rows := f.until(t, "retrying and connecting", func(rows []row) bool { return states(rows) == "retrying connecting" })
	if rows[0].Port != f.first || !strings.Contains(rows[0].LastError, "Port number is in use") {
		t.Errorf("rows = %+v", rows)
	}
	// It comes back by itself once the number is free.
	l.Close()
	f.until(t, "back", func(rows []row) bool { return rows[0].State == "online" && rows[0].ExitIP == "203.0.113.1" })
	f.serve.stop(t, syscall.SIGTERM)

	// Signed out without the Ports having been switched off.
	if err := os.Remove(filepath.Join(f.dir, "secrets.json")); err != nil {
		t.Fatal(err)
	}
	starts := len(f.runs(t))
	f.start(t)
	rows = f.ls(t)
	if states(rows) != "failed failed" || !strings.Contains(rows[0].LastError, "pfarm login") {
		t.Errorf("rows = %+v", rows)
	}
	time.Sleep(500 * time.Millisecond)
	if n := len(f.runs(t)); n != starts {
		t.Errorf("%d starts without a login", n-starts)
	}
}

func TestSecondSignalKillsAtOnce(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	f.script(t, "203.0.113.1", "stubborn")
	if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
		t.Fatalf("add = %+v", r)
	}
	pid := f.runs(t)[0].Pid
	if err := f.serve.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(patience); !strings.Contains(f.serve.stderr.String(), "stopping"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("serve does not say that it is stopping")
		}
	}
	before := time.Now()
	code := f.serve.stop(t, os.Interrupt)
	if took := time.Since(before); code != 0 || took > 4*time.Second {
		t.Errorf("exit code %d after %v", code, took)
	}
	if alive(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Error("sing-box outlived serve")
	}
	if left := recorded(t, f.dir); len(left) != 0 {
		t.Errorf("records: %v", left)
	}
}
