package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func wantFailure(t *testing.T, r result, stderr string) {
	t.Helper()
	if r.code == 0 || r.stdout != "" || !strings.Contains(r.stderr, stderr) {
		t.Errorf("want failure mentioning %q on stderr, got %+v", stderr, r)
	}
}

func TestLsWithoutServe(t *testing.T) {
	t.Parallel()
	dir := stateDir(t)
	wantFailure(t, pfarm(t, dir, "ls"), "pfarm serve is not running")
	wantFailure(t, pfarm(t, dir, "ls", "--json"), "pfarm serve is not running")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("ls created the state directory: %v", err)
	}
}

func TestServeAnswersLsAndStopsOnSignal(t *testing.T) {
	t.Parallel()
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			t.Parallel()
			dir := stateDir(t)
			s := startServe(t, command(dir, "serve"))

			table := pfarm(t, dir, "ls")
			if got := strings.Fields(table.stdout); table.code != 0 || strings.Join(got, " ") != "PORT STATE LOCATION EXIT IP NEXT ATTEMPT LAST ERROR" {
				t.Errorf("ls = %+v", table)
			}
			list := pfarm(t, dir, "ls", "--json")
			var ports []any
			if err := json.Unmarshal([]byte(list.stdout), &ports); err != nil || list.code != 0 || ports == nil || len(ports) != 0 {
				t.Errorf("ls --json = %+v (%v)", list, err)
			}

			select {
			case <-s.exited:
				t.Fatal("serve did not stay in the foreground")
			default:
			}
			if code := s.stop(t, sig); code != 0 {
				t.Errorf("exit code %d\n%s", code, s.stderr.String())
			}
			if out := s.stdout.String(); out != "" {
				t.Errorf("serve wrote to stdout: %q", out)
			}
			if _, err := os.Stat(filepath.Join(dir, "pfarm.sock")); !os.IsNotExist(err) {
				t.Errorf("socket left behind: %v", err)
			}
			wantFailure(t, pfarm(t, dir, "ls"), "pfarm serve is not running")
		})
	}
}

func TestOnlyOneServe(t *testing.T) {
	t.Parallel()
	dir := stateDir(t)
	first := startServe(t, command(dir, "serve"))
	wantFailure(t, pfarm(t, dir, "serve"), "already running")
	if r := pfarm(t, dir, "ls"); r.code != 0 {
		t.Errorf("first serve no longer answers: %+v", r)
	}

	first.stop(t, os.Kill) // a crash leaves the lock file and the socket behind
	if _, err := os.Stat(filepath.Join(dir, "pfarm.sock")); err != nil {
		t.Fatalf("expected a stale socket: %v", err)
	}
	wantFailure(t, pfarm(t, dir, "ls"), "pfarm serve is not running")
	startServe(t, command(dir, "serve"))
	if r := pfarm(t, dir, "ls"); r.code != 0 {
		t.Errorf("ls after restart: %+v", r)
	}
}

func TestPermissions(t *testing.T) {
	t.Parallel()
	dir := stateDir(t)
	startServe(t, command(dir, "serve"))
	for name, want := range map[string]os.FileMode{"": 0o700, "pfarm.sock": 0o600, "state.json": 0o600, "lock": 0o600} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%q mode %o, want %o", name, got, want)
		}
	}
}

func TestOpenStateDirRefused(t *testing.T) {
	t.Parallel()
	dir := stateDir(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	wantFailure(t, pfarm(t, dir, "serve"), "chmod 700")
	wantFailure(t, login(t, dir, licenseKey), "chmod 700")
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o755 {
		t.Error("serve changed the mode of a directory it did not create")
	}
}

func TestUnknownStateVersion(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{"newer": `{"version":99,"ports":[1]}`, "garbage": "not json"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := stateDir(t)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "state.json")
			if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			wantFailure(t, pfarm(t, dir, "serve"), "left untouched")
			if got, err := os.ReadFile(file); err != nil || string(got) != content {
				t.Errorf("state.json = %q, %v", got, err)
			}
		})
	}
}

func TestSocketPathTooLong(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(stateDir(t), strings.Repeat("x", 100))
	wantFailure(t, pfarm(t, dir, "serve"), "set PFARM_STATE_DIR to a shorter")
	wantFailure(t, pfarm(t, dir, "ls"), "set PFARM_STATE_DIR to a shorter")
}

func TestUsage(t *testing.T) {
	t.Parallel()
	dir := stateDir(t)
	if r := pfarm(t, dir, "help"); r.code != 0 || !strings.Contains(r.stdout, "serve") {
		t.Errorf("help = %+v", r)
	}
	for _, args := range [][]string{nil, {"bogus"}, {"ls", "extra"}, {"ls", "--bogus"}, {"serve", "extra"}} {
		if r := pfarm(t, dir, args...); r.code != 2 || r.stdout != "" || r.stderr == "" {
			t.Errorf("pfarm %v = %+v", args, r)
		}
	}
}

// As under nohup.
func TestIgnoredHangup(t *testing.T) {
	t.Parallel()
	dir := stateDir(t)
	cmd := command(dir, "serve")
	cmd.Args = append([]string{"sh", "-c", `trap "" HUP; exec "$0" "$@"`, cmd.Path}, cmd.Args[1:]...)
	cmd.Path = "/bin/sh"
	s := startServe(t, cmd)
	if err := s.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.exited:
		t.Fatalf("serve ended:\n%s", s.stderr.String())
	case <-time.After(300 * time.Millisecond):
	}
	if r := pfarm(t, dir, "ls"); r.code != 0 {
		t.Errorf("ls = %+v", r)
	}
}
