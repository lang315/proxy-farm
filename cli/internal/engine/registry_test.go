//go:build linux || darwin

package engine

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartTicksFromStat(t *testing.T) {
	// The command name may hold spaces and parentheses; starttime is field 22.
	stat := "4242 (a) R 1 (b c)) S 1 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 987654 1000 1 1"
	state, ticks, err := parseStat([]byte(stat))
	if err != nil || state != "S" || ticks != "987654" {
		t.Errorf("parseStat = %q, %q, %v", state, ticks, err)
	}
	if _, _, err := parseStat([]byte("4242 (x) S 1")); err == nil {
		t.Error("a short line was accepted")
	}
}

// left starts a process as an earlier serve would have, recorded in the file.
// Its channel closes when it has ended.
func left(t *testing.T, path string, ignoreInterrupt bool) (*exec.Cmd, <-chan struct{}) {
	t.Helper()
	script := "exec sleep 60"
	if ignoreInterrupt {
		script = `trap "" INT; ` + script // stays ignored across exec
	}
	cmd := exec.Command("/bin/sh", "-c", script)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	t.Cleanup(func() { cmd.Process.Kill(); <-ended })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if exe, err := exePath(cmd.Process.Pid); err == nil && strings.HasSuffix(exe, "sleep") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sleep did not start")
		}
	}
	if err := OpenRegistry(path).add(cmd.Process); err != nil {
		t.Fatal(err)
	}
	go func() { cmd.Wait(); close(ended) }()
	return cmd, ended
}

func records(t *testing.T, path string) (all []record) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	return all
}

func TestReap(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		ignoreInterrupt bool
		change          func(*record)
		killed          bool
	}{
		"matching":            {killed: true},
		"ignores SIGINT":      {ignoreInterrupt: true, killed: true},
		"another start time":  {change: func(r *record) { r.Start += "1" }},
		"another executable":  {change: func(r *record) { r.Exe += "-other" }},
		"the id of no record": {change: func(r *record) { r.Pid = 0 }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "processes.json")
			_, ended := left(t, path, c.ignoreInterrupt)
			if c.change != nil {
				all := records(t, path)
				c.change(&all[0])
				data, _ := json.Marshal(all)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r := OpenRegistry(path)
			r.grace = 300 * time.Millisecond
			before := time.Now()
			r.Reap()
			if c.ignoreInterrupt && time.Since(before) < r.grace {
				t.Error("killed before the grace period ended")
			}
			select {
			case <-ended:
				if !c.killed {
					t.Error("a process that is not ours was signalled")
				}
			case <-time.After(200 * time.Millisecond):
				if c.killed {
					t.Error("still running")
				}
			}
			if all := records(t, path); len(all) != 0 {
				t.Errorf("records left: %+v", all)
			}
		})
	}
}

func TestRegistryAfterKill(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "processes.json")
	if err := os.WriteFile(path, []byte("not JSON"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := OpenRegistry(path) // a damaged file does not keep serve from starting
	r.Reap()
	r.Kill()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	if err := r.add(cmd.Process); err == nil {
		t.Error("a process was accepted after Kill")
	}
}
