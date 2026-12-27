package engine

// The record of the processes that run, so that a serve can stop what a killed
// one left behind (desktop spec §6.3). It holds no secrets.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/store"
)

// record identifies a process. All of it has to match before the process is
// signalled: an id alone is reused.
type record struct {
	Pid   int    `json:"pid"`
	Exe   string `json:"exe"`
	Start string `json:"start"` // see startTime
}

// errGone says that no process has the id, or only a dead one that its parent
// has not collected yet. Neither holds a port.
var errGone = errors.New("no such process")

// Registry keeps the record file.
type Registry struct {
	path  string
	grace time.Duration // between SIGINT and the hard kill

	mu     sync.Mutex
	old    []record // from an earlier serve, until Reap
	live   map[*os.Process]record
	killed bool
}

// OpenRegistry reads what an earlier serve recorded. Only the holder of the
// state directory's lock may call it.
func OpenRegistry(path string) *Registry {
	r := &Registry{path: path, grace: stopGrace, live: map[*os.Process]record{}}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &r.old)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("cannot read %s, so processes of an earlier run are left alone: %v", path, err)
		r.old = nil
	}
	return r
}

// Reap stops the recorded processes of an earlier serve and returns when they
// are gone, so that their Port numbers are free.
func (r *Registry) Reap() {
	r.mu.Lock()
	defer r.mu.Unlock()
	type orphan struct {
		record
		process *os.Process
	}
	var found []orphan
	var kept []record
	for _, old := range r.old {
		if old.Pid <= 1 || old.Pid == os.Getpid() {
			continue
		}
		// Taken before the check: on Linux it holds a pidfd, so a signal cannot
		// reach a later process with the same id.
		process, err := os.FindProcess(old.Pid)
		ours := false
		if err == nil {
			ours, err = old.matches()
		}
		switch {
		case err != nil:
			log.Printf("cannot tell whether process %d is the sing-box of an earlier run, so it is left alone: %v", old.Pid, err)
			kept = append(kept, old)
		case ours:
			log.Printf("stopping sing-box left by an earlier run (process %d)", old.Pid)
			process.Signal(os.Interrupt)
			found = append(found, orphan{old, process})
		}
	}
	// wait drops the orphans that have ended, for as long as the grace period.
	wait := func() {
		for deadline := time.Now().Add(r.grace); ; time.Sleep(10 * time.Millisecond) {
			found = slices.DeleteFunc(found, func(o orphan) bool {
				start, err := startTime(o.Pid)
				return errors.Is(err, errGone) || err == nil && start != o.Start
			})
			if len(found) == 0 || time.Now().After(deadline) {
				return
			}
		}
	}
	wait()
	for _, o := range found {
		o.process.Kill()
	}
	wait()
	for _, o := range found {
		log.Printf("process %d does not end", o.Pid)
		kept = append(kept, o.record)
	}
	r.old = kept
	if err := r.save(); err != nil {
		log.Printf("cannot write %s: %v", r.path, err)
	}
}

func (old record) matches() (bool, error) {
	// The start time first: the executable of another user's process cannot be
	// read, and need not be when the time already differs.
	start, err := startTime(old.Pid)
	if err == nil && start == old.Start {
		var exe string
		if exe, err = exePath(old.Pid); err == nil {
			return exe == old.Exe, nil
		}
	}
	if errors.Is(err, errGone) {
		err = nil
	}
	return false, err
}

// add records a child that has just been started and not yet waited for.
func (r *Registry) add(process *os.Process) error {
	self, err := exePath(os.Getpid())
	if err != nil {
		return err
	}
	rec := record{Pid: process.Pid}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		rec.Start, err = startTime(rec.Pid)
		if err == nil {
			rec.Exe, err = exePath(rec.Pid)
		}
		if errors.Is(err, errGone) {
			return nil // it has ended and holds nothing
		}
		// Right after the start a system may still describe the parent.
		if err == nil && rec.Exe != self {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cannot identify process %d: %v", rec.Pid, err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.killed {
		return errors.New("pfarm serve is stopping")
	}
	r.live[process] = rec
	if err := r.save(); err != nil {
		delete(r.live, process)
		return err
	}
	return nil
}

// remove forgets a child that has ended.
func (r *Registry) remove(process *os.Process) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, found := r.live[process]; !found {
		return
	}
	delete(r.live, process)
	if err := r.save(); err != nil {
		log.Printf("cannot write %s: %v", r.path, err)
	}
}

// Kill ends every child at once, and accepts no further one.
func (r *Registry) Kill() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.killed = true
	for process := range r.live {
		process.Kill()
	}
}

// save needs mu.
func (r *Registry) save() error {
	all := append([]record{}, r.old...)
	for _, rec := range r.live {
		all = append(all, rec)
	}
	data, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return store.WriteFile(r.path, data)
}

// parseStat takes the state and the start time, in clock ticks since boot, from
// Linux's /proc/<pid>/stat. The command name, in parentheses, may hold anything.
func parseStat(stat []byte) (state, ticks string, err error) {
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	if len(fields) < 20 {
		return "", "", errors.New("unexpected format of /proc stat")
	}
	return string(fields[0]), string(fields[19]), nil // the 3rd and 22nd fields
}
