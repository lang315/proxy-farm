package engine

import (
	"bytes"
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

const zombie = 5 // SZOMB in sys/proc.h

// startTime tells processes apart that had the same id: the time of the start,
// to the microsecond.
func startTime(pid int) (string, error) {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return "", errGone
	}
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if errors.Is(err, syscall.EIO) { // an empty answer: it has just ended
		return "", errGone
	}
	if err != nil {
		return "", err
	}
	if info.Proc.P_stat == zombie {
		return "", errGone
	}
	at := info.Proc.P_starttime
	return fmt.Sprintf("%d.%06d", at.Sec, at.Usec), nil
}

// exePath is the path the process was started with: argc, then that path.
func exePath(pid int) (string, error) {
	data, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", err
	}
	if len(data) < 4 {
		return "", errors.New("no arguments")
	}
	exe, _, _ := bytes.Cut(data[4:], []byte{0})
	return string(exe), nil
}
