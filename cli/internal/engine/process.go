package engine

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/redact"
)

const stopGrace = 6 * time.Second

// Process is one running sing-box. It never exits by itself when a Server
// refuses it or does not answer: the caller watches the channels and stops it.
type Process struct {
	cmd                                     *exec.Cmd
	established, refused, reconnected, done chan struct{}

	// Written by the goroutine that reads the log, and safe to read after done.
	up, denied, again bool
	line              []byte
	fatal             string
	takenPort         int
}

// Start checks the config and runs `sing-box run` with it on standard input.
// The process is in the registry before it gets the config: if serve dies before
// that, sing-box reads an empty standard input and ends by itself.
func Start(bin string, config []byte, registry *Registry) (*Process, error) {
	if err := check(config); err != nil {
		return nil, err
	}
	p := &Process{
		cmd:         exec.Command(bin, "run", "-c", "stdin"),
		established: make(chan struct{}), refused: make(chan struct{}),
		reconnected: make(chan struct{}), done: make(chan struct{}),
	}
	p.cmd.Env = []string{} // nothing of serve's environment concerns it
	p.cmd.Stdout, p.cmd.Stderr = p, p
	p.cmd.SysProcAttr = ownGroup() // Ctrl-C is for serve, which then stops it
	p.cmd.WaitDelay = time.Second
	stdin, err := p.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := p.cmd.Start(); err != nil {
		return nil, fmt.Errorf("cannot start sing-box: %w", err)
	}
	if err := registry.add(p.cmd.Process); err != nil {
		p.cmd.Process.Kill()
		p.cmd.Wait()
		return nil, fmt.Errorf("cannot record sing-box: %w", err)
	}
	go func() {
		p.cmd.Wait() // returns once the whole log has been read
		registry.remove(p.cmd.Process)
		p.read(p.line)
		close(p.done)
	}()
	go func() {
		stdin.Write(config) // fails only if the process ends, which Done reports
		stdin.Close()
	}()
	return p, nil
}

// Established is closed once the tunnel is up.
func (p *Process) Established() <-chan struct{} { return p.established }

// Refused is closed when the Server rejects the credentials.
func (p *Process) Refused() <-chan struct{} { return p.refused }

// Reconnected is closed when the tunnel had ended and sing-box brought it up
// again. It does so as often as once a second, which no attempt token pays for.
func (p *Process) Reconnected() <-chan struct{} { return p.reconnected }

// Done is closed when the process has exited.
func (p *Process) Done() <-chan struct{} { return p.done }

// TakenPort is the local port that sing-box could not listen on, or 0. Call it
// after Done.
func (p *Process) TakenPort() int { return p.takenPort }

// ExitReason describes the exit without any secret. Call it after Done.
func (p *Process) ExitReason() string {
	if p.fatal != "" {
		return p.fatal
	}
	return p.cmd.ProcessState.String()
}

// Stop ends the process and returns when it is gone.
func (p *Process) Stop() {
	p.cmd.Process.Signal(os.Interrupt) // fails harmlessly after the exit
	select {
	case <-p.done:
	case <-time.After(stopGrace):
		p.cmd.Process.Kill()
		<-p.done
	}
}

// Write takes sing-box's log. exec calls it from one goroutine.
func (p *Process) Write(data []byte) (int, error) {
	p.line = append(p.line, data...)
	for {
		line, rest, found := bytes.Cut(p.line, []byte("\n"))
		if !found {
			break
		}
		p.read(line)
		p.line = rest
	}
	if len(p.line) > 64<<10 {
		p.line = nil
	}
	return len(data), nil
}

var bindError = regexp.MustCompile(`listen tcp\d?\s+\S*:(\d+):\s*bind:\s*address already in use`)

// read takes the signals of desktop spec §6.4 from a log line, and "tunnel
// re-established to", which sing-box 1.14.2 writes for each later session. The
// log also names every site the user visits, so only a fatal line is kept.
func (p *Process) read(raw []byte) {
	line := redact.String(string(raw))
	switch {
	case strings.Contains(line, "authentication failed: terminal"):
		if !p.denied {
			p.denied = true
			close(p.refused)
		}
	case strings.Contains(line, "tunnel established to"):
		if !p.up {
			p.up = true
			close(p.established)
		}
	case strings.Contains(line, "tunnel re-established to"):
		if !p.again {
			p.again = true
			close(p.reconnected)
		}
	case strings.Contains(line, "FATAL") || strings.HasPrefix(line, "panic:"):
		p.fatal = strings.TrimSpace(line)
		if m := bindError.FindStringSubmatch(line); m != nil {
			p.takenPort, _ = strconv.Atoi(m[1])
		}
	}
}
