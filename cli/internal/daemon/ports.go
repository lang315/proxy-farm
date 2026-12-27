package daemon

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/pace"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

const (
	proxyUser      = "pfarm"
	listenAddress  = "127.0.0.1"
	firstPort      = 31001
	connectTimeout = 90 * time.Second

	// Tries when another program keeps taking the control API's port.
	controlPortTries = 5
)

// The states of a Port.
const (
	stateQueued     = "queued"
	stateConnecting = "connecting"
	stateVerifying  = "verifying"
	stateOnline     = "online"
	stateFailed     = "failed"
	stateStopped    = "stopped"
)

// Why a Port failed.
var (
	errRefused     = errors.New("the Server refused the credentials")
	errTimeout     = fmt.Errorf("no connection within %.0f s: the Server does not answer", connectTimeout.Seconds())
	errPortTaken   = errors.New("the Port number is in use by another program")
	errControlPort = errors.New("the port of the control API was taken")
	errExited      = errors.New("sing-box exited")
)

type AddRequest struct {
	Location string `json:"location"`
	Count    int    `json:"count"`
}

type AddResult struct {
	Ports []Outcome `json:"ports"`
	// Short says why fewer Ports were added than asked for; empty otherwise.
	Short string `json:"short,omitempty"`
}

// Outcome is a Port that a command waited for.
type Outcome struct {
	Port
	// Problem says why the Port is not online; empty if it is.
	Problem string `json:"problem,omitempty"`
}

// Port is one row of `ls`.
type Port struct {
	Number    int    `json:"port"`
	State     string `json:"state"`
	Location  string `json:"location"`
	ExitIP    string `json:"exitIp"`
	LastError string `json:"lastError"`
}

// ports owns the sing-box processes. What must survive a restart is in
// account.state.Ports.
type ports struct {
	account   *account
	locations *locations
	bin       string
	services  []string
	first     int
	limit     int // of Ports that are switched on
	timeout   time.Duration
	starts    *pace.Starts

	// ctx ends when serve stops, not when the client of an `add` goes away.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // one for each running Port

	// live holds the latest run of each Port number; guarded by account.mu.
	// Entries stay after rm, so that a new Port with the number waits for the old
	// process to be gone.
	live map[int]*live
}

// live is one run of a Port, from a start to a failure or a stop. Its state,
// exitIP and lastError are guarded by account.mu.
type live struct {
	state, exitIP, lastError string
	ctx                      context.Context
	cancel                   context.CancelFunc
	// settled is closed when the Port is online for the first time or has ended.
	// done is closed when the run has ended and its process is gone.
	settled, done chan struct{}
}

// running says whether the run has a process or is on its way to one.
func (l *live) running() bool {
	return l != nil && l.ctx.Err() == nil && l.state != stateFailed && l.state != stateStopped
}

func newPorts(ctx context.Context, a *account, l *locations, bin string, limit int, o Options) *ports {
	speed := cmp.Or(o.Speed, 1)
	p := &ports{
		account: a, locations: l, bin: bin,
		services: engine.ExitIPServices,
		limit:    limit,
		first:    cmp.Or(o.FirstPort, firstPort),
		timeout:  connectTimeout / time.Duration(speed),
		live:     map[int]*live{},
	}
	if o.ExitIPServices != nil {
		p.services = o.ExitIPServices
	}
	p.ctx, p.cancel = context.WithCancel(ctx)
	p.starts = pace.NewStarts(speed, time.UnixMilli(a.state.AttemptsFullAt), func(fullAt time.Time) error {
		a.mu.Lock()
		defer a.mu.Unlock()
		next := a.state
		next.AttemptsFullAt = fullAt.UnixMilli()
		return a.save(next)
	})
	return p
}

// close stops every process and returns when they are gone.
func (p *ports) close() {
	p.cancel()
	// Taking the lock once waits for a create that has passed its check of ctx,
	// so that wg counts its Port.
	p.set(func() {})
	p.wg.Wait()
}

func (p *ports) list(context.Context, struct{}) ([]Port, error) {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	rows := []Port{}
	for _, port := range p.account.state.Ports {
		rows = append(rows, p.row(port))
	}
	slices.SortFunc(rows, func(a, b Port) int { return cmp.Compare(a.Number, b.Number) })
	return rows, nil
}

// row needs account.mu.
func (p *ports) row(port store.Port) Port {
	row := Port{Number: port.Number, Location: port.Location, State: stateStopped}
	if l := p.live[port.Number]; l != nil && port.On {
		row.State, row.ExitIP, row.LastError = l.state, l.exitIP, l.lastError
	}
	return row
}

// add creates up to in.Count Ports in one Location and waits until each is
// online or has failed. A failed Port stays in the list. Once created, a Port no
// longer depends on ctx.
func (p *ports) add(ctx context.Context, in AddRequest) (AddResult, error) {
	if in.Count < 1 {
		return AddResult{}, errors.New("the number of Ports must be at least 1")
	}
	location, err := p.locations.find(ctx, in.Location)
	if err != nil {
		return AddResult{}, err
	}
	token, tenant, err := p.account.session(ctx)
	if err != nil {
		return AddResult{}, err
	}
	servers, err := p.account.hma.Discover(ctx, tenant, token, location.Key)
	if err != nil {
		return AddResult{}, err
	}
	runs, short, err := p.create(location, servers, in.Count)
	if err != nil {
		return AddResult{}, err
	}
	out, err := p.await(ctx, runs, "was added but failed")
	return AddResult{Ports: out, Short: short}, err
}

// create stores up to count new Ports on free Servers and starts them. With
// fewer, short says why; with none, that is the error.
func (p *ports) create(location hma.Location, servers []string, count int) (runs []started, short string, _ error) {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := p.ready(); err != nil {
		return nil, "", err
	}
	if a.secrets.ProxyPassword == "" {
		secrets := a.secrets
		secrets.ProxyPassword = rand.Text()
		redact.Add(secrets.ProxyPassword)
		if err := store.SaveSecrets(a.dir, secrets); err != nil {
			return nil, "", err
		}
		a.secrets = secrets
	}
	next := a.state
	next.Ports = slices.Clone(next.Ports)
	on, number := switchedOn(next.Ports), p.first
	for len(runs) < count {
		if on+len(runs) >= p.limit {
			short = p.full()
			break
		}
		server, found := freeServer(next.Ports, servers)
		if !found {
			other := "other "
			if len(runs) == 0 {
				other = ""
			}
			short = fmt.Sprintf("%s has no %sfree Server at the moment (HMA lists %d)", location.Name, other, len(servers))
			break
		}
		for slices.ContainsFunc(next.Ports, func(o store.Port) bool { return o.Number == number }) || !engine.PortFree(number) {
			if number++; number > 65535 {
				break
			}
		}
		if number > 65535 {
			short = "there is no free Port number"
			break
		}
		port := store.Port{Number: number, Location: location.Name, LocationKey: location.Key, Server: server, On: true}
		next.Ports = append(next.Ports, port)
		runs = append(runs, started{port: port})
	}
	if len(runs) == 0 {
		return nil, "", fmt.Errorf("%s; nothing was added", short)
	}
	if err := a.save(next); err != nil {
		return nil, "", err
	}
	for i := range runs {
		runs[i].live = p.launch(runs[i].port)
	}
	return runs, short, nil
}

// ready says why no Port can be started now. It needs account.mu.
func (p *ports) ready() error {
	if p.ctx.Err() != nil {
		return errors.New("pfarm serve is stopping")
	}
	if p.account.state.Device == nil { // possibly signed out a moment ago
		return errNotSignedIn
	}
	return nil
}

func (p *ports) full() string {
	return fmt.Sprintf("the limit of %d Ports that are switched on is reached; stop one, or restart pfarm serve with a higher --max-ports", p.limit)
}

func switchedOn(all []store.Port) (n int) {
	for _, port := range all {
		if port.On {
			n++
		}
	}
	return n
}

// held says whether a switched-on Port other than number has the Server.
func held(all []store.Port, server string, number int) bool {
	return slices.ContainsFunc(all, func(o store.Port) bool { return o.On && o.Number != number && o.Server == server })
}

// freeServer returns the first Server that no switched-on Port has.
func freeServer(all []store.Port, servers []string) (string, bool) {
	for _, server := range servers {
		if !held(all, server, 0) {
			return server, true
		}
	}
	return "", false
}

type started struct {
	port store.Port
	live *live
}

// launch begins a new run of a Port. The one before it has ended or been
// cancelled; the new one waits until that process is gone, so a Port never has
// two. It needs account.mu, under which ready said yes.
func (p *ports) launch(port store.Port) *live {
	ctx, cancel := context.WithCancel(p.ctx)
	l := &live{state: stateQueued, ctx: ctx, cancel: cancel, settled: make(chan struct{}), done: make(chan struct{})}
	before := p.live[port.Number]
	p.live[port.Number] = l
	p.wg.Go(func() {
		defer close(l.done)
		defer cancel()
		if before != nil {
			<-before.done
		}
		p.run(ctx, port, l)
	})
	return l
}

// await waits until each run is online or has ended. verb completes "Port N ..."
// for a run that failed.
func (p *ports) await(ctx context.Context, runs []started, verb string) ([]Outcome, error) {
	out := []Outcome{}
	for _, r := range runs {
		select {
		case <-r.live.settled:
		case <-ctx.Done():
			return nil, fmt.Errorf("stopped waiting for Port %d; pfarm ls shows its state", r.port.Number)
		}
		p.account.mu.Lock()
		o := Outcome{Port: Port{Number: r.port.Number, Location: r.port.Location, State: r.live.state, ExitIP: r.live.exitIP, LastError: r.live.lastError}}
		p.account.mu.Unlock()
		switch o.State {
		case stateFailed:
			o.Problem = fmt.Sprintf("Port %d %s: %s", o.Number, verb, o.LastError)
		case stateStopped:
			o.Problem = fmt.Sprintf("Port %d was stopped before it was online", o.Number)
		}
		out = append(out, o)
	}
	return out, nil
}

// set changes l under the lock.
func (p *ports) set(change func()) {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	change()
}

// run takes a Port from queued to online and stays until it fails or ctx ends.
// Its process is gone when it returns. Nothing is retried.
func (p *ports) run(ctx context.Context, port store.Port, l *live) {
	settle := sync.OnceFunc(func() { close(l.settled) })
	defer settle()
	err := p.hold(ctx, port, l, settle)
	p.set(func() {
		l.exitIP = ""
		if ctx.Err() != nil {
			l.state, l.lastError = stateStopped, ""
			return
		}
		l.state, l.lastError = stateFailed, redact.String(err.Error())
	})
	if ctx.Err() == nil {
		log.Printf("Port %d failed: %v", port.Number, err)
	}
}

// hold connects the Port and returns why it is no longer connected.
func (p *ports) hold(ctx context.Context, port store.Port, l *live, online func()) error {
	release, err := p.starts.Slot(ctx)
	if err != nil {
		return err
	}
	release = sync.OnceFunc(release)
	defer release()

	var process *engine.Process
	for range controlPortTries {
		// Each try is a process start and pays for it.
		process, err = p.connect(ctx, port, l)
		if !errors.Is(err, errControlPort) {
			break
		}
	}
	if err != nil {
		return err
	}
	defer process.Stop()
	release()
	online()
	select {
	case <-ctx.Done():
	case <-process.Refused():
	case <-process.Done():
	}
	return cmp.Or(ctx.Err(), ended(process, port))
}

// connect starts sing-box and returns it once the tunnel works. On an error
// the process is gone.
func (p *ports) connect(ctx context.Context, port store.Port, l *live) (_ *engine.Process, err error) {
	p.set(func() { l.state = stateQueued })
	if err := p.starts.Wait(ctx); err != nil {
		return nil, err
	}
	// Now, not before the wait: another program may have come in between.
	if !engine.PortFree(port.Number) {
		return nil, errPortTaken
	}
	state, secrets := p.account.snapshot()
	if state.Device == nil {
		return nil, errNotSignedIn
	}
	controlPort, err := engine.ControlPort()
	if err != nil {
		return nil, err
	}
	// 64 hex digits, a form that redact always recognises.
	key := make([]byte, 32)
	rand.Read(key) // never fails
	controlSecret := hex.EncodeToString(key)
	config := engine.Config{
		Server: port.Server, Username: state.Device.UDID, Password: secrets.DevicePassword, CA: state.Device.CA,
		Listen: listenAddress, Port: port.Number, ProxyUser: proxyUser, ProxyPassword: secrets.ProxyPassword,
		ControlPort: controlPort, ControlSecret: controlSecret,
	}
	process, err := engine.Start(p.bin, config.Render())
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			process.Stop()
		}
	}()

	p.set(func() { l.state = stateConnecting })
	timeout := time.NewTimer(p.timeout)
	defer timeout.Stop()
	select {
	case <-process.Established():
	case <-process.Refused():
	case <-process.Done():
	case <-timeout.C:
		return nil, errTimeout
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ended(process, port); err != nil {
		return nil, err
	}

	p.set(func() { l.state = stateVerifying })
	exitIP, err := p.verify(ctx, process, port, config)
	if err != nil {
		return nil, err
	}
	p.set(func() {
		l.state, l.exitIP = stateOnline, exitIP
		if exitIP == "" {
			l.lastError = "the Exit IP is unknown: no lookup service answered"
		}
	})
	log.Printf("Port %d is online", port.Number)
	return process, nil
}

// verify looks up the Exit IP. When no service answers but the tunnel carries
// traffic, the Port is usable all the same: the Exit IP is empty and there is
// no error.
func (p *ports) verify(ctx context.Context, process *engine.Process, port store.Port, c engine.Config) (exitIP string, err error) {
	probes, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-process.Done():
		case <-process.Refused():
		case <-probes.Done():
		}
		cancel()
	}()
	for range 3 {
		if exitIP, err = engine.ExitIP(probes, c.Port, c.ProxyUser, c.ProxyPassword, p.services); err == nil || probes.Err() != nil {
			break
		}
	}
	if err != nil {
		err = engine.Healthy(probes, c.ControlPort, c.ControlSecret)
	}
	return exitIP, cmp.Or(ctx.Err(), ended(process, port), err)
}

// ended says why a process is no longer of use, or nil if it still is.
func ended(process *engine.Process, port store.Port) error {
	select {
	case <-process.Refused():
		return errRefused
	default:
	}
	select {
	case <-process.Done():
	default:
		return nil
	}
	switch process.TakenPort() {
	case 0:
		return fmt.Errorf("%w: %s", errExited, process.ExitReason())
	case port.Number:
		return errPortTaken
	default:
		return errControlPort
	}
}
