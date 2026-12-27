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
	timeout   time.Duration
	starts    *pace.Starts

	// ctx ends when serve stops, not when the client of an `add` goes away.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // one for each running Port

	live map[int]*live // by Port number; guarded by account.mu
}

// live is a Port since its last start. Its fields are guarded by account.mu.
type live struct {
	state, exitIP, lastError string
	// settled is closed when the Port is online for the first time or has ended.
	settled chan struct{}
}

func newPorts(ctx context.Context, a *account, l *locations, bin string, o Options) *ports {
	speed := cmp.Or(o.Speed, 1)
	p := &ports{
		account: a, locations: l, bin: bin,
		services: engine.ExitIPServices,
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
	if l := p.live[port.Number]; l != nil {
		row.State, row.ExitIP, row.LastError = l.state, l.exitIP, l.lastError
	}
	return row
}

// add creates one Port and waits until it is online or has failed. A failed
// Port stays in the list. Once created, a Port no longer depends on ctx.
func (p *ports) add(ctx context.Context, in AddRequest) (Port, error) {
	location, err := p.locations.find(ctx, in.Location)
	if err != nil {
		return Port{}, err
	}
	token, tenant, err := p.account.session(ctx)
	if err != nil {
		return Port{}, err
	}
	servers, err := p.account.hma.Discover(ctx, tenant, token, location.Key)
	if err != nil {
		return Port{}, err
	}
	port, l, err := p.create(location, servers)
	if err != nil {
		return Port{}, err
	}
	select {
	case <-l.settled:
	case <-ctx.Done():
		return Port{}, fmt.Errorf("stopped waiting for Port %d; pfarm ls shows its state", port.Number)
	}
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	row := p.row(port)
	if row.State == stateFailed {
		return Port{}, fmt.Errorf("Port %d was added but failed: %s", port.Number, row.LastError)
	}
	return row, nil
}

// create stores a new Port on a free Server and starts it.
func (p *ports) create(location hma.Location, servers []string) (store.Port, *live, error) {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.ctx.Err() != nil {
		return store.Port{}, nil, errors.New("pfarm serve is stopping")
	}
	if a.state.Device == nil { // signed out in the meantime
		return store.Port{}, nil, errNotSignedIn
	}
	if a.secrets.ProxyPassword == "" {
		secrets := a.secrets
		secrets.ProxyPassword = rand.Text()
		redact.Add(secrets.ProxyPassword)
		if err := store.SaveSecrets(a.dir, secrets); err != nil {
			return store.Port{}, nil, err
		}
		a.secrets = secrets
	}
	held := func(server string) bool {
		return slices.ContainsFunc(a.state.Ports, func(o store.Port) bool { return o.On && o.Server == server })
	}
	free := slices.IndexFunc(servers, func(server string) bool { return !held(server) })
	if free < 0 {
		return store.Port{}, nil, fmt.Errorf("%s has no free Server at the moment (HMA lists %d); nothing was added", location.Name, len(servers))
	}
	number := p.first
	for slices.ContainsFunc(a.state.Ports, func(o store.Port) bool { return o.Number == number }) || !engine.PortFree(number) {
		if number++; number > 65535 {
			return store.Port{}, nil, errors.New("there is no free Port number")
		}
	}
	port := store.Port{Number: number, Location: location.Name, LocationKey: location.Key, Server: servers[free], On: true}
	next := a.state
	next.Ports = append(slices.Clone(next.Ports), port)
	if err := a.save(next); err != nil {
		return store.Port{}, nil, err
	}
	l := &live{state: stateQueued, settled: make(chan struct{})}
	p.live[number] = l
	p.wg.Go(func() { p.run(p.ctx, port, l) })
	return port, l, nil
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
