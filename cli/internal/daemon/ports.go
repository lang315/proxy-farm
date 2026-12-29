package daemon

import (
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/pace"
	"github.com/lang315/proxy-farm/cli/internal/pool"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

const (
	proxyUser      = "pfarm"
	firstPort      = 31001
	connectTimeout = 90 * time.Second

	// A NordLynx tunnel comes up within a second or two, and a silent one goes on
	// sending handshakes.
	nordTimeout = 30 * time.Second
	nordPoll    = time.Second

	// How many NordVPN Ports are known to be safe with one key.
	maxNordPorts = 6

	probeEvery  = 30 * time.Second
	exitIPEvery = 30 * time.Minute

	// Tries when another program keeps taking the control API's port.
	controlPortTries = 5
)

// The states of a Port.
const (
	stateQueued     = "queued"
	stateConnecting = "connecting"
	stateVerifying  = "verifying"
	stateOnline     = "online"
	stateRetrying   = "retrying"
	stateFailed     = "failed" // there is nothing to connect to, or no way to
	stateStopped    = "stopped"
)

const rateLimited = "rate-limited: too many connection attempts in a short time could get the account suspended"

// Why a Port failed.
var (
	errRefused     = errors.New("the Server refused the credentials")
	errTimeout     = fmt.Errorf("no connection within %.0f s: the Server does not answer", connectTimeout.Seconds())
	errNoTunnel    = fmt.Errorf("no connection within %.0f s: %w", nordTimeout.Seconds(), engine.ErrNoTraffic)
	errPortTaken   = errors.New("the Port number is in use by another program")
	errControlPort = errors.New("the port of the control API was taken")
	errExited      = errors.New("sing-box exited")
	errDropped     = errors.New("the tunnel dropped")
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
	// NextAttempt is set while the state is retrying.
	NextAttempt time.Time `json:"nextAttempt,omitzero"`
}

// ports owns the sing-box processes. What must survive a restart is in
// account.state.Ports.
type ports struct {
	account   *account
	hma       provider
	nordvpn   provider
	locations *locations
	bin       string
	listen    string // of the proxies; see engine.CheckListen
	services  []string
	first     int
	limit     int // of Ports that are switched on
	timeout   time.Duration
	speed     time.Duration // divides the waits
	starts    *pace.Starts
	processes *engine.Registry
	// health is of HMA's Servers and Ports, nordHealth of NordVPN's; see healthOf.
	// Guarded by account.mu.
	health, nordHealth *pool.Health
	// fetch is account.fetchCredentials, or what a test puts in its place.
	fetch func(ctx context.Context, needed func() bool) error

	// ctx ends when serve stops, not when the client of an `add` goes away.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // one for each running Port

	// live holds the latest run of each Port number; guarded by account.mu.
	// Entries stay after rm, so that a new Port with the number waits for the old
	// process to be gone.
	live map[int]*live

	rotating map[int]bool // Port numbers; guarded by account.mu
}

// live is one run of a Port, from a start to a stop, through any number of
// connections. All but ctx, cancel and done is guarded by account.mu.
type live struct {
	state, exitIP, lastError string
	was                      string // the Exit IP when last online, for rotate
	heldBack                 bool   // see ports.recover
	over                     bool   // nothing goes on by itself
	blocked                  bool   // waits for another state of the NordLynx key, without a timer
	ctx                      context.Context
	cancel                   context.CancelFunc
	// settled is closed when the Port is online or has failed for the first time
	// since the user started it.
	settled chan struct{}
	// done is closed when the run has ended and its process is gone.
	done chan struct{}

	failures int                // since it was online or the user started it
	misses   int                // failed connects in a row to a Server that may be dead
	stuck    bool               // the latest failure had a cause that a working network does not end
	next     time.Time          // of the next attempt, while retrying
	wake     context.CancelFunc // ends the wait for it

	// What refused has seen since the Port was online or got new credentials.
	credentialsAt int64    // of the latest connection; see store.Device
	refusals      int      // in a row
	refusedBy     []string // the Servers
}

// settle needs account.mu.
func (l *live) settle() {
	if !l.isSettled() {
		close(l.settled)
	}
}

func (l *live) isSettled() bool {
	select {
	case <-l.settled:
		return true
	default:
		return false
	}
}

// online also ends the back-off. It needs account.mu.
func (l *live) online(exitIP string) {
	l.state, l.exitIP, l.lastError, l.failures, l.misses = stateOnline, exitIP, "", 0, 0
	if exitIP == "" {
		l.lastError = "the Exit IP is unknown: no lookup service answered"
	}
	l.settle()
}

// renew is a start by the user of a run that is not online: the back-off starts
// over, a wait for it ends, and settled counts from now. A connection on its way
// is left alone. It returns false if there is nothing to renew. It needs
// account.mu.
func (l *live) renew() bool {
	if l.state == stateOnline || !l.isSettled() {
		return false
	}
	l.settled = make(chan struct{})
	l.retryNow()
	return true
}

// retryNow starts the back-off over and ends a wait for it. It needs account.mu.
func (l *live) retryNow() {
	l.failures = 0
	if l.state == stateRetrying || l.state == stateFailed {
		l.state, l.next = stateQueued, time.Time{}
		l.wake()
	}
}

// running says whether the run has a process or goes on to try for one, if only
// after a back-off or once there is a Server.
func (l *live) running() bool { return l != nil && !l.over && l.ctx.Err() == nil }

func newPorts(ctx context.Context, a *account, l *locations, bin, listen string, limit int, o Options) *ports {
	speed := cmp.Or(o.Speed, 1)
	p := &ports{
		account: a, locations: l, bin: bin, listen: listen,
		services: engine.ExitIPServices,
		limit:    limit,
		first:    cmp.Or(o.FirstPort, firstPort),
		timeout:  connectTimeout / time.Duration(speed),
		speed:    time.Duration(speed),
		live:     map[int]*live{},
		health:   pool.NewHealth(),
		fetch:    a.fetchCredentials,
	}
	nord := nordProvider{a, p, newNordList(a.dir, a.nord.Locations)}
	p.hma, p.nordvpn, p.nordHealth = hmaProvider{a, p}, nord, pool.NewHealth()
	a.renewed, a.nordRenewed = p.renewed, nord.keyEntered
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
		if row.LastError == "" {
			row.LastError = p.provider(port.LocationKey).problem() // it still works
		}
		if l.blocked {
			return row
		}
		var wait time.Duration
		switch l.state {
		case stateRetrying:
			wait = time.Until(l.next)
		case stateQueued:
			if wait = p.starts.TokenIn(time.UnixMilli(p.account.state.AttemptsFullAt)); wait == 0 {
				return row
			}
			row.State, row.LastError = stateRetrying, rateLimited
		default:
			return row
		}
		// From now, not l.next itself: the timers stand still while a laptop sleeps.
		row.NextAttempt = time.Now().Add(wait).Truncate(time.Second)
	}
	return row
}

// add creates up to in.Count Ports in one Location and waits until each is
// online or has failed once. A failed Port stays in the list and keeps trying.
// Once created, a Port no longer depends on ctx.
func (p *ports) add(ctx context.Context, in AddRequest) (AddResult, error) {
	if in.Count < 1 {
		return AddResult{}, errors.New("the number of Ports must be at least 1")
	}
	v := p.provider(in.Location)
	v.tryNow()
	location, err := p.find(ctx, in.Location)
	if err != nil {
		return AddResult{}, err
	}
	if err := p.discover(ctx, []string{location.Key})[location.Key]; err != nil {
		return AddResult{}, err
	}
	v.upkeep(ctx)
	if err := ctx.Err(); err != nil {
		return AddResult{}, err // the client is gone: add nothing
	}
	runs, short, err := p.create(location, in.Count)
	if err != nil {
		return AddResult{}, err
	}
	out, err := p.await(ctx, runs, "was added but failed")
	return AddResult{Ports: out, Short: short}, err
}

// create stores up to count new Ports on free Servers and starts them. With
// fewer, short says why; with none, that is the error.
func (p *ports) create(location store.Location, count int) (runs []started, short string, _ error) {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	v := p.provider(location.Key)
	if err := cmp.Or(p.ready(), v.ready()); err != nil {
		return nil, "", err
	}
	if err := v.held(); errors.Is(err, errKeyLocked) {
		return nil, "", fmt.Errorf("nothing was added, as adding does not allow another attempt: %w", err)
	}
	next := a.state
	next.Ports = slices.Clone(next.Ports)
	on, number := p.switchedOn(next.Ports), p.first
	for len(runs) < count {
		if short = p.full(on, v); short != "" {
			break
		}
		server, found := p.free(next, location.Key, 0)
		if !found {
			other := "other "
			if len(runs) == 0 {
				other = ""
			}
			why := "did not answer or refused the credentials"
			if v == p.nordvpn { // WireGuard refuses nothing, it is silent
				why = "did not answer"
			}
			short = fmt.Sprintf("%s has no %sfree Server at the moment (%d known, including those that %s lately)", location.Name, other, len(next.Pools[location.Key]), why)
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
		on[v]++
	}
	if len(runs) == 0 {
		return nil, "", fmt.Errorf("%s; nothing was added", short)
	}
	if err := a.save(next); err != nil {
		return nil, "", err
	}
	for i := range runs {
		runs[i] = p.launch(runs[i].port)
	}
	return runs, short, nil
}

// ready says why no Port of any Provider can be started now. It needs account.mu.
func (p *ports) ready() error {
	if p.ctx.Err() != nil {
		return errors.New("pfarm serve is stopping")
	}
	if !slices.ContainsFunc(p.providers(), func(v provider) bool { return v.ready() == nil }) {
		return errNotSignedIn
	}
	return nil
}

// full says why no further Port of v may be switched on beside so many of each
// Provider; empty if one may.
func (p *ports) full(on map[provider]int, v provider) string {
	total := 0
	for _, n := range on {
		total += n
	}
	switch {
	case total >= p.limit:
		return fmt.Sprintf("the limit of %d Ports that are switched on is reached; stop one, or restart pfarm serve with a higher --max-ports", p.limit)
	case v == p.nordvpn && on[v] >= maxNordPorts:
		return fmt.Sprintf("the limit of %d NordVPN Ports that are switched on is reached; it protects your account and cannot be raised: stop one first", maxNordPorts)
	}
	return ""
}

func (p *ports) switchedOn(all []store.Port) map[provider]int {
	on := map[provider]int{}
	for _, port := range all {
		if port.On {
			on[p.provider(port.LocationKey)]++
		}
	}
	return on
}

type started struct {
	port    store.Port
	live    *live
	settled <-chan struct{} // of live, which gets a new one at the next start
}

// launch begins a new run of a Port. The one before it has ended or been
// cancelled; the new one waits until that process is gone, so a Port never has
// two. It needs account.mu, under which its Provider was ready.
func (p *ports) launch(port store.Port) started {
	ctx, cancel := context.WithCancel(p.ctx)
	l := &live{state: stateQueued, ctx: ctx, cancel: cancel, settled: make(chan struct{}), done: make(chan struct{})}
	before := p.live[port.Number]
	if before != nil {
		l.was = before.was
	}
	p.live[port.Number] = l
	p.wg.Go(func() {
		defer close(l.done)
		defer cancel()
		if before != nil {
			<-before.done
		}
		p.keep(ctx, port.Number, l, func() error { return p.hold(ctx, port.Number, l) })
	})
	return started{port, l, l.settled}
}

// await waits until each run is online, has failed once or has ended. verb
// completes "Port N ..." for a run that is not online.
func (p *ports) await(ctx context.Context, runs []started, verb string) ([]Outcome, error) {
	out := []Outcome{}
	for _, r := range runs {
		select {
		case <-r.settled:
		case <-ctx.Done():
			return nil, fmt.Errorf("stopped waiting for Port %d; pfarm ls shows its state", r.port.Number)
		}
		p.account.mu.Lock()
		o := Outcome{Port: Port{Number: r.port.Number, Location: r.port.Location, State: r.live.state, ExitIP: r.live.exitIP, LastError: r.live.lastError}}
		p.account.mu.Unlock()
		out = append(out, o)
	}
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	for i := range out {
		o := &out[i]
		// It may have failed before the key was locked by the others' failures.
		held := p.provider(runs[i].port.LocationKey).held()
		if errors.Is(held, errKeyLocked) && !slices.Contains([]string{stateOnline, stateStopped, stateFailed}, o.State) {
			o.State, o.LastError = stateFailed, held.Error()
		}
		switch o.State {
		case stateOnline:
		case stateStopped:
			o.Problem = fmt.Sprintf("Port %d was stopped before it was online", o.Number)
		case stateFailed:
			o.Problem = fmt.Sprintf("Port %d %s: %s", o.Number, verb, o.LastError)
		default: // possibly on its next attempt by now
			o.Problem = fmt.Sprintf("Port %d %s: %s; it keeps retrying by itself, see: pfarm ls", o.Number, verb, o.LastError)
		}
	}
	return out, nil
}

// set changes l under the lock.
func (p *ports) set(change func()) {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	change()
}

// keep holds a Port online until ctx ends: after each failure it waits for the
// back-off and tries again. hold returns why the Port is not online, once its
// process is gone, so there is none during the wait.
func (p *ports) keep(ctx context.Context, number int, l *live, hold func() error) {
	for {
		err := hold()
		if errors.Is(err, errRefused) {
			var v provider
			p.set(func() { v = p.providerOf(number) })
			var again bool
			if err, again = v.refused(ctx, number, l, err); again {
				log.Printf("Port %d tries the new credentials", number)
				continue
			}
		}
		wait, delay := p.failed(ctx, number, l, err)
		if wait == nil {
			return
		}
		if delay > 0 {
			log.Printf("Port %d is not online: %v; next attempt in %v", number, err, delay.Round(time.Second))
		} else {
			log.Printf("Port %d is not online: %v; no attempt for now", number, err)
		}
		<-wait.Done()
		p.set(func() {
			if l.blocked {
				l.blocked, l.lastError = false, ""
			}
			l.state, l.next = stateQueued, time.Time{}
		})
	}
}

// failed records why a Port is not online and what that says about its Server.
// The context it returns ends with the back-off or a renew; it is nil when the
// run is over. A Port that the NordLynx key holds up has no back-off: keyChanged
// ends its wait.
func (p *ports) failed(ctx context.Context, number int, l *live, err error) (wait context.Context, delay time.Duration) {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	defer func() {
		if !l.blocked || l.state == stateFailed {
			l.settle()
		}
	}()
	if l.state == stateOnline {
		l.was = cmp.Or(l.exitIP, unknownExitIP)
	}
	l.exitIP = ""
	if ctx.Err() != nil {
		l.state, l.lastError, l.over = stateStopped, "", true
		return nil, 0
	}
	if errors.Is(err, errNotSignedIn) {
		l.state, l.lastError, l.over = stateFailed, err.Error(), true
		return nil, 0
	}
	tried := !errors.Is(err, errKeyBusy) && !errors.Is(err, errKeyLocked)
	if tried {
		p.judge(number, l, err)
	}
	// Asked again: the key may have changed since err, and nothing would wake the
	// Port for that.
	if held := p.providerOf(number).held(); !tried || errors.Is(held, errKeyLocked) {
		l.blocked, l.stuck = true, true
		wait, l.wake = context.WithCancel(ctx)
		switch {
		case held == nil:
			l.wake()
		case errors.Is(held, errKeyLocked):
			l.state, l.lastError = stateFailed, held.Error()
			if tried {
				l.lastError = redact.String(err.Error()) + "; " + l.lastError
			}
		default:
			l.state, l.lastError = stateQueued, held.Error()
		}
		return wait, 0
	}
	why, stuck := err.Error(), isSignInError(err)
	if !stuck {
		why, stuck = p.outlook(number, why)
	}
	l.state, l.lastError = stateRetrying, redact.String(why)
	if stuck {
		// It looks again after each back-off, without an attempt while there is
		// nothing to connect to.
		l.state = stateFailed
	}
	delay = pace.Backoff(l.failures, rand.Float64()) / p.speed
	l.failures++
	l.next = time.Now().Add(delay)
	wait, l.wake = context.WithDeadline(ctx, l.next)
	return wait, delay
}

// hold connects the Port and returns why it is no longer connected. Its process
// is gone by then.
func (p *ports) hold(ctx context.Context, number int, l *live) error {
	port, err := p.place(ctx, number)
	if err != nil {
		return err
	}
	release, err := p.starts.Slot(ctx)
	if err != nil {
		return err
	}
	release = sync.OnceFunc(release)
	defer release()

	var process *engine.Process
	var config engine.Config
	for range controlPortTries {
		// Each try is a process start and pays for it.
		process, config, err = p.connect(ctx, port, l)
		if !errors.Is(err, errControlPort) {
			break
		}
	}
	if err != nil {
		return err
	}
	defer process.Stop()
	release()

	alive, cancel := whileUp(ctx, process)
	defer cancel()
	err = watch(alive, p.speed, func() error {
		return engine.Healthy(alive, config.ControlPort, config.ControlSecret)
	}, func() (err error) {
		// A failed lookup says nothing about the tunnel; the probe does.
		if exitIP, failed := engine.ExitIP(alive, config.Port, config.ProxyUser, config.ProxyPassword, p.services); failed == nil {
			p.set(func() {
				if err = p.sameExitIP(number, exitIP); err == nil {
					l.exitIP, l.lastError = exitIP, ""
				}
			})
		}
		return err
	})
	return cmp.Or(ctx.Err(), ended(process, port), err)
}

// watch probes a tunnel every 30 s and looks its Exit IP up again every 30
// minutes, until one of them returns an error or ctx ends. One failed probe is a
// drop, as in the desktop app: sing-box is then reconnecting by itself, 1, 2, 4 s
// and so on apart, and no attempt token pays for that. After a long sleep there is
// one late probe, not one for each that was missed.
func watch(ctx context.Context, speed time.Duration, probe, lookUp func() error) error {
	tick := time.NewTicker(probeEvery / speed)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-tick.C:
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := probe(); err != nil {
			return err
		}
		if n%int(exitIPEvery/probeEvery) == 0 {
			if err := lookUp(); err != nil {
				return err
			}
		}
	}
}

// connect starts sing-box and returns it once the tunnel works. On an error
// the process is gone.
func (p *ports) connect(ctx context.Context, port store.Port, l *live) (_ *engine.Process, config engine.Config, err error) {
	v := p.provider(port.LocationKey)
	// The key may have been locked while the Port waited for its slot. Without this
	// it would pay a token for nothing.
	p.set(func() { l.state, err = stateQueued, v.held() })
	if err != nil {
		return nil, config, err
	}
	if err := p.starts.Wait(ctx); err != nil {
		return nil, config, err
	}
	// Now, not before the wait: another program may have come in between.
	if !engine.PortFree(port.Number) {
		return nil, config, errPortTaken
	}
	controlPort, err := engine.ControlPort()
	if err != nil {
		return nil, config, err
	}
	// Last: with an unproven NordLynx key this uses up one of its attempts.
	config, report, err := v.tunnel(port, l)
	if err != nil {
		return nil, config, err
	}
	// 64 hex digits, a form that redact always recognises.
	key := make([]byte, 32)
	cryptorand.Read(key) // never fails
	controlSecret := hex.EncodeToString(key)
	_, secrets := p.account.snapshot()
	config.Listen, config.Port = p.listen, port.Number
	config.ProxyUser, config.ProxyPassword = proxyUser, secrets.ProxyPassword
	config.ControlPort, config.ControlSecret = controlPort, controlSecret
	process, err := engine.Start(p.bin, config.Render(), p.processes)
	if err != nil {
		report(unstarted)
		return nil, config, err
	}
	defer func() {
		if err != nil {
			process.Stop()
			report(noTunnel)
		}
	}()

	p.set(func() { l.state = stateConnecting })
	up := p.established
	if config.WireGuard() {
		up = p.answers
	}
	if err := up(ctx, process, port, config); err != nil {
		return nil, config, err
	}
	report(tunnelWorked)

	p.set(func() { l.state = stateVerifying })
	exitIP, err := p.verify(ctx, process, port, config)
	if err != nil {
		return nil, config, err
	}
	if err := p.connected(ctx, port.Number, l, exitIP); err != nil {
		return nil, config, err
	}
	log.Printf("Port %d is online", port.Number)
	return process, config, nil
}

// established waits until sing-box says that the tunnel is up.
func (p *ports) established(ctx context.Context, process *engine.Process, port store.Port, _ engine.Config) error {
	timeout := time.NewTimer(p.timeout)
	defer timeout.Stop()
	select {
	case <-process.Established():
	case <-process.Refused():
	case <-process.Done():
	case <-timeout.C:
		return errTimeout
	case <-ctx.Done():
		return ctx.Err()
	}
	return ended(process, port)
}

// answers waits until something gets through a tunnel whose log does not tell.
func (p *ports) answers(ctx context.Context, process *engine.Process, port store.Port, c engine.Config) error {
	probes, cancel := whileUp(ctx, process)
	defer cancel()
	probes, stop := context.WithTimeout(probes, nordTimeout/p.speed)
	defer stop()
	for {
		if engine.Healthy(probes, c.ControlPort, c.ControlSecret) == nil {
			return nil
		}
		select {
		case <-time.After(nordPoll / p.speed):
		case <-probes.Done():
			return cmp.Or(ctx.Err(), ended(process, port), errNoTunnel)
		}
	}
}

// verify looks up the Exit IP. When no service answers but the tunnel carries
// traffic, the Port is usable all the same: the Exit IP is empty and there is
// no error.
func (p *ports) verify(ctx context.Context, process *engine.Process, port store.Port, c engine.Config) (exitIP string, err error) {
	probes, cancel := whileUp(ctx, process)
	defer cancel()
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

// whileUp returns a context that ends when the process is no longer of use.
func whileUp(ctx context.Context, process *engine.Process) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-process.Done():
		case <-process.Refused():
		case <-process.Reconnected():
		case <-ctx.Done():
		}
		cancel()
	}()
	return ctx, cancel
}

// ended says why a process is no longer of use, or nil if it still is.
func ended(process *engine.Process, port store.Port) error {
	select {
	case <-process.Refused():
		return errRefused
	default:
	}
	select {
	case <-process.Reconnected():
		return errDropped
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
