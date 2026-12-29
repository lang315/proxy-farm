package daemon

// Which Server a Port uses, and what its connections teach about Servers.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/pool"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

const (
	discoverEvery = 10 * time.Minute

	// Failed connects in a row before a Server that worked for the Port is dead.
	provenTries = 2
)

var errSameExitIP = errors.New("the Exit IP is the same")

// healthOf keeps the Providers apart: an Incident of one says nothing about the
// other's Servers.
func (p *ports) healthOf(v provider) *pool.Health {
	if v == p.nordvpn {
		return p.nordHealth
	}
	return p.health
}

// held says whether a switched-on Port other than number has the Server.
func held(all []store.Port, server string, number int) bool {
	return slices.ContainsFunc(all, func(o store.Port) bool { return o.On && o.Number != number && o.Server == server })
}

// free returns the best usable Server of a Location that no switched-on Port
// other than number has. It needs account.mu.
func (p *ports) free(state store.State, key string, number int) (string, bool) {
	now, health := time.Now(), p.healthOf(p.provider(key))
	return pool.Best(state.Pools[key], now, func(ip string) bool {
		return !held(state.Ports, ip, number) && !health.Dead(ip, now)
	})
}

// usable needs account.mu.
func (p *ports) usable(state store.State, port store.Port) bool {
	now := time.Now()
	return !p.healthOf(p.provider(port.LocationKey)).Dead(port.Server, now) && !pool.Refused(state.Pools[port.LocationKey], port.Server, now)
}

// choose returns the Server for the next connection of a Port: its own while
// that is usable, and during an Incident, or else the best free one. With only
// dead ones left it is a dead one, its own if possible: the marks may be wrong,
// and trying is all that is left. There is an error if no free Server accepts
// the credentials. It needs account.mu.
func (p *ports) choose(state store.State, port store.Port) (string, error) {
	now := time.Now()
	known := state.Pools[port.LocationKey]
	own := !held(state.Ports, port.Server, port.Number)
	if own && (p.healthOf(p.provider(port.LocationKey)).Incident(now) || p.usable(state, port)) {
		return port.Server, nil
	}
	if server, ok := p.free(state, port.LocationKey, port.Number); ok {
		return server, nil
	}
	if own && !pool.Refused(known, port.Server, now) {
		return port.Server, nil
	}
	notHeld := func(ip string) bool { return !held(state.Ports, ip, port.Number) }
	if server, ok := pool.Best(known, now, notHeld); ok {
		return server, nil
	}
	if slices.ContainsFunc(known, func(s store.Server) bool { return notHeld(s.IP) }) {
		// Not %w: this is no new refusal.
		return "", fmt.Errorf("%v, and %s has no other free Server (if every Location refuses them, run: pfarm login)", errRefused, port.Location)
	}
	return "", fmt.Errorf("%s has no free Server at the moment", port.Location)
}

// setServer gives a Port a Server, on which it was never online if it is new.
func setServer(port *store.Port, server string) {
	if port.Server != server {
		port.Server, port.Proven = server, false
	}
}

// change saves a changed copy of one Port and the Servers of its Location. It
// needs account.mu. A Port that is gone is left alone.
func (p *ports) change(number int, change func(port *store.Port, known []store.Server) []store.Server) error {
	next := p.account.state
	i := slices.IndexFunc(next.Ports, func(o store.Port) bool { return o.Number == number })
	if i < 0 {
		return nil
	}
	next.Ports = slices.Clone(next.Ports)
	key := next.Ports[i].LocationKey
	known := change(&next.Ports[i], next.Pools[key])
	next.Pools = maps.Clone(next.Pools)
	if next.Pools == nil {
		next.Pools = map[string][]store.Server{}
	}
	next.Pools[key] = known
	return p.account.save(next)
}

// port needs account.mu.
func (p *ports) port(number int) store.Port {
	for _, port := range p.account.state.Ports {
		if port.Number == number {
			return port
		}
	}
	return store.Port{Number: number}
}

// place settles the Server of the next connection and saves it before anything
// connects to it. A stop or rm ends ctx under the same lock, so it wins.
func (p *ports) place(ctx context.Context, number int) (store.Port, error) {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	port := p.port(number)
	if err := ctx.Err(); err != nil {
		return port, err
	}
	if err := p.provider(port.LocationKey).held(); err != nil {
		return port, err
	}
	// Without a new sign-in there is no new password, and the Servers refuse the
	// one there is: do not bother them with it.
	if l := p.live[number]; l != nil && l.refusals > 0 {
		if err := p.provider(port.LocationKey).denied(); err != nil {
			return port, err
		}
	}
	server, err := p.choose(p.account.state, port)
	if err != nil || server == port.Server {
		return port, err
	}
	log.Printf("Port %d moves to another Server of %s", number, port.Location)
	err = p.change(number, func(port *store.Port, known []store.Server) []store.Server {
		setServer(port, server)
		return known
	})
	return p.port(number), err
}

// connected records a connection that works. An error means that the Port must
// not be online with this Exit IP.
func (p *ports) connected(ctx context.Context, number int, l *live, exitIP string) error {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	if err := cmp.Or(ctx.Err(), p.sameExitIP(number, exitIP)); err != nil {
		return err
	}
	l.online(exitIP)
	p.healthOf(p.providerOf(number)).Revive(p.port(number).Server)
	if err := p.change(number, func(port *store.Port, known []store.Server) []store.Server {
		port.Proven = true
		// The credentials are good, so those Servers do not want this Device.
		for _, server := range l.refusedBy {
			known = pool.Refuse(known, server, time.Now())
		}
		return pool.Accepted(known, port.Server, time.Now())
	}); err != nil {
		log.Printf("cannot save that Port %d is online: %v", number, err)
	}
	l.refusals, l.refusedBy = 0, nil
	return nil
}

// sameExitIP is an error if another online Port has the Exit IP. The check and
// the change to online share one hold of account.mu, so of two such Ports only
// the later one moves.
func (p *ports) sameExitIP(number int, exitIP string) error {
	for other, l := range p.live {
		if exitIP != "" && other != number && l.state == stateOnline && l.ctx.Err() == nil && l.exitIP == exitIP {
			return fmt.Errorf("%w as that of Port %d: %s", errSameExitIP, other, exitIP)
		}
	}
	return nil
}

// judge decides what the end of a connection says about the Port's Server. What
// has a local cause says nothing. It needs account.mu.
func (p *ports) judge(number int, l *live, err error) {
	now := time.Now()
	port, dropped := p.port(number), l.state == stateOnline
	v := p.provider(port.LocationKey)
	health := p.healthOf(v)
	l.stuck = false
	switch {
	case errors.Is(err, errRefused):
		// provider.refused has judged it. It does not start an Incident: the network
		// works if the Server can refuse.
	case errors.Is(err, errSameExitIP):
		if !health.Incident(now) {
			health.Bury(port.Server, now)
		}
	case errors.Is(err, errTimeout), errors.Is(err, errDropped), errors.Is(err, engine.ErrNoTraffic):
		if health.Failed(number, now) {
			log.Printf("Port %d failed together with others: no Port of their Provider moves for now", number)
			// Nor does it count for the first Port to fail: during an outage the
			// retries come in waves, and one Port could lead two of them.
			for other, l := range p.live {
				if p.providerOf(other) == v {
					l.misses = 0
				}
			}
			return
		}
		if dropped {
			return
		}
		// Only another Port of the Provider that is online proves that the network and
		// the subscription work. In a long outage
		// the retries drift too far apart for an Incident. A Port still shows online
		// for up to 38 s after the network is gone, but a connection that is begun
		// then takes longer to fail.
		if !p.otherOnline(number) && p.otherTrying(number) {
			l.misses = 0 // or one failure would do once another Port is back
			return
		}
		if l.misses++; port.Proven && l.misses < provenTries {
			return
		}
		l.misses = 0
		health.Bury(port.Server, now)
	default:
		l.stuck = true
	}
}

// otherOnline says whether another Port of the same Provider is online. It needs
// account.mu.
func (p *ports) otherOnline(number int) bool {
	return p.otherIs(number, func(l *live) bool { return l.state == stateOnline && l.ctx.Err() == nil })
}

// otherTrying says whether another Port of the same Provider would come online if
// the network works, as far as is known. It needs account.mu.
func (p *ports) otherTrying(number int) bool {
	return p.otherIs(number, func(l *live) bool { return l.running() && !l.stuck })
}

func (p *ports) otherIs(number int, so func(l *live) bool) bool {
	own := p.providerOf(number)
	for other, l := range p.live {
		if other != number && so(l) && p.providerOf(other) == own {
			return true
		}
	}
	return false
}

// outlook completes the reason of a failure with what happens next. The Port has
// nothing to try when failed is true. It needs account.mu.
func (p *ports) outlook(number int, why string) (_ string, failed bool) {
	state, port := p.account.state, p.port(number)
	server, err := p.choose(state, port)
	switch {
	case err != nil:
		return err.Error() + "; the Port goes on when there is one", true
	case server != port.Server:
		return why + "; another Server is next", false
	case !p.healthOf(p.provider(port.LocationKey)).Incident(time.Now()) && !p.usable(state, port):
		return why + "; no other usable Server is free, so the same one is next", false
	}
	return why, false
}

// discover asks the Providers for the Servers of these Locations and returns the
// errors by location_key.
func (p *ports) discover(ctx context.Context, keys []string) map[string]error {
	failed := map[string]error{}
	for _, v := range p.providers() {
		if own := p.keysOf(v, keys); len(own) > 0 {
			maps.Copy(failed, v.discover(ctx, own))
		}
	}
	return failed
}

func (p *ports) learn(key string, servers []string) error { return p.learnKeys(key, servers, nil) }

// learnKeys is learn for Servers with public keys of their own, given by IP
// address, also for Servers that are known already. Such a Server stays while any
// Port has it, switched on or not: without its key the Port could not use it.
func (p *ports) learnKeys(key string, servers []string, publicKeys map[string]string) error {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	next := a.state
	pools := map[string][]store.Server{}
	maps.Copy(pools, next.Pools)
	merged := pool.Merge(pools[key], servers, func(ip string) bool {
		return held(next.Ports, ip, 0) ||
			publicKeys != nil && slices.ContainsFunc(next.Ports, func(o store.Port) bool { return o.Server == ip })
	}, time.Now())
	for i, s := range merged {
		merged[i].PublicKey = cmp.Or(publicKeys[s.IP], s.PublicKey)
	}
	pools[key] = merged
	next.Pools = pools
	return a.save(next)
}

// rediscover asks again every 10 minutes for the Locations of the Ports that
// run, and for no others. After a failure it waits twice as long each time, up
// to 2 hours, so that an outage is not hammered, and longer after a refused
// sign-in. It also replaces old credentials. The Providers do not wait for each
// other.
func (p *ports) rediscover(ask func(ctx context.Context, keys []string) map[string]error) {
	var wg sync.WaitGroup
	for _, v := range p.providers() {
		wg.Go(func() { p.rediscoverOf(v, ask) })
	}
	wg.Wait()
}

func (p *ports) rediscoverOf(v provider, ask func(ctx context.Context, keys []string) map[string]error) {
	every := discoverEvery / p.speed
	for wait := every; ; {
		select {
		case <-time.After(wait):
		case <-p.ctx.Done():
			return
		}
		wait = every * min(2*wait/every, 12)
		v.upkeep(p.ctx)
		keys := p.locationsInUse(v)
		var problem error
		if len(keys) > 0 {
			p.set(func() { problem = v.denied() })
		}
		if problem == nil {
			for _, err := range ask(p.ctx, keys) {
				problem = cmp.Or(problem, err)
			}
		}
		if problem == nil {
			wait = every
		} else if p.ctx.Err() == nil {
			log.Printf("cannot look for new Servers: %v; next try in %v", problem, wait)
		}
	}
}

func (p *ports) locationsInUse(v provider) (keys []string) {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	for _, port := range p.account.state.Ports {
		if port.On && p.provider(port.LocationKey) == v && p.live[port.Number].running() && !slices.Contains(keys, port.LocationKey) {
			keys = append(keys, port.LocationKey)
		}
	}
	return keys
}
