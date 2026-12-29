package daemon

// Change IP: the user moves one Port to another Server of its Location.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/pool"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// How many other Locations one rotation may ask about. The HMA app asks about
// one when it connects, and nobody may sweep the map.
const maxOtherLocations = 3

// The old Exit IP of a Port that was online when no lookup service answered.
const unknownExitIP = "unknown"

// RotateRequest names one Port. With SameCountry it may leave its Location, but
// only if no other Server is free there.
type RotateRequest struct {
	Number      int  `json:"port"`
	SameCountry bool `json:"sameCountry"`
}

// RotateResult is the Port after a rotation. OldExitIP is empty if the Port was
// never online before, and "unknown" if no lookup service had answered then.
type RotateResult struct {
	Outcome
	OldExitIP string `json:"oldExitIp"`
}

// rotate moves a Port to another Server and waits for the first attempt on it.
// The running connection is left alone until a new Server is at hand. Once
// moved, the Port no longer depends on ctx.
func (p *ports) rotate(ctx context.Context, in RotateRequest) (RotateResult, error) {
	number := in.Number
	port, run, err := p.beginRotate(number)
	if err != nil {
		return RotateResult{}, err
	}
	defer p.set(func() { delete(p.rotating, number) })
	v := p.provider(port.LocationKey)
	v.tryNow()
	// The connection there is may be the last one that the Provider allows.
	if err := v.recheck(ctx); err != nil {
		return RotateResult{}, fmt.Errorf("Port %d is left as it is: %w", number, err)
	}

	var undiscovered error
	r, old, found, err := p.move(ctx, number, run, nil)
	if err == nil && !found {
		undiscovered = p.discover(ctx, []string{port.LocationKey})[port.LocationKey]
		r, old, found, err = p.move(ctx, number, run, nil)
	}
	full := port.Location + " has no other free Server at the moment"
	if err == nil && !found && in.SameCountry && undiscovered == nil {
		var others []store.Location
		if others, err = p.sameCountry(ctx, port.LocationKey); err != nil {
			return RotateResult{}, fmt.Errorf("Port %d is left as it is: %w", number, err)
		}
		if len(others) == 0 {
			full += " and is the only Location of its country"
		}
		for _, other := range others {
			if undiscovered = p.discover(ctx, []string{other.Key})[other.Key]; undiscovered != nil {
				break
			}
			if r, old, found, err = p.move(ctx, number, run, &other); err != nil || found {
				break
			}
			full += ", nor has " + other.Name
		}
	}
	if err != nil {
		return RotateResult{}, err
	}
	if !found {
		why := fmt.Sprintf("%s; Port %d is left as it is", full, number)
		if undiscovered != nil {
			why += fmt.Sprintf(" (cannot look for new ones: %v)", undiscovered)
		}
		return RotateResult{}, errors.New(why)
	}

	out, err := p.await(ctx, []started{r}, "was moved to another Server but is not online there")
	if err != nil {
		return RotateResult{}, err
	}
	result := RotateResult{out[0], old}
	if result.Problem == "" {
		switch {
		case result.ExitIP == "":
			result.Problem = fmt.Sprintf("Port %d is online on another Server, but the new Exit IP is unknown: no lookup service answered", number)
		case old == unknownExitIP:
			result.Problem = fmt.Sprintf("Port %d is online on another Server with Exit IP %s, but the old Exit IP was unknown, so the change cannot be confirmed", number, result.ExitIP)
		case old == result.ExitIP:
			result.Problem = fmt.Sprintf("Port %d is online on another Server, but its Exit IP is still %s", number, old)
		}
	}
	return result, nil
}

// beginRotate checks that the Port runs and that no other rotation has it.
func (p *ports) beginRotate(number int) (store.Port, *live, error) {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	if err := p.ready(); err != nil {
		return store.Port{}, nil, err
	}
	if _, err := (Selection{Number: number}).indexes(p.account.state.Ports); err != nil {
		return store.Port{}, nil, err
	}
	port, l := p.port(number), p.live[number]
	switch {
	case !port.On:
		return port, l, fmt.Errorf("Port %d is stopped; start it with: pfarm start %d", number, number)
	case !l.running():
		return port, l, fmt.Errorf("Port %d is not running: %s", number, p.row(port).LastError)
	case p.rotating[number]:
		return port, l, fmt.Errorf("Port %d is being rotated already", number)
	}
	if p.rotating == nil {
		p.rotating = map[int]bool{}
	}
	p.rotating[number] = true
	return port, l, nil
}

// sameCountry returns the next few Locations of the country after the one with
// this key, in the order of the list, so that rotations go round the country.
func (p *ports) sameCountry(ctx context.Context, key string) ([]store.Location, error) {
	all, _, err := p.provider(key).locations(ctx)
	if err != nil {
		return nil, err
	}
	own := slices.IndexFunc(all, func(l store.Location) bool { return l.Key == key })
	if own < 0 {
		return nil, errors.New("its Location is no longer listed")
	}
	var others []store.Location
	for _, l := range slices.Concat(all[own+1:], all[:own]) {
		if l.CountryCode == all[own].CountryCode && len(others) < maxOtherLocations {
			others = append(others, l)
		}
	}
	return others, nil
}

// move replaces run with one on the next free usable Server, if there is one, of
// the Port's Location or of another one.
// One hold of account.mu covers the choice and the change, so no other Port can
// take the Server, and a stop or rm since beginRotate wins.
func (p *ports) move(ctx context.Context, number int, run *live, to *store.Location) (_ started, old string, found bool, _ error) {
	p.account.mu.Lock()
	defer p.account.mu.Unlock()
	if err := cmp.Or(ctx.Err(), p.ready()); err != nil {
		return started{}, "", false, err
	}
	if p.live[number] != run || !run.running() {
		return started{}, "", false, fmt.Errorf("Port %d was stopped, started or removed meanwhile; it was not rotated", number)
	}
	port := p.port(number)
	if to != nil {
		port.Location, port.LocationKey = to.Name, to.Key
	}
	if errors.Is(p.provider(port.LocationKey).held(), errKeyBusy) {
		return started{}, "", false, fmt.Errorf("Port %d is left as it is: the last attempt that the NordLynx key is allowed is under way, and a move could end it; wait for it (see: pfarm ls), then rotate again", number)
	}
	server, found := p.nextServer(p.account.state, port)
	if !found {
		return started{}, "", false, nil
	}
	if err := p.change(number, func(saved *store.Port, known []store.Server) []store.Server {
		saved.Location, saved.LocationKey = port.Location, port.LocationKey
		setServer(saved, server)
		return known
	}); err != nil {
		return started{}, "", false, err
	}
	old = run.was
	if run.state == stateOnline {
		old = cmp.Or(run.exitIP, unknownExitIP)
	}
	p.provider(port.LocationKey).allow()
	run.cancel()
	r := p.launch(p.port(number))
	r.live.was = old // for a rotation before this one is online
	r.live.refusals, r.live.refusedBy = run.refusals, run.refusedBy
	return r, old, true, nil
}

// nextServer returns the first free usable Server after the Port's own, in
// the Provider's order. Unlike free, which prefers the last one that worked, this goes
// round the whole pool instead of back and forth between two.
func (p *ports) nextServer(state store.State, port store.Port) (string, bool) {
	now, health := time.Now(), p.healthOf(p.provider(port.LocationKey))
	known := state.Pools[port.LocationKey]
	own := slices.IndexFunc(known, func(s store.Server) bool { return s.IP == port.Server })
	for i := range known {
		ip := known[(own+1+i)%len(known)].IP
		// Number 0: the Port's own Server is held too.
		if !held(state.Ports, ip, 0) && !health.Dead(ip, now) && !pool.Refused(known, ip, now) {
			return ip, true
		}
	}
	return "", false
}
