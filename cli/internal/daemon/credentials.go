package daemon

// When HMA's Ports need new credentials. The Device password goes stale after about
// 7 days, and a Server refuses a stale one just like a Device it does not want.

import (
	"context"
	"log"
	"slices"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/pool"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// Refusals in a row that make the password suspect although another Port is
// online: that one may live on a connection from before it went stale.
const suspectAfter = 3

// credentials returns what a connection of the Port signs in with, and notes
// which ones they were.
func (p *ports) credentials(l *live) (device store.Device, secrets store.Secrets, err error) {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.signedIn() {
		return device, secrets, errNotSignedInHMA
	}
	l.credentialsAt = a.state.Device.CredentialsAt
	return *a.state.Device, a.secrets, nil
}

// refetch gets new credentials if needed, which is called under account.mu, says
// so. It returns when that has ended or ctx has, but does not break it off: HMA
// may have replaced the password already.
func (p *ports) refetch(ctx context.Context, needed func() bool) {
	done := make(chan struct{})
	p.account.mu.Lock()
	begin := p.ctx.Err() == nil && needed()
	if begin {
		p.wg.Go(func() {
			defer close(done)
			if err := p.fetch(p.ctx, needed); err != nil {
				log.Printf("cannot fetch new credentials: %v", err)
			}
		})
	}
	p.account.mu.Unlock()
	if begin {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
}

// refetchOld replaces credentials that are 7 days old while none of HMA's
// Ports is switched on, or that may belong to another Device.
func (p *ports) refetchOld(ctx context.Context) {
	p.refetch(ctx, func() bool {
		state := p.account.state
		d := state.Device
		on := slices.ContainsFunc(state.Ports, func(o store.Port) bool { return o.On && p.provider(o.LocationKey) == p.hma })
		return d != nil && p.account.secrets.LicenseKey != "" && !paused(d) &&
			(d.CredentialsAt == 0 || !recent(d.CredentialsAt, credentialsFor) && !on)
	})
}

// refused finds out whether the password is the reason why a Server refused a
// Port, and gets a new one if so. again means that there are new credentials since
// that connection, so the next one need not wait: that happens once for each new
// password. Otherwise it returns err with what came of it.
func (h hmaProvider) refused(ctx context.Context, number int, l *live, err error) (_ error, again bool) {
	p, suspect := h.ports, false
	p.set(func() {
		d := p.account.state.Device
		if ctx.Err() != nil || d == nil || l.state == stateOnline {
			return
		}
		if d.CredentialsAt != 0 && (l.credentialsAt != d.CredentialsAt || recent(d.CredentialsAt, refusedPause)) {
			return
		}
		server := p.port(number).Server
		if l.refusals++; !p.health.Incident(time.Now()) && !slices.Contains(l.refusedBy, server) {
			l.refusedBy = append(l.refusedBy, server)
		}
		suspect = d.CredentialsAt == 0 || l.refusals >= suspectAfter || !p.otherOnline(number)
	})
	if suspect {
		p.refetch(ctx, func() bool {
			d := p.account.state.Device
			return d != nil && (d.CredentialsAt == 0 || d.CredentialsAt == l.credentialsAt) && !paused(d)
		})
	}
	p.set(func() {
		if d := p.account.state.Device; d != nil && d.CredentialsAt != 0 && d.CredentialsAt != l.credentialsAt {
			l.failures = 0
			// A Port that was online has to record its drop first.
			if again = l.state != stateOnline && ctx.Err() == nil; again {
				l.state = stateQueued
			}
		} else if denied := h.denied(); denied != nil && l.refusals > 0 {
			err = denied
			return
		}
		if !again && ctx.Err() == nil {
			if err := p.judgeRefusal(number, l, time.Now()); err != nil {
				log.Printf("cannot save that a Server refused Port %d: %v", number, err)
			}
		}
	})
	return err, again
}

// renewed lets the Ports that were refused try the new credentials, through the
// start queue like any other. It needs account.mu.
func (p *ports) renewed() {
	for number, l := range p.live {
		if p.providerOf(number) != p.hma {
			continue
		}
		for _, server := range l.refusedBy {
			p.health.Revive(server)
		}
		if l.running() && (l.refusals > 0 || l.state == stateFailed) {
			l.retryNow()
		}
		l.refusals, l.refusedBy = 0, nil
	}
}

// judgeRefusal decides what a refusal says about the Server. It needs account.mu.
func (p *ports) judgeRefusal(number int, l *live, now time.Time) error {
	d := p.account.state.Device
	switch {
	case l.state == stateOnline, p.health.Incident(now), d == nil, l.credentialsAt != d.CredentialsAt:
		return nil // says nothing about the Server
	case recent(d.CredentialsAt, refusedPause):
		return p.change(number, func(port *store.Port, known []store.Server) []store.Server {
			return pool.Refuse(known, port.Server, now)
		})
	}
	// It is refused for certain once another one accepts the same credentials; see
	// connected. Until then the Port only moves on.
	p.health.Bury(p.port(number).Server, now)
	return nil
}
