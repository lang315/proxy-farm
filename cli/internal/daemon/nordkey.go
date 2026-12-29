package daemon

// The key lockout. WireGuard is silent: a wrong key looks just like a Server that
// does not answer, and handshakes that never complete got an account suspended
// (desktop spec §6.4, "Provider safety"). So a NordLynx key that has never worked
// gets 3 attempts over all Ports, and then only the user can allow another one.
//
// An attempt is counted on disk before its process starts, and taken back only if
// there was no process. So neither a crash, nor a stop, nor a clean end of serve
// starts the count over, and at no time are more attempts under way than may fail.
//
// A failure during an Incident counts too. All NordVPN Ports fail together when the
// key is bad, and HMA's may be failing for a reason of their own, so nothing here
// tells an outage from a bad key for certain. A key that has worked is not concerned.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"sync"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/pool"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

const unprovenAttempts = 3

var (
	errKeyBusy = fmt.Errorf("the NordLynx key has not worked yet, so at most %d attempts are made; this Port goes on once one of those under way has a tunnel", unprovenAttempts)

	errKeyLocked = errors.New("stopped to protect your NordVPN account: the NordLynx key has never worked, and too many attempts got no tunnel. " +
		"The key may be wrong or revoked, the subscription may have ended, or the network may block WireGuard (UDP port 51820). " +
		"Fix that, then allow one more attempt with pfarm start <port number>, or sign in again with pfarm login nordvpn")
)

// nordKey returns what is known about the key that is signed in with. It needs mu.
func (a *account) nordKey() store.NordKey {
	// The key is 32 random bytes, which no part of a hash gives away.
	hash := sha256.Sum256([]byte(a.secrets.NordLynxKey))
	id := hex.EncodeToString(hash[:8])
	if a.state.NordKey.ID == id {
		return a.state.NordKey
	}
	return store.NordKey{ID: id}
}

// saveNordKey needs mu.
func (a *account) saveNordKey(k store.NordKey) error {
	next := a.state
	next.NordKey = k
	return a.save(next)
}

func (n nordProvider) held() error {
	k := n.nordKey()
	switch {
	case k.Proven || k.Attempts < unprovenAttempts:
		return nil
	case n.nordFlying[k.ID] > 0:
		return errKeyBusy
	}
	return errKeyLocked
}

// allowOne lets a locked key make one more attempt. It needs mu.
func (n nordProvider) allowOne() error {
	if !errors.Is(n.held(), errKeyLocked) {
		return nil
	}
	k := n.nordKey()
	k.Attempts = unprovenAttempts - 1
	return n.saveNordKey(k)
}

// recheck is part of start and rotate, but not of add.
func (n nordProvider) recheck(context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.allowOne()
}

// tunnel is the only way to a config with the key. It reserves the attempt.
func (n nordProvider) tunnel(port store.Port, l *live) (c engine.Config, report func(outcome), _ error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, err := range []error{l.ctx.Err(), n.ready(), n.held()} {
		if err != nil {
			return c, nil, err
		}
	}
	publicKey := pool.PublicKey(n.state.Pools[port.LocationKey], port.Server)
	if publicKey == "" {
		return c, nil, fmt.Errorf("the public key of Server %s is not known", port.Server)
	}
	c = engine.Config{Server: port.Server, PrivateKey: n.secrets.NordLynxKey, PublicKey: publicKey}
	k := n.nordKey()
	if k.Proven {
		return c, func(outcome) {}, nil
	}
	k.Attempts++
	if err := n.saveNordKey(k); err != nil {
		return engine.Config{}, nil, fmt.Errorf("cannot record the attempt, so it is not made: %w", err)
	}
	n.nordFlying[k.ID]++
	var once sync.Once
	return c, func(o outcome) { once.Do(func() { n.landed(k.ID, o) }) }, nil
}

// landed ends an attempt with the key that has this ID.
func (n nordProvider) landed(id string, o outcome) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nordFlying[id]--
	if k := n.state.NordKey; k.ID == id && !k.Proven && o != noTunnel {
		if k.Attempts--; o == tunnelWorked {
			k = store.NordKey{ID: id, Proven: true}
			log.Print("the NordLynx key works")
		}
		if err := n.saveNordKey(k); err != nil {
			log.Printf("cannot save the state of the NordLynx key: %v", err)
			if k.Proven {
				n.state.NordKey = k // a full disk must not stop Ports that work
			}
		}
	}
	n.ports.keyChanged()
}

// keyChanged ends the wait of the Ports that the key held up, if it no longer
// does, and all back-offs if it is locked: there is no timer then. The Ports look
// at the key again before anything else. It needs account.mu.
func (p *ports) keyChanged() {
	err := p.nordvpn.held()
	if errors.Is(err, errKeyBusy) {
		return
	}
	for number, l := range p.live {
		if p.providerOf(number) == p.nordvpn && l.running() && l.wake != nil && (l.blocked || err != nil) {
			l.wake()
		}
	}
}

// keyEntered lets the Ports that are not online try the key that the user has just
// signed in with: as far as its attempts go if it is another one, and once if it was
// locked. It needs mu.
func (n nordProvider) keyEntered() {
	if err := n.allowOne(); err != nil {
		log.Printf("cannot allow another attempt: %v", err)
	}
	p := n.ports
	for number, l := range p.live {
		if p.providerOf(number) != p.nordvpn || !l.running() {
			continue
		}
		l.retryNow()
		if l.blocked {
			l.wake()
		}
	}
}
