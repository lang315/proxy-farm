package daemon

// The seam between what all Ports share and what differs between the Providers.

import (
	"context"
	"strings"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// provider is one VPN service together with the user's sign-in to it. Where not
// said otherwise, a method takes account.mu itself.
type provider interface {
	// ready says why none of its Ports can be started: an errNotSignedIn. It needs
	// account.mu.
	ready() error
	// problem is why its Ports will not work for long, online or not; empty if
	// there is nothing. It needs account.mu.
	problem() string
	// denied is an error while serve must not use the sign-in by itself. It needs
	// account.mu.
	denied() error

	// tryNow ends that: the user has run a command on one of its Ports.
	tryNow()
	// recheck uses the sign-in again if it was refused last time, and returns the
	// error if it still is.
	recheck(ctx context.Context) error
	// upkeep renews what has grown old in the sign-in.
	upkeep(ctx context.Context)

	// locations returns every Location that it sells, and why the list is an old
	// one, if it is.
	locations(ctx context.Context) (all []store.Location, warning string, err error)
	// discover looks for the Servers of these Locations, keeps them with
	// ports.learn, and returns the errors by location_key.
	discover(ctx context.Context, keys []string) map[string]error

	// tunnel returns the tunnel part of the config for the Port's next connection.
	// With an error there is no connection.
	tunnel(port store.Port, l *live) (engine.Config, error)
	// refused decides what it means that a Server refused a Port. again means that
	// the next connection need not wait, because it uses new credentials. Otherwise
	// it returns err with what came of it.
	refused(ctx context.Context, number int, l *live, err error) (_ error, again bool)
}

// Begins the names and keys of NordVPN's Locations. HMA's have no such prefix.
const nordvpnPrefix = "nordvpn:"

// provider says whose a Location is, by its key or by its name.
func (p *ports) provider(location string) provider {
	if p.nordvpn != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(location)), nordvpnPrefix) {
		return p.nordvpn
	}
	return p.hma
}

func (p *ports) providers() []provider {
	if p.nordvpn == nil {
		return []provider{p.hma}
	}
	return []provider{p.hma, p.nordvpn}
}

// providerOf needs account.mu.
func (p *ports) providerOf(number int) provider { return p.provider(p.port(number).LocationKey) }

// keysOf returns those of the keys that are v's.
func (p *ports) keysOf(v provider, keys []string) (own []string) {
	for _, key := range keys {
		if p.provider(key) == v {
			own = append(own, key)
		}
	}
	return own
}
