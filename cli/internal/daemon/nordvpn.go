package daemon

// NordVPN as a Provider. So far only the sign-in: its Locations and Ports are
// not there yet.

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

var errNotSignedInNordVPN = fmt.Errorf("%w nordvpn", errNotSignedIn)

// loginNordVPN takes an access token or the NordLynx key itself in in.Key and
// keeps only the key. A sign-in that fails leaves the one before.
func (a *account) loginNordVPN(ctx context.Context, in LoginRequest) (struct{}, error) {
	key := strings.TrimSpace(in.Key)
	a.nordTurn.Lock()
	defer a.nordTurn.Unlock()
	if !nordvpn.IsKey(key) {
		if !nordvpn.IsToken(key) {
			return struct{}{}, errors.New("that is neither a Nord access token (64 hex digits) nor a NordLynx private key (44 characters of base64)")
		}
		var err error
		if key, err = a.nord.Exchange(ctx, key); err != nil {
			log.Printf("NordVPN login failed: %v", err)
			return struct{}{}, err
		}
	}
	redact.Add(key)
	a.mu.Lock()
	defer a.mu.Unlock()
	secrets := a.secrets
	secrets.NordLynxKey = key
	secrets.ProxyPassword = cmp.Or(secrets.ProxyPassword, rand.Text())
	redact.Add(secrets.ProxyPassword)
	if err := store.SaveSecrets(a.dir, secrets); err != nil {
		return struct{}{}, err
	}
	a.secrets = secrets
	log.Print("signed in to NordVPN")
	return struct{}{}, nil
}

type nordProvider struct{ *account }

func (n nordProvider) ready() error {
	if n.secrets.NordLynxKey == "" {
		return errNotSignedInNordVPN
	}
	return nil
}

// The key does not expire, so there is nothing to renew or to be refused.
func (nordProvider) problem() string               { return "" }
func (nordProvider) denied() error                 { return nil }
func (nordProvider) tryNow()                       {}
func (nordProvider) recheck(context.Context) error { return nil }
func (nordProvider) upkeep(context.Context)        {}

func (n nordProvider) locations(context.Context) ([]store.Location, string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.ready(); err != nil {
		return nil, "", err
	}
	return nil, "NordVPN's Locations cannot be listed yet", nil
}

func (nordProvider) discover(context.Context, []string) map[string]error { return nil }

func (nordProvider) tunnel(store.Port, *live) (engine.Config, error) {
	return engine.Config{}, errors.New("NordVPN Ports are not supported yet")
}

func (nordProvider) refused(_ context.Context, _ int, _ *live, err error) (error, bool) {
	return err, false
}
