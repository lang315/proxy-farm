package daemon

// NordVPN as a Provider. What protects the account from a key that does not work is
// in nordkey.go.

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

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
	a.nordRenewed()
	return struct{}{}, nil
}

type nordProvider struct {
	*account
	ports *ports
	list  *nordList
}

// How many Servers of a Location a Port can choose from: the least loaded ones.
const nordServers = 100

func (n nordProvider) ready() error {
	if n.secrets.NordLynxKey == "" {
		return errNotSignedInNordVPN
	}
	return nil
}

// The key does not expire, so there is nothing to renew. That it may not work is
// the matter of held.
func (nordProvider) problem() string        { return "" }
func (nordProvider) denied() error          { return nil }
func (nordProvider) upkeep(context.Context) {}

// Neither lifts a lockout, as no Port may come of it: that is the matter of allow.
func (nordProvider) tryNow()                       {}
func (nordProvider) recheck(context.Context) error { return nil }

func (n nordProvider) locations(ctx context.Context) ([]store.Location, string, error) {
	n.mu.Lock()
	err := n.ready()
	n.mu.Unlock()
	if err != nil {
		return nil, "", err // a stored list does not replace a sign-in
	}
	list, warning, err := n.list.all(ctx)
	all := make([]store.Location, len(list))
	for i, l := range list {
		all[i] = l.Location
	}
	return all, warning, err
}

// discover takes the Servers from the list, which is one request for all
// Locations every 12 hours.
func (n nordProvider) discover(ctx context.Context, keys []string) map[string]error {
	failed := map[string]error{}
	list, _, err := n.list.all(ctx)
	for _, key := range keys {
		i := slices.IndexFunc(list, func(l nordvpn.Location) bool { return l.Key == key })
		switch {
		case err != nil:
			failed[key] = err
		case i < 0:
			failed[key] = fmt.Errorf("NordVPN no longer lists %s", key)
		default:
			var servers []string
			publicKeys := map[string]string{}
			for _, s := range list[i].Pool { // the least loaded first
				ip := s.IP.String()
				publicKeys[ip] = s.PublicKey
				if len(servers) < nordServers {
					servers = append(servers, ip)
				}
			}
			failed[key] = n.ports.learnKeys(key, servers, publicKeys)
		}
	}
	return failed
}

func (nordProvider) refused(_ context.Context, _ int, _ *live, err error) (error, bool) {
	return err, false
}
