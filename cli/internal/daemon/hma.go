package daemon

// HMA as a provider. How its sign-in is kept alive is in signin.go, and what its
// Device password has to do with refusals in credentials.go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// hmaProvider has denied, tryNow and recheck from the account.
type hmaProvider struct {
	*account
	ports *ports
}

func (h hmaProvider) ready() error {
	if !h.signedIn() { // possibly signed out a moment ago
		return errNotSignedInHMA
	}
	return nil
}

func (h hmaProvider) problem() string {
	if h.state.Device == nil {
		return ""
	}
	return h.state.Device.Problem
}

func (h hmaProvider) upkeep(ctx context.Context) { h.ports.refetchOld(ctx) }

func (h hmaProvider) held() error { return nil } // a wrong password is refused, not silent
func (h hmaProvider) allow()      {}

func (h hmaProvider) tunnel(port store.Port, l *live) (engine.Config, func(outcome), error) {
	device, secrets, err := h.ports.credentials(l)
	return engine.Config{Server: port.Server, Username: device.UDID, Password: secrets.DevicePassword, CA: device.CA}, func(outcome) {}, err
}

func (h hmaProvider) locations(ctx context.Context) ([]store.Location, string, error) {
	return h.ports.locations.all(ctx)
}

// discover asks HMA for one Location at a time.
func (h hmaProvider) discover(ctx context.Context, keys []string) map[string]error {
	failed := map[string]error{}
	a := h.account
	token, tenant, err := a.session(ctx, "")
	renewed := false
	for _, key := range keys {
		if failed[key] = err; err != nil {
			continue
		}
		var servers []string
		servers, failed[key] = a.hma.Discover(ctx, tenant, token, key)
		if errors.Is(failed[key], hma.ErrUnauthorized) && !renewed {
			renewed = true
			if token, tenant, err = a.session(ctx, token); err != nil {
				failed[key] = err
				continue
			}
			servers, failed[key] = a.hma.Discover(ctx, tenant, token, key)
		}
		if failed[key] == nil {
			failed[key] = h.ports.learn(key, servers)
		}
	}
	return failed
}

const locationsTTL = 12 * time.Hour

// locationCache is locations.json: public data, safe to delete.
type locationCache struct {
	FetchedAt int64            `json:"fetchedAt"` // Unix ms
	Locations []store.Location `json:"locations"`
}

// locations is HMA's list.
type locations struct {
	account *account
	// mu makes fetches take turns. It is not account.mu: a slow HMA must not
	// hold up logout.
	mu sync.Mutex
}

// all returns every Location, from the cache while it is younger than 12 h.
func (l *locations) all(ctx context.Context) ([]store.Location, string, error) {
	state, _ := l.account.snapshot()
	device := state.Device
	if device == nil {
		return nil, "", errNotSignedInHMA
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	path := filepath.Join(l.account.dir, "locations.json")
	var cache locationCache
	// A missing or unreadable cache is only fetched again.
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &cache) != nil {
		cache = locationCache{}
	}
	fetched := time.UnixMilli(cache.FetchedAt)
	// A time in the future means the clock was set back: fetch again.
	if age := time.Since(fetched); len(cache.Locations) > 0 && age >= 0 && age < locationsTTL {
		return cache.Locations, "", nil
	}
	list, err := l.account.hma.Locations(ctx, device.Tenant)
	if err != nil {
		if len(cache.Locations) == 0 {
			return nil, "", err
		}
		log.Printf("cannot refresh the Location list: %v", err)
		return cache.Locations, redact.String(fmt.Sprintf("cannot refresh the Location list (%v); showing the one from %s", err, fetched.Format("2006-01-02 15:04"))), nil
	}
	data, err := json.Marshal(locationCache{time.Now().UnixMilli(), list})
	if err == nil {
		err = store.WriteFile(path, data)
	}
	if err != nil {
		log.Printf("cannot save the Location list: %v", err)
	}
	return list, "", nil
}
