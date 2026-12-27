package daemon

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

	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

type LocationsRequest struct {
	Filter string `json:"filter"`
}

type LocationsResult struct {
	Locations []hma.Location `json:"locations"`
	// Warning says why the list is an old one; empty otherwise.
	Warning string `json:"warning,omitempty"`
}

const locationsTTL = 12 * time.Hour

// locationCache is locations.json: public data, safe to delete.
type locationCache struct {
	FetchedAt int64          `json:"fetchedAt"` // Unix ms
	Locations []hma.Location `json:"locations"`
}

type locations struct {
	account *account
	// mu makes fetches take turns. It is not account.mu: a slow HMA must not
	// hold up logout.
	mu sync.Mutex
}

func (l *locations) list(ctx context.Context, in LocationsRequest) (LocationsResult, error) {
	all, warning, err := l.all(ctx)
	if err != nil {
		return LocationsResult{}, err
	}
	out := LocationsResult{Locations: []hma.Location{}, Warning: warning}
	for _, location := range all {
		if location.Matches(in.Filter) {
			out.Locations = append(out.Locations, location)
		}
	}
	return out, nil
}

// all returns every Location, from the cache while it is younger than 12 h.
func (l *locations) all(ctx context.Context) ([]hma.Location, string, error) {
	l.account.mu.Lock()
	device := l.account.state.Device
	l.account.mu.Unlock()
	if device == nil {
		return nil, "", errors.New("not signed in; run: pfarm login")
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
