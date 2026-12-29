package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// How long an old list does before Nord is asked again, once it has not given a new
// one. Otherwise rediscover would ask every 10 minutes, as an old list is no failure.
const nordListPause = time.Hour

// nordCache is nordvpn-servers.json: public data, safe to delete.
type nordCache struct {
	FetchedAt int64              `json:"fetchedAt"` // Unix ms
	Locations []nordvpn.Location `json:"locations"`
}

// nordList is NordVPN's list of Locations and their Servers.
type nordList struct {
	path  string
	fetch func(context.Context) ([]nordvpn.Location, error)
	// turn makes callers take turns. A channel, so that a caller who gives up
	// does not wait, and so that synctest sees the wait.
	turn chan struct{}
	// cache is the latest list, from the file or in place of one that could not be
	// written. It belongs to the holder of turn.
	cache nordCache
	// failures and err let those who waited for a fetch that failed share its
	// outcome instead of asking Nord again. err, and when it was, belong to the holder
	// of turn.
	failures atomic.Int64
	err      error
	failedAt time.Time
}

func newNordList(dir string, fetch func(context.Context) ([]nordvpn.Location, error)) *nordList {
	return &nordList{path: filepath.Join(dir, "nordvpn-servers.json"), fetch: fetch, turn: make(chan struct{}, 1)}
}

// all returns every Location, from the cache while it is younger than 12 h, and
// for another hour each time that Nord does not answer.
func (n *nordList) all(ctx context.Context) ([]nordvpn.Location, string, error) {
	failures := n.failures.Load()
	select {
	case n.turn <- struct{}{}:
		defer func() { <-n.turn }()
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	if len(n.cache.Locations) == 0 {
		// A missing or unreadable file is only fetched again.
		if data, err := os.ReadFile(n.path); err == nil && json.Unmarshal(data, &n.cache) != nil {
			n.cache = nordCache{}
		}
	}
	cache := n.cache
	fetched := time.UnixMilli(cache.FetchedAt)
	// A time in the future means the clock was set back: fetch again.
	if age := time.Since(fetched); len(cache.Locations) > 0 && age >= 0 && age < locationsTTL {
		return cache.Locations, "", nil
	}
	err := n.err
	age := time.Since(n.failedAt)
	paused := len(cache.Locations) > 0 && age >= 0 && age < nordListPause
	if n.failures.Load() == failures && !paused {
		var list []nordvpn.Location
		if list, err = n.fetch(ctx); err == nil {
			n.cache = nordCache{time.Now().UnixMilli(), list}
			data, err := json.Marshal(n.cache)
			if err == nil {
				err = store.WriteFile(n.path, data)
			}
			if err != nil {
				log.Printf("cannot save NordVPN's Location list: %v", err)
			}
			return list, "", nil
		}
		if ctx.Err() == nil { // not because this caller gave up
			n.err, n.failedAt = err, time.Now().Round(0) // this clock goes on while a laptop sleeps
			n.failures.Add(1)
		}
		log.Printf("cannot refresh NordVPN's Location list: %v", err)
	}
	if len(cache.Locations) == 0 {
		return nil, "", err
	}
	return cache.Locations, redact.String(fmt.Sprintf("cannot refresh NordVPN's Location list (%v); showing the one from %s", err, fetched.Format("2006-01-02 15:04"))), nil
}
