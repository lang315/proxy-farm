package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

type LocationsRequest struct {
	Filter string `json:"filter"`
}

// Location is one Location of the list.
type Location struct {
	hma.Location
	// Servers is the size of its Server pool; 0 if HMA was not asked about it yet.
	Servers int `json:"servers,omitempty"`
}

type LocationsResult struct {
	Locations []Location `json:"locations"`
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
	state, _ := l.account.snapshot()
	out := LocationsResult{Locations: []Location{}, Warning: warning}
	for _, location := range all {
		if location.Matches(in.Filter) {
			out.Locations = append(out.Locations, Location{location, len(state.Pools[location.Key])})
		}
	}
	return out, nil
}

// all returns every Location, from the cache while it is younger than 12 h.
func (l *locations) all(ctx context.Context) ([]hma.Location, string, error) {
	state, _ := l.account.snapshot()
	device := state.Device
	if device == nil {
		return nil, "", errNotSignedIn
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

// find returns the Location with exactly this name. Any other text is an error
// that lists close matches: a guess could pick the wrong country.
func (l *locations) find(ctx context.Context, name string) (hma.Location, error) {
	all, _, err := l.all(ctx)
	if err != nil {
		return hma.Location{}, err
	}
	name = strings.TrimSpace(name)
	for _, location := range all {
		if strings.EqualFold(location.Name, name) {
			return location, nil
		}
	}
	matches := closeMatches(all, name)
	if len(matches) == 0 {
		return hma.Location{}, fmt.Errorf("no Location is named %q; to list them all: pfarm locations", name)
	}
	const most = 10
	more := ""
	if len(matches) > most {
		more = fmt.Sprintf("\n  and %d more; see: pfarm locations", len(matches)-most)
		matches = matches[:most]
	}
	return hma.Location{}, fmt.Errorf("no Location is named %q; close matches:\n  %s%s", name, strings.Join(matches, "\n  "), more)
}

// closeMatches returns the names of what `locations` would list for the text,
// or else of the Locations that differ from it by a typing mistake.
func closeMatches(all []hma.Location, text string) []string {
	text = strings.ToLower(text)
	if text == "" {
		return nil
	}
	var found, similar []string
	for _, location := range all {
		city := strings.ToLower(location.City)
		if location.Matches(text) || strings.Contains(location.Name, text) {
			found = append(found, location.Name)
		} else if limit := max(1, len(text)/4); distance(text, location.Name) <= limit || distance(text, city) <= limit {
			similar = append(similar, location.Name)
		}
	}
	if len(found) > 0 {
		return found
	}
	return similar
}

// distance counts the edits that turn a into b (Levenshtein).
func distance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		diagonal := row[0]
		row[0] = i + 1
		for j := range len(b) {
			replace := diagonal
			if a[i] != b[j] {
				replace++
			}
			diagonal = row[j+1]
			row[j+1] = min(replace, row[j]+1, row[j+1]+1)
		}
	}
	return row[len(b)]
}
