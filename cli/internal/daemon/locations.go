package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lang315/proxy-farm/cli/internal/store"
)

type LocationsRequest struct {
	Filter string `json:"filter"`
}

// Location is one Location of the list.
type Location struct {
	store.Location
	// Servers is the size of its Server pool; 0 if nobody asked about it yet.
	Servers int `json:"servers,omitempty"`
}

type LocationsResult struct {
	Locations []Location `json:"locations"`
	// Warning says why the list is an old one; empty otherwise.
	Warning string `json:"warning,omitempty"`
}

// listLocations lists what the Providers sell that the user is signed in to.
func (p *ports) listLocations(ctx context.Context, in LocationsRequest) (LocationsResult, error) {
	out := LocationsResult{Locations: []Location{}}
	signedIn := false
	for _, v := range p.providers() {
		all, warning, err := v.locations(ctx)
		if errors.Is(err, errNotSignedIn) {
			continue
		}
		if err != nil {
			return LocationsResult{}, err
		}
		signedIn = true
		out.Warning = cmp.Or(out.Warning, warning)
		state, _ := p.account.snapshot()
		for _, location := range all {
			if location.Matches(in.Filter) {
				out.Locations = append(out.Locations, Location{location, len(state.Pools[location.Key])})
			}
		}
	}
	if !signedIn {
		return LocationsResult{}, errNotSignedIn
	}
	return out, nil
}

// find returns the Location with exactly this name. Any other text is an error
// that lists close matches: a guess could pick the wrong country.
func (p *ports) find(ctx context.Context, name string) (store.Location, error) {
	all, warning, err := p.provider(name).locations(ctx)
	if err != nil {
		return store.Location{}, err
	}
	if len(all) == 0 && warning != "" {
		return store.Location{}, errors.New(warning)
	}
	name = strings.TrimSpace(name)
	for _, location := range all {
		if strings.EqualFold(location.Name, name) {
			return location, nil
		}
	}
	matches := closeMatches(all, name)
	if len(matches) == 0 {
		return store.Location{}, fmt.Errorf("no Location is named %q; to list them all: pfarm locations", name)
	}
	const most = 10
	more := ""
	if len(matches) > most {
		more = fmt.Sprintf("\n  and %d more; see: pfarm locations", len(matches)-most)
		matches = matches[:most]
	}
	return store.Location{}, fmt.Errorf("no Location is named %q; close matches:\n  %s%s", name, strings.Join(matches, "\n  "), more)
}

// closeMatches returns the names of what `locations` would list for the text,
// or else of the Locations that differ from it by a typing mistake.
func closeMatches(all []store.Location, text string) []string {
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
