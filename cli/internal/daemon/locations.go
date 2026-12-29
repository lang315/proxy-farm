package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

type LocationsRequest struct {
	Filter string `json:"filter"`
}

type LocationsResult struct {
	Locations []store.Location `json:"locations"`
	// Warning says why a list is an old one or missing; empty otherwise.
	Warning string `json:"warning,omitempty"`
}

// listLocations lists what the Providers sell that the user is signed in to.
// One that fails does not hide the other.
func (p *ports) listLocations(ctx context.Context, in LocationsRequest) (LocationsResult, error) {
	providers := p.providers()
	answers := make([]struct {
		all     []store.Location
		warning string
		err     error
	}, len(providers))
	var wg sync.WaitGroup
	for i, v := range providers {
		wg.Go(func() { answers[i].all, answers[i].warning, answers[i].err = v.locations(ctx) })
	}
	wg.Wait()

	var all []store.Location
	var warnings []string
	var failed []error
	listed := false
	for i, a := range answers {
		switch {
		case errors.Is(a.err, errNotSignedIn):
		case a.err != nil:
			failed = append(failed, a.err)
			warnings = append(warnings, fmt.Sprintf("cannot list the Locations of %s: %v", providerNames[i], a.err))
		default:
			listed = true
			all = append(all, a.all...)
			if a.warning != "" {
				warnings = append(warnings, a.warning)
			}
		}
	}
	if !listed {
		return LocationsResult{}, cmp.Or(errors.Join(failed...), errNotSignedIn)
	}

	// By country, then city, so that what both sell there stands together. The
	// Providers may not name a country alike: its first name places it.
	countries := map[string]string{}
	for _, l := range all {
		countries[l.CountryCode] = cmp.Or(countries[l.CountryCode], l.Country)
	}
	slices.SortStableFunc(all, func(a, b store.Location) int {
		return cmp.Or(strings.Compare(countries[a.CountryCode], countries[b.CountryCode]),
			strings.Compare(a.CountryCode, b.CountryCode), strings.Compare(a.City, b.City))
	})

	out := LocationsResult{Locations: []store.Location{}, Warning: redact.String(strings.Join(warnings, "; "))}
	state, _ := p.account.snapshot()
	for _, location := range all {
		if location.Matches(in.Filter) {
			location.Servers = cmp.Or(location.Servers, len(state.Pools[location.Key]))
			out.Locations = append(out.Locations, location)
		}
	}
	return out, nil
}

// find returns the Location with exactly this name. Any other text is an error
// that lists close matches: a guess could pick the wrong country.
func (p *ports) find(ctx context.Context, name string) (store.Location, error) {
	v := p.provider(name)
	all, _, err := v.locations(ctx)
	name = strings.TrimSpace(name)
	for _, location := range all {
		if strings.EqualFold(location.Name, name) {
			return location, nil
		}
	}
	if v == p.hma {
		// Without a prefix it may be meant for NordVPN. That its list cannot be had
		// is not worth an error here.
		more, _, _ := p.nordvpn.locations(ctx)
		all = append(slices.Clip(all), more...)
	}
	matches := closeMatches(all, name)
	if len(matches) == 0 {
		return store.Location{}, cmp.Or(err, fmt.Errorf("no Location is named %q; to list them all: pfarm locations", name))
	}
	const most = 10
	more := ""
	if len(matches) > most {
		more = fmt.Sprintf("\n  and %d more; see: pfarm locations", len(matches)-most)
		matches = matches[:most]
	}
	return store.Location{}, fmt.Errorf("%w; close matches:\n  %s%s", cmp.Or(err, fmt.Errorf("no Location is named %q", name)), strings.Join(matches, "\n  "), more)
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
		} else if limit := max(1, len(text)/4); distance(text, location.Name) <= limit || distance(text, city) <= limit ||
			distance(text, strings.TrimPrefix(location.Name, nordvpn.LocationPrefix)) <= limit {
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
