package hma

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Location is one city HMA sells.
type Location struct {
	// Name is what the user types: HMA's location key in lower case, such as
	// us-or-portland. The key tells apart cities of the same name.
	Name        string `json:"name"`
	Key         string `json:"key"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	City        string `json:"city"`
}

var notInName = regexp.MustCompile(`[^a-z0-9]+`)

// Matches reports whether filter is the country code, or begins a word of the
// country name or city; case is ignored. Any other substring would make "us"
// list Australia and Russia. An empty filter matches everything.
func (l Location) Matches(filter string) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	wordStart := func(s string) bool { return strings.Contains(" "+strings.ToLower(s), " "+f) }
	return f == "" || strings.EqualFold(l.CountryCode, f) || wordStart(l.Country) || wordStart(l.City)
}

// Locations fetches the active Locations, sorted by country and city. The app
// sends no token here. It discovers no Server.
func (c *Client) Locations(ctx context.Context, tenant string) ([]Location, error) {
	var answer struct {
		Status struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"status"`
		Data struct {
			Geos []struct {
				Key         string `json:"location_key"`
				Name        string `json:"location_name"`
				CountryCode string `json:"country_code"`
				Country     string `json:"country"`
				State       string `json:"state"`
				Cities      []struct {
					Key   string `json:"location_key"`
					Name  string `json:"location_name"`
					City  string `json:"location_city"`
					State string `json:"state"`
				} `json:"cities"`
			} `json:"geos"`
		} `json:"data"`
	}
	header := seHeader(tenant)
	header["SE-Client-Locale"] = []string{"en-US"}
	if err := c.call(ctx, "location list", "GET", c.api+"/discovery/v12/geos", header, nil, &answer); err != nil {
		return nil, err
	}
	if answer.Status.Code != 0 {
		return nil, fmt.Errorf("%w: location list status %d: %s", ErrRejected, answer.Status.Code, answer.Status.Message)
	}
	active := func(state string) bool { return state == "" || state == "active" }
	var list []Location
	for _, country := range answer.Data.Geos {
		if country.Key == "" || !active(country.State) {
			continue
		}
		for _, city := range country.Cities {
			name := strings.Trim(notInName.ReplaceAllString(strings.ToLower(city.Key), "-"), "-")
			if name == "" || !active(city.State) {
				continue
			}
			list = append(list, Location{
				Name:        name,
				Key:         city.Key,
				Country:     cmp.Or(country.Country, country.Name),
				CountryCode: cmp.Or(country.CountryCode, country.Key),
				City:        cmp.Or(city.City, city.Name),
			})
		}
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: the location list is empty", ErrResponse)
	}
	// A name stands for one Location.
	slices.SortFunc(list, func(a, b Location) int { return strings.Compare(a.Name, b.Name) })
	list = slices.CompactFunc(list, func(a, b Location) bool { return a.Name == b.Name })
	slices.SortStableFunc(list, func(a, b Location) int {
		return cmp.Or(strings.Compare(a.Country, b.Country), strings.Compare(a.City, b.City))
	})
	return list, nil
}
