package hma

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Discover returns the Servers that one Location has at the moment, as IPv4
// addresses in HMA's order. Call it for a Location in use only, never for the
// whole list: the HMA app does not do that either.
func (c *Client) Discover(ctx context.Context, tenant, accessToken, locationKey string) ([]string, error) {
	var answer struct {
		Status struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"status"`
		Data struct {
			IPs []struct {
				IP       string `json:"ip"`
				Protocol string `json:"protocol"`
				Geo      struct {
					Key string `json:"location_key"`
				} `json:"geo"`
			} `json:"ips"`
		} `json:"data"`
	}
	header := seHeader(tenant)
	header["Authorization"] = []string{"Bearer " + accessToken}
	address := c.api + "/discovery/v9/discover?location_key=" + url.QueryEscape(locationKey)
	if err := c.call(ctx, "server discovery", "GET", address, header, nil, &answer); err != nil {
		return nil, err
	}
	if answer.Status.Code != 0 {
		return nil, fmt.Errorf("%w: server discovery status %d: %s", ErrRejected, answer.Status.Code, answer.Status.Message)
	}
	var servers []string
	for _, s := range answer.Data.IPs {
		ip, err := netip.ParseAddr(s.IP)
		// The answer also lists other protocols, and may list other cities.
		if err == nil && ip.Is4() && s.Protocol == "openvpn" && s.Geo.Key == locationKey && !slices.Contains(servers, s.IP) {
			servers = append(servers, s.IP)
		}
	}
	return servers, nil
}

// Expiry reads when an access token expires. The signature is not checked: it
// only says when to get another one. The zero time stands for an unreadable
// token.
func Expiry(accessToken string) time.Time {
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil || json.Unmarshal(data, &claims) != nil || claims.Exp == 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}
