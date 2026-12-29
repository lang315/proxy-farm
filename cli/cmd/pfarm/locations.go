package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"text/tabwriter"

	"github.com/lang315/proxy-farm/cli/internal/daemon"
)

func locations(dir, filter string, asJSON bool) error {
	var result daemon.LocationsResult
	if err := call(dir, "locations", daemon.LocationsRequest{Filter: filter}, &result); err != nil {
		return err
	}
	if result.Warning != "" {
		fmt.Fprintln(os.Stderr, "pfarm: warning:", result.Warning)
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(result.Locations)
	}
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tCOUNTRY\tCITY\tSERVERS")
	for _, l := range result.Locations {
		servers := "?"
		if l.Servers > 0 {
			servers = strconv.Itoa(l.Servers)
		}
		if l.Virtual {
			l.City += " (virtual)"
		}
		fmt.Fprintf(table, "%s\t%s (%s)\t%s\t%s\n", l.Name, l.Country, l.CountryCode, l.City, servers)
	}
	return table.Flush()
}
