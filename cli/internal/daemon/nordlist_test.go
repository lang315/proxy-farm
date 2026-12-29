package daemon

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

var errNord = errors.New("Nord is down")

func TestNordList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		var calls int
		var fail error
		answer := []nordvpn.Location{{Location: store.Location{Name: "nordvpn:xx-a"}}}
		n := newNordList(dir, func(context.Context) ([]nordvpn.Location, error) {
			calls++
			time.Sleep(time.Second)
			if fail != nil {
				return nil, fail
			}
			return answer, nil
		})
		get := func(what string, wantCalls int, wantWarning bool) {
			t.Helper()
			list, warning, err := n.all(t.Context())
			if err != nil || len(list) != 1 || (warning != "") != wantWarning || calls != wantCalls {
				t.Errorf("%s: %v, %q, %v after %d calls", what, list, warning, err, calls)
			}
		}
		// together runs two callers, of which the second waits for the first.
		together := func() (out []error) {
			errs := make(chan error)
			for range 2 {
				go func() {
					_, _, err := n.all(t.Context())
					errs <- err
				}()
				time.Sleep(time.Millisecond)
			}
			return []error{<-errs, <-errs}
		}

		fail = errNord
		if errs := together(); !errors.Is(errs[0], errNord) || !errors.Is(errs[1], errNord) || calls != 1 {
			t.Errorf("two callers, no list: %v after %d calls", errs, calls)
		}
		fail = nil
		if errs := together(); errs[0] != nil || errs[1] != nil || calls != 2 {
			t.Errorf("two callers: %v after %d calls", errs, calls)
		}

		time.Sleep(locationsTTL - time.Minute)
		get("young", 2, false)
		time.Sleep(time.Minute)
		get("12 h old", 3, false)

		time.Sleep(locationsTTL)
		fail = errNord
		get("old, Nord down", 4, true)
		together()
		if calls != 5 {
			t.Errorf("two callers, old list: %d calls", calls)
		}
		fail = nil
		get("Nord back", 6, false)

		data, err := os.ReadFile(n.path)
		if err != nil {
			t.Fatal(err)
		}
		future := strings.Replace(string(data), `"fetchedAt":`, `"fetchedAt":9`, 1)
		if err := os.WriteFile(n.path, []byte(future), 0o600); err != nil {
			t.Fatal(err)
		}
		get("clock set back", 7, false)
		if err := os.WriteFile(n.path, []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
		get("junk", 8, false)

		// A caller that gives up does not wait for another's fetch.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		n.turn <- struct{}{}
		if _, _, err := n.all(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled = %v", err)
		}
		<-n.turn
	})
}

func TestListLocationsOfTwo(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, o := newTwo(t)
		defer n.close()
		hma := &other{ports: n.ports}
		n.hma = hma
		hma.all = []store.Location{{Name: "de-berlin", Key: "DE", Country: "Germany", CountryCode: "DE", City: "Berlin"},
			{Name: "vn-hanoi", Key: "VN", Country: "Viet Nam", CountryCode: "VN", City: "Hanoi"}}
		o.all = []store.Location{{Name: "nordvpn:de-hamburg", Key: "h", Country: "Germany", CountryCode: "DE", City: "Hamburg", Servers: 7},
			{Name: "nordvpn:vn-hanoi", Key: "n", Country: "Vietnam", CountryCode: "VN", City: "Hanoi", Servers: 2}}
		list := func() (names []string, warning string, err error) {
			out, err := n.listLocations(t.Context(), LocationsRequest{})
			for _, l := range out.Locations {
				names = append(names, l.Name)
			}
			return names, out.Warning, err
		}

		names, warning, err := list()
		if want := []string{"de-berlin", "nordvpn:de-hamburg", "vn-hanoi", "nordvpn:vn-hanoi"}; !slices.Equal(names, want) || warning != "" || err != nil {
			t.Errorf("both = %v, %q, %v", names, warning, err)
		}
		o.fail = errNord
		names, warning, err = list()
		if len(names) != 2 || warning != "cannot list the Locations of NordVPN: Nord is down" || err != nil {
			t.Errorf("one fails = %v, %q, %v", names, warning, err)
		}
		hma.fail = errDown
		if _, _, err = list(); !errors.Is(err, errNord) || !errors.Is(err, errDown) {
			t.Errorf("both fail = %v", err)
		}
		hma.fail = errNotSignedIn
		if _, _, err = list(); !errors.Is(err, errNord) {
			t.Errorf("the only one fails = %v", err)
		}
		o.fail = errNotSignedIn
		if _, _, err = list(); err != errNotSignedIn {
			t.Errorf("signed in to neither = %v", err)
		}
	})
}
