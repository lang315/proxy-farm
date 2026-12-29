package daemon

// The commands on existing Ports.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/url"
	"slices"
	"strconv"
	"sync"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// Selection names one Port, or all of them.
type Selection struct {
	Number int  `json:"port"`
	All    bool `json:"all"`
}

// ExportRequest may name the host to print instead of the one serve chooses.
type ExportRequest struct {
	Host string `json:"host"`
}

// Proxy is one line of `export`.
type Proxy struct {
	Number   int    `json:"port"`
	Location string `json:"location"`
	URL      string `json:"url"`
}

// indexes returns where the selected Ports are in all, ordered by Port number.
func (s Selection) indexes(all []store.Port) ([]int, error) {
	var found []int
	for i, port := range all {
		if s.All || port.Number == s.Number {
			found = append(found, i)
		}
	}
	if !s.All && len(found) == 0 {
		return nil, fmt.Errorf("there is no Port %d; see: pfarm ls", s.Number)
	}
	slices.SortFunc(found, func(a, b int) int { return cmp.Compare(all[a].Number, all[b].Number) })
	return found, nil
}

// start switches Ports on and waits until each is online or has failed once. A
// Port keeps its Server unless another switched-on Port has taken it or it is
// not usable. One that waits for its back-off is tried now.
func (p *ports) start(ctx context.Context, in Selection) ([]Outcome, error) {
	concerned, keys, err := p.needServers(in)
	if err != nil {
		return nil, err
	}
	undiscovered := map[string]error{}
	var mu sync.Mutex // guards undiscovered
	var wg sync.WaitGroup
	for _, v := range concerned {
		wg.Go(func() {
			v.tryNow()
			own := p.keysOf(v, keys)
			failed := map[string]error{}
			if err := v.recheck(ctx); err == nil {
				failed = p.discover(ctx, own)
			} else {
				// The credentials there are may still work.
				log.Printf("starting Ports all the same: %v", err)
				for _, key := range own {
					failed[key] = err
				}
			}
			mu.Lock()
			maps.Copy(undiscovered, failed)
			mu.Unlock()
			v.upkeep(ctx)
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err // the client is gone: switch nothing on
	}
	runs, refused, err := p.switchOn(in, undiscovered)
	if err != nil {
		return nil, err
	}
	out, err := p.await(ctx, runs, "failed")
	out = append(out, refused...)
	slices.SortFunc(out, func(a, b Outcome) int { return cmp.Compare(a.Number, b.Number) })
	return out, err
}

// needServers returns the Providers of the selected Ports, and the location_key
// of each Port that is about to start and needs another Server.
func (p *ports) needServers(in Selection) (concerned []provider, keys []string, _ error) {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := p.ready(); err != nil {
		return nil, nil, err
	}
	selected, err := in.indexes(a.state.Ports)
	for _, i := range selected {
		port := a.state.Ports[i]
		if v := p.provider(port.LocationKey); !slices.Contains(concerned, v) {
			concerned = append(concerned, v)
		}
		if !p.live[port.Number].running() && !slices.Contains(keys, port.LocationKey) &&
			(held(a.state.Ports, port.Server, port.Number) || !p.usable(a.state, port)) {
			keys = append(keys, port.LocationKey)
		}
	}
	return concerned, keys, err
}

// switchOn starts the selected Ports that are not online, as far as the limit and
// the Servers allow. The others are returned as refused; undiscovered says for
// which Locations the Provider could not be asked, and why.
func (p *ports) switchOn(in Selection, undiscovered map[string]error) (runs []started, refused []Outcome, _ error) {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := p.ready(); err != nil {
		return nil, nil, err
	}
	next := a.state
	next.Ports = slices.Clone(next.Ports)
	selected, err := in.indexes(next.Ports)
	if err != nil {
		return nil, nil, err
	}
	on := p.switchedOn(next.Ports)
	for _, port := range next.Ports {
		if port.On && p.heldBack(port.Number) {
			on[p.provider(port.LocationKey)]--
		}
	}
	var launch []store.Port
	var settingOut []provider // of the Ports that the user gives another try
	for _, i := range selected {
		port := next.Ports[i]
		if l := p.live[port.Number]; l.running() {
			if l.renew() {
				settingOut = append(settingOut, p.provider(port.LocationKey))
			}
			runs = append(runs, started{port, l, l.settled})
			continue
		}
		refuse := func(why string) {
			refused = append(refused, Outcome{Port: p.row(port), Problem: fmt.Sprintf("Port %d was not started: %s", port.Number, why)})
		}
		v := p.provider(port.LocationKey)
		if err := v.ready(); err != nil {
			refuse(err.Error())
			continue
		}
		takesPlace := !port.On || p.heldBack(port.Number)
		if full := p.full(on, v); takesPlace && full != "" {
			refuse(full)
			continue
		}
		server, err := p.choose(next, port)
		if err != nil {
			why := err.Error()
			if held(next.Ports, port.Server, port.Number) {
				why = "another Port has its Server, and " + why
			}
			if err := undiscovered[port.LocationKey]; err != nil {
				why += fmt.Sprintf(" (cannot look for new ones: %v)", err)
			}
			refuse(why)
			continue
		}
		setServer(&port, server)
		if takesPlace {
			on[v]++
		}
		port.On = true
		next.Ports[i] = port
		launch, settingOut = append(launch, port), append(settingOut, v)
	}
	if len(launch) > 0 {
		if err := a.save(next); err != nil {
			return nil, nil, err
		}
	}
	for _, v := range settingOut { // not before next is saved, which would undo it
		v.allow()
	}
	for _, port := range launch {
		runs = append(runs, p.launch(port))
	}
	return runs, refused, nil
}

// stop switches Ports off and returns their numbers once their processes are
// gone.
func (p *ports) stop(ctx context.Context, in Selection) ([]int, error) {
	return p.halt(ctx, in, false)
}

// remove is stop, and forgets the Ports.
func (p *ports) remove(ctx context.Context, in Selection) ([]int, error) {
	return p.halt(ctx, in, true)
}

func (p *ports) halt(ctx context.Context, in Selection, forget bool) ([]int, error) {
	numbers, ended, err := p.switchOff(in, forget)
	if err := errors.Join(err, wait(ctx, ended)); err != nil {
		return nil, err
	}
	return numbers, nil
}

func (p *ports) switchOff(in Selection, forget bool) (numbers []int, ended []<-chan struct{}, _ error) {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	next := a.state
	next.Ports = slices.Clone(next.Ports)
	selected, err := in.indexes(next.Ports)
	if err != nil {
		return nil, nil, err
	}
	numbers = []int{}
	for _, i := range selected {
		numbers = append(numbers, next.Ports[i].Number)
		next.Ports[i].On = false
	}
	off := next
	if forget {
		next.Ports = slices.DeleteFunc(slices.Clone(next.Ports), func(o store.Port) bool { return slices.Contains(numbers, o.Number) })
	}
	// Saved before the processes are stopped: after a crash in between, serve
	// does not bring back what the user switched off.
	err = a.save(next)
	if err != nil {
		// They stop all the same, and stay in the list until a removal is saved.
		a.state = off
		err = fmt.Errorf("the Ports were stopped, but that could not be saved, so the next pfarm serve may start them again: %w", err)
	}
	return numbers, p.cancelRuns(numbers), err
}

// cancelRuns ends the runs of these Ports and returns what closes when their
// processes are gone. It needs account.mu.
func (p *ports) cancelRuns(numbers []int) (ended []<-chan struct{}) {
	for _, number := range numbers {
		if l := p.live[number]; l != nil {
			l.cancel()
			ended = append(ended, l.done)
		}
	}
	return ended
}

func wait(ctx context.Context, ended []<-chan struct{}) error {
	for _, done := range ended {
		select {
		case <-done:
		case <-ctx.Done():
			return fmt.Errorf("stopped waiting for sing-box to end: %w", ctx.Err())
		}
	}
	return nil
}

// export lists the switched-on Ports, including those that are not online: their
// URLs stay the same. The URLs hold the proxy password; never log them.
func (p *ports) export(_ context.Context, in ExportRequest) ([]Proxy, error) {
	host := cmp.Or(in.Host, p.listen)
	// 0.0.0.0 is no address to connect to. The first interface address is right
	// unless the machine is behind NAT or has several networks.
	if host == "0.0.0.0" {
		host = "127.0.0.1"
		if all := engine.Addresses(); len(all) > 0 {
			host = all[0]
		}
	}
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	proxies := []Proxy{}
	for _, port := range a.state.Ports {
		if !port.On {
			continue
		}
		if a.secrets.ProxyPassword == "" {
			return nil, errNotSignedIn
		}
		u := url.URL{Scheme: "socks5", User: url.UserPassword(proxyUser, a.secrets.ProxyPassword), Host: net.JoinHostPort(host, strconv.Itoa(port.Number))}
		proxies = append(proxies, Proxy{port.Number, port.Location, u.String()})
	}
	slices.SortFunc(proxies, func(a, b Proxy) int { return cmp.Compare(a.Number, b.Number) })
	return proxies, nil
}

// The names of the Providers, as the commands take them.
const (
	HMA     = "hma"
	NordVPN = "nordvpn"
)

var titles = map[string]string{HMA: "HMA", NordVPN: "NordVPN"}

// LogoutRequest names the Provider to sign out of; empty is the only one that
// is signed in to.
type LogoutRequest struct {
	Provider string `json:"provider,omitempty"`
}

// LogoutResult also says whether a sign-in of the other Provider remains. A
// serve from before NordVPN leaves both empty.
type LogoutResult struct {
	Provider  string `json:"provider,omitempty"` // signed out of
	Remaining bool   `json:"remaining,omitempty"`
}

func (p *ports) logout(ctx context.Context, in LogoutRequest) (LogoutResult, error) {
	out, ended, err := p.signOut(in.Provider)
	if err != nil {
		return out, err
	}
	log.Print("signed out of " + titles[out.Provider])
	return out, wait(ctx, ended)
}

func (p *ports) logoutNordVPN(ctx context.Context, _ struct{}) (LogoutResult, error) {
	return p.logout(ctx, LogoutRequest{Provider: NordVPN})
}

// signOutOf says which Provider a logout with this name is for. It needs mu.
func (a *account) signOutOf(name string) (string, error) {
	switch {
	case name != "":
		if titles[name] == "" {
			return "", errors.New("there is no such Provider")
		}
		return name, nil
	case a.secrets.NordLynxKey == "":
		return HMA, nil
	case a.signedIn():
		return "", errors.New("signed in to HMA and to NordVPN; name one: pfarm logout hma, or pfarm logout nordvpn")
	}
	return NordVPN, nil
}

// signOut deletes the sign-in of one Provider and switches its Ports off, and
// keeps the list of Ports. The proxy password is shared, so it goes with the
// last sign-in. The fingerprint stays, so that a later login to HMA reuses the
// same Device.
func (p *ports) signOut(named string) (out LogoutResult, ended []<-chan struct{}, _ error) {
	a := p.account
	a.mu.Lock()
	name, err := a.signOutOf(named)
	a.mu.Unlock()
	if err != nil {
		return out, nil, err
	}
	turn := &a.turn
	if name == NordVPN {
		turn = &a.nordTurn
	}
	turn.Lock()
	defer turn.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	// Somebody may have signed in or out during the wait.
	if now, err := a.signOutOf(named); err != nil {
		return out, nil, err
	} else if now != name {
		return out, nil, errors.New("the sign-ins have changed meanwhile, so nothing was done; name one: pfarm logout hma, or pfarm logout nordvpn")
	}
	kept, next := a.secrets, a.state
	v := p.hma
	if name == HMA {
		kept.LicenseKey, kept.DevicePassword, kept.RefreshToken = "", "", ""
		next.Device = nil
	} else {
		kept.NordLynxKey, v = "", p.nordvpn
	}
	// A Device or a switched-on Port without the secrets is what a crash in the
	// middle of a logout leaves: that is cleared.
	if named != "" && kept == a.secrets && next.Device == a.state.Device &&
		!slices.ContainsFunc(next.Ports, func(o store.Port) bool { return o.On && p.provider(o.LocationKey) == v }) {
		return out, nil, cmp.Or(store.DeleteSecretCopies(a.dir), errors.New("not signed in to "+titles[name]))
	}
	out.Provider = name
	out.Remaining = kept.LicenseKey != "" || kept.NordLynxKey != ""
	if out.Remaining {
		if err := store.SaveSecrets(a.dir, kept); err != nil {
			return out, nil, err
		}
		if err := store.DeleteSecretCopies(a.dir); err != nil {
			return out, nil, err
		}
	} else {
		if err := store.DeleteSecrets(a.dir); err != nil {
			return out, nil, err
		}
		kept = store.Secrets{}
	}
	a.secrets = kept
	if name == HMA {
		a.accessToken = ""
	}
	next.Ports = slices.Clone(next.Ports)
	var numbers []int
	for i, port := range next.Ports {
		// With the last sign-in go also the Ports that an unfinished logout of the
		// other Provider has left on.
		if o := p.provider(port.LocationKey); o == v || !out.Remaining && o.ready() != nil {
			numbers = append(numbers, port.Number)
			next.Ports[i].On = false
		}
	}
	// The Ports stop even if this fails: their credentials are already gone.
	ended = p.cancelRuns(numbers)
	return out, ended, a.save(next)
}
