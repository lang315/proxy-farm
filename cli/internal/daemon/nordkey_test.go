package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

func testKey(b string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(b, 32)))
}

// nordNet pretends the connections of NordVPN's Ports. Guarded by account.mu.
type nordNet struct {
	*ports
	nord    nordProvider
	works   bool     // whether a tunnel gets an answer
	starts  []int    // the Port number of each process start
	servers []string // and its Server
	flying  int      // processes without a tunnel
	most    int      // the highest flying
	drops   map[int]context.CancelFunc
	pretend error // instead of a process
}

const nordLocation = "nordvpn:xx-a"

func nordState(ports int) store.State {
	state := store.State{Version: store.Version, Pools: map[string][]store.Server{}}
	for i := range ports + 3 {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		state.Pools[nordLocation] = append(state.Pools[nordLocation], store.Server{IP: ip, SeenAt: time.Now().UnixMilli(), PublicKey: testKey("s")})
		if i < ports {
			state.Ports = append(state.Ports, store.Port{Number: i + 1, Location: nordLocation, LocationKey: nordLocation, Server: ip, On: true})
		}
	}
	return state
}

func newNordNet(t *testing.T, ports int) *nordNet {
	t.Helper()
	p := testPorts(t, nordState(ports))
	p.account.secrets.NordLynxKey = testKey("a")
	return &nordNet{ports: p, nord: p.nordvpn.(nordProvider), drops: map[int]context.CancelFunc{}}
}

// restart is what the next serve finds after this one was killed.
func (n *nordNet) restart(t *testing.T) *nordNet {
	t.Helper()
	state, err := store.Load(n.account.dir)
	if err != nil {
		t.Fatal(err)
	}
	next := testPorts(t, state)
	next.account.dir, next.account.secrets = n.account.dir, n.account.secrets
	return &nordNet{ports: next, nord: next.nordvpn.(nordProvider), drops: map[int]context.CancelFunc{}, works: n.works}
}

// run starts Ports whose connections take the steps of ports.hold and connect.
func (n *nordNet) run(t *testing.T, numbers ...int) {
	for _, number := range numbers {
		n.begin(number, func(ctx context.Context, l *live) error {
			port, err := n.place(ctx, number)
			if err != nil {
				return err
			}
			release, err := n.ports.starts.Slot(ctx)
			if err != nil {
				return err
			}
			defer func() { release() }()
			n.set(func() { err = n.nord.held() })
			if err != nil {
				return err
			}
			if err := n.ports.starts.Wait(ctx); err != nil {
				return err
			}
			_, report, err := n.nord.tunnel(port, l)
			if err != nil {
				return err
			}
			var works bool
			n.set(func() {
				works, err = n.works, n.pretend
				if err != nil {
					return
				}
				n.starts, n.servers = append(n.starts, number), append(n.servers, port.Server)
				n.flying++
				n.most = max(n.most, n.flying)
				// On disk already, whatever happens to serve now.
				if k := n.saved(t); !k.Proven && k.Attempts < n.flying {
					t.Errorf("start %d with %+v on disk", len(n.starts), k)
				}
			})
			if err != nil {
				report(unstarted)
				return err
			}
			pause := nordTimeout
			if works {
				pause = time.Second
			}
			select {
			case <-time.After(pause):
			case <-ctx.Done():
				works = false
			}
			n.set(func() { n.flying-- })
			if !works {
				report(noTunnel)
				return errNoTunnel
			}
			report(tunnelWorked)
			release()
			release = func() {}
			up, drop := context.WithCancel(ctx)
			defer drop()
			n.set(func() { n.drops[number] = drop })
			if err := n.connected(ctx, number, l, port.Server); err != nil {
				return err
			}
			<-up.Done()
			return errDropped
		})
	}
}

// saved is the record of the present key on disk. It needs account.mu.
func (n *nordNet) saved(t *testing.T) store.NordKey {
	s, err := store.Load(n.account.dir)
	if err != nil {
		t.Error(err)
	}
	return s.NordKeys[n.account.nordKeyID()]
}

func (n *nordNet) answer(works bool) { n.set(func() { n.works = works }) }

// wantStarts checks how many processes there were so far, and the state of every
// Port.
func (n *nordNet) wantStarts(t *testing.T, what string, starts int, state, lastError string) {
	t.Helper()
	synctest.Wait()
	n.set(func() {
		if len(n.starts) != starts || n.most > unprovenAttempts {
			t.Errorf("%s: starts of %v, want %d; up to %d at once", what, n.starts, starts, n.most)
		}
	})
	rows, err := n.list(t.Context(), struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.State != state || !strings.Contains(r.LastError, lastError) || lastError == "" && r.LastError != "" || state == stateFailed && !r.NextAttempt.IsZero() {
			t.Errorf("%s: row = %+v, want %s %q", what, r, state, lastError)
		}
	}
}

const locked = "stopped to protect your NordVPN account"

func (n *nordNet) startAll(t *testing.T, what, problem string) {
	t.Helper()
	out, err := n.start(t.Context(), Selection{All: true})
	if err != nil || len(out) != len(n.state().Ports) {
		t.Fatalf("%s: %+v, %v", what, out, err)
	}
	for _, o := range out {
		if !strings.Contains(o.Problem, problem) || problem == "" && o.Problem != "" {
			t.Errorf("%s: %+v", what, o)
		}
	}
}

func (n *nordNet) state() store.State {
	state, _ := n.account.snapshot()
	return state
}

func (n *nordNet) login(t *testing.T, key string) {
	t.Helper()
	if _, err := n.account.loginNordVPN(t.Context(), LoginRequest{Key: key}); err != nil {
		t.Fatal(err)
	}
}

// Six Ports with a key that never works.
func TestKeyLockout(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 6)
		n.run(t, 1, 2, 3, 4, 5, 6)
		time.Sleep(25 * time.Second)
		synctest.Wait()
		n.set(func() {
			if len(n.starts) != 3 {
				t.Errorf("starts of %v while none has an answer", n.starts)
			}
		})
		time.Sleep(20 * time.Second)
		n.wantStarts(t, "bad key", 3, stateFailed, locked)
		n.set(func() {
			for _, l := range n.live {
				if deadline, timer := l.ctx.Deadline(); timer || !l.next.IsZero() && l.next.After(time.Now()) {
					t.Errorf("there is a timer: %v, %v", deadline, l.next)
				}
			}
		})
		fullAt := n.state().AttemptsFullAt
		time.Sleep(72 * time.Hour)
		n.wantStarts(t, "three days later", 3, stateFailed, locked)
		if got := n.state().AttemptsFullAt; got != fullAt {
			t.Error("a locked key uses up attempt tokens")
		}

		// add is no way out.
		runs, _, err := n.create(store.Location{Name: nordLocation, Key: nordLocation}, 1)
		if len(runs) != 0 || !errors.Is(err, errKeyLocked) || !strings.Contains(err.Error(), "nothing was added") {
			t.Errorf("create = %v, %v", runs, err)
		}
		n.wantStarts(t, "after add", 3, stateFailed, locked)

		// Each start allows one, however many Ports it is for.
		n.startAll(t, "start all", locked)
		n.wantStarts(t, "start all", 4, stateFailed, locked)
		if out, err := n.start(t.Context(), Selection{Number: 5}); err != nil || !strings.Contains(out[0].Problem, locked) {
			t.Errorf("start = %+v, %v", out, err)
		}
		n.wantStarts(t, "start 5", 5, stateFailed, locked)
		n.set(func() {
			if n.starts[4] != 5 {
				t.Errorf("starts of %v: not the Port that was started", n.starts)
			}
		})
		// So does a sign-in with the same key, which the Ports use by themselves.
		n.login(t, testKey("a"))
		time.Sleep(time.Hour)
		n.wantStarts(t, "login", 6, stateFailed, locked)
		// Not while that attempt is still under way.
		n.login(t, testKey("a"))
		time.Sleep(10 * time.Second)
		n.login(t, testKey("a"))
		if _, err := n.start(t.Context(), Selection{Number: 1}); err != nil {
			t.Error(err)
		}
		time.Sleep(time.Hour)
		n.wantStarts(t, "login twice and start", 7, stateFailed, locked)

		// A restart allows none.
		n.close()
		n = n.restart(t)
		n.recover()
		time.Sleep(time.Hour)
		n.wantStarts(t, "restart", 0, stateFailed, locked)
		if k := n.saved(t); k.Attempts != unprovenAttempts || k.Proven {
			t.Errorf("key = %+v", k)
		}
		n.close()

		// Another key has attempts of its own.
		n = n.restart(t)
		n.run(t, 1, 2, 3, 4, 5, 6)
		n.login(t, testKey("b"))
		time.Sleep(24 * time.Hour)
		n.wantStarts(t, "another key", 3, stateFailed, locked)

		// What the user allowed works: the others go on by themselves.
		n.answer(true)
		if out, err := n.start(t.Context(), Selection{Number: 2}); err != nil || out[0].Problem != "" {
			t.Errorf("start = %+v, %v", out, err)
		}
		time.Sleep(time.Minute)
		n.wantStarts(t, "a good key", 9, stateOnline, "")
		n.close()
	})
}

// A key that has worked is never locked again.
func TestProvenKey(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 6)
		n.answer(true)
		n.run(t, 1, 2, 3, 4, 5, 6)
		time.Sleep(time.Minute)
		n.wantStarts(t, "good key", 6, stateOnline, "")
		n.set(func() {
			if k := n.saved(t); k != (store.NordKey{Proven: true}) {
				t.Errorf("saved %+v", k)
			}
		})
		n.answer(false)
		n.set(func() {
			for _, drop := range n.drops {
				drop()
			}
		})
		started := func() (starts int) { n.set(func() { starts = len(n.starts) }); return starts }
		time.Sleep(time.Hour)
		first := started() - 6
		time.Sleep(5 * time.Hour)
		before := started()
		time.Sleep(6 * time.Hour)
		synctest.Wait()
		// The back-off is 24 to 30 minutes by then, and an attempt takes 30 s.
		last := float64(started()-before) / 6 / 6
		t.Logf("12 h without an answer: %d attempts of 6 Ports, %d in the first hour, then %.2f an hour for each Port", started()-6, first, last)
		if last < 1.9 || last > 2.5 || first > 6*8 {
			t.Errorf("%d attempts in the first hour, %.2f an hour for each Port at the end", first, last)
		}
		n.set(func() {
			if err := n.nord.held(); err != nil {
				t.Errorf("held = %v", err)
			}
		})
		// Nor after signing out and in again, or a restart.
		if _, ended, err := n.signOut(NordVPN); err != nil || wait(t.Context(), ended) != nil {
			t.Fatal(err)
		}
		n.login(t, testKey("a"))
		n.close()
		n = n.restart(t)
		n.set(func() {
			if !n.account.nordKey().Proven {
				t.Error("the key has to prove itself again")
			}
		})
		n.login(t, testKey("b"))
		n.set(func() {
			if n.account.nordKey().Proven {
				t.Error("another key is proven too")
			}
		})
		n.close()
	})
}

// One Port alone makes its three attempts at the pace of the back-off. Signing out
// and in again gives it no more than login does.
func TestLockoutOfOnePort(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 1)
		defer n.close()
		n.run(t, 1)
		time.Sleep(35 * time.Second)
		n.wantStarts(t, "first", 1, stateRetrying, "no connection within 30 s")
		time.Sleep(10 * time.Minute)
		n.wantStarts(t, "third", 3, stateFailed, "no connection within 30 s: no traffic passes through the tunnel; "+locked)
		// It has left each Server that did not answer, which gave it no more attempts.
		n.set(func() {
			if want := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}; !slices.Equal(n.servers, want) {
				t.Errorf("Servers = %v, want %v", n.servers, want)
			}
		})
		_, ended, err := n.signOut(NordVPN)
		if err != nil || wait(t.Context(), ended) != nil {
			t.Fatal(err)
		}
		n.login(t, testKey("a"))
		n.set(func() {
			if k := n.account.nordKey(); k.Attempts != 2 {
				t.Errorf("key = %+v", k)
			}
		})
	})
}

// serve is killed during every attempt.
func TestCrashLoop(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 6)
		if err := n.account.save(n.account.state); err != nil {
			t.Fatal(err)
		}
		starts := 0
		for range 10 {
			l := &live{ctx: t.Context()}
			if _, _, err := n.nord.tunnel(n.state().Ports[0], l); err == nil {
				starts++
			} else if !errors.Is(err, errKeyLocked) {
				t.Error(err)
			}
			n = n.restart(t)
		}
		if starts != unprovenAttempts {
			t.Errorf("%d starts", starts)
		}
	})
}

func TestWhatAnAttemptCosts(t *testing.T) {
	bubble(t, func(t *testing.T) {
		attempts := func(n *nordNet) (k int) { n.set(func() { k = n.account.nordKey().Attempts }); return k }
		// No process, no cost, however often.
		n := newNordNet(t, 1)
		n.pretend = errExited
		n.run(t, 1)
		time.Sleep(6 * time.Hour)
		if k := attempts(n); k != 0 || len(n.state().NordKeys) != 0 {
			t.Errorf("%d attempts without a process; keys = %v", k, n.state().NordKeys)
		}
		if row := n.only(t); row.State != stateRetrying || row.LastError != errExited.Error() {
			t.Errorf("row = %+v", row)
		}
		n.close()

		// A stop, or the end of serve, during an attempt: its handshakes were sent.
		n = newNordNet(t, 2)
		n.run(t, 1)
		time.Sleep(15 * time.Second)
		if _, err := n.stop(t.Context(), Selection{Number: 1}); err != nil {
			t.Error(err)
		}
		if k := attempts(n); k != 1 {
			t.Errorf("%d attempts after a stop", k)
		}
		n.run(t, 2)
		time.Sleep(15 * time.Second)
		n.close()
		if k := n.saved(t); k.Attempts != 2 {
			t.Errorf("saved %+v", k)
		}

		// After a stop there is no new attempt.
		n = newNordNet(t, 1)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, _, err := n.nord.tunnel(n.state().Ports[0], &live{ctx: ctx}); !errors.Is(err, context.Canceled) || attempts(n) != 0 {
			t.Errorf("stopped: %v", err)
		}
		// One that cannot be recorded is not made.
		l := &live{ctx: t.Context()}
		if err := os.Chmod(n.account.dir, 0o500); err != nil {
			t.Fatal(err)
		}
		_, _, err := n.nord.tunnel(n.state().Ports[0], l)
		os.Chmod(n.account.dir, 0o700)
		if os.Getuid() != 0 && (err == nil || attempts(n) != 0) {
			t.Errorf("without a record: %v", err)
		}

		// The key's attempts are its own, also when they end after another sign-in.
		_, report, err := n.nord.tunnel(n.state().Ports[0], l)
		if err != nil {
			t.Fatal(err)
		}
		n.login(t, testKey("b"))
		_, second, err := n.nord.tunnel(n.state().Ports[0], l)
		if err != nil {
			t.Fatal(err)
		}
		report(tunnelWorked)
		second(noTunnel)
		second(tunnelWorked) // only the first counts
		if k := n.saved(t); k != (store.NordKey{Attempts: 1}) {
			t.Errorf("key = %+v", k)
		}
		n.login(t, testKey("a"))
		if k := n.saved(t); k != (store.NordKey{Proven: true}) {
			t.Errorf("the key before = %+v", k)
		}

		// Also one that gets its attempt back, whatever the present key has shown.
		n.login(t, testKey("c"))
		before := n.state()
		_, report, err = n.nord.tunnel(n.state().Ports[0], l)
		if err != nil {
			t.Fatal(err)
		}
		if len(before.NordKeys) != 2 || len(n.state().NordKeys) != 3 {
			t.Errorf("keys = %v, then %v: a copy of the state has changed", before.NordKeys, n.state().NordKeys)
		}
		n.login(t, testKey("a"))
		report(unstarted)
		if after := n.state(); !maps.Equal(after.NordKeys, before.NordKeys) {
			t.Errorf("keys = %v, want %v", after.NordKeys, before.NordKeys)
		}
	})
}

// A locked NordVPN holds back neither HMA's Ports nor the start queue, and HMA's
// failures lock nothing.
func TestLockoutBesideHMA(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 4)
		defer n.close()
		n.run(t, 1, 2, 3, 4)
		time.Sleep(time.Hour)
		n.wantStarts(t, "bad key", 3, stateFailed, locked)
		for range 3 { // every slot is free
			release, err := n.ports.starts.Slot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer release()
		}
		// Nor does a locked Port wait for one, to say why it is not online.
		if _, err := n.place(t.Context(), 1); err != errKeyLocked {
			t.Errorf("place = %v", err)
		}
		next := n.state()
		next.Ports = append(slices.Clone(next.Ports), store.Port{Number: 9, Location: "loc", LocationKey: "L", Server: "s1", On: true})
		next.Pools = maps.Clone(next.Pools)
		next.Pools["L"] = []store.Server{{IP: "s1"}}
		n.set(func() { n.account.state = next })
		if port, err := n.place(t.Context(), 9); err != nil || port.Server != "s1" {
			t.Errorf("place = %+v, %v", port, err)
		}
		_, report, err := n.hma.tunnel(next.Ports[4], &live{ctx: t.Context()})
		if err != nil {
			t.Fatal(err)
		}
		report(tunnelWorked)
		n.wantHeld(t, "HMA's tunnel worked", errKeyLocked)
		// start of HMA's Port does not lift the lockout.
		n.begin(9, func(ctx context.Context, l *live) error { <-ctx.Done(); return ctx.Err() })
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		n.start(ctx, Selection{Number: 9})
		n.wantHeld(t, "start of HMA's Port", errKeyLocked)
	})
}

// The attempt that a Port was to wait for has ended before the wait begins: nothing
// would wake the Port any more.
func TestKeyChangedMeanwhile(t *testing.T) {
	n := newNordNet(t, 1)
	defer n.close()
	l := &live{state: stateQueued, ctx: t.Context(), settled: make(chan struct{})}
	wait, delay := n.failed(t.Context(), 1, l, errKeyBusy)
	if wait.Err() == nil || delay != 0 || l.isSettled() {
		t.Errorf("wait = %v, %v; settled %v", wait.Err(), delay, l.isSettled())
	}
	// Locked by now: that is an answer to the user.
	n.account.state = n.account.withNordKey(n.account.nordKeyID(), store.NordKey{Attempts: unprovenAttempts})
	wait, _ = n.failed(t.Context(), 1, l, errKeyBusy)
	if wait.Err() != nil || !l.isSettled() || l.state != stateFailed || l.lastError != errKeyLocked.Error() {
		t.Errorf("wait = %v; %+v", wait.Err(), l)
	}
}

func (n *nordNet) wantHeld(t *testing.T, what string, want error) {
	t.Helper()
	n.set(func() {
		if err := n.nord.held(); err != want {
			t.Errorf("%s: held = %v", what, err)
		}
	})
}

func TestNordPortLimit(t *testing.T) {
	bubble(t, func(t *testing.T) {
		state := nordState(8)
		state.Ports[6].On, state.Ports[7].On = false, false
		state.Ports = append(state.Ports, store.Port{Number: 9, LocationKey: "L", Server: "s1"}, store.Port{Number: 10, LocationKey: "L", Server: "s2"}, store.Port{Number: 11, LocationKey: "L", Server: "s3"})
		state.Pools["L"] = []store.Server{{IP: "s1"}, {IP: "s2"}, {IP: "s3"}}
		p := testPorts(t, state)
		p.account.secrets.NordLynxKey = testKey("a")
		p.limit = 8
		// Without a sing-box, no Port that is launched here gets further than the
		// start of its process.
		const limit = "the limit of 6 NordVPN Ports"
		if _, _, err := p.create(store.Location{Name: nordLocation, Key: nordLocation}, 1); err == nil || !strings.Contains(err.Error(), limit) {
			t.Errorf("create = %v", err)
		}
		p.set(func() { // two of them stopped
			next := p.account.state
			next.Ports = slices.Clone(next.Ports)
			next.Ports[4].On, next.Ports[5].On = false, false
			p.account.state = next
		})
		runs, short, err := p.create(store.Location{Name: nordLocation, Key: nordLocation}, 3)
		if len(runs) != 2 || !strings.Contains(short, limit) || err != nil {
			t.Errorf("create = %d, %q, %v", len(runs), short, err)
		}
		// 6 of NordVPN's are on and none of HMA's: two of those fit.
		on := func() map[provider]int {
			state, _ := p.account.snapshot()
			return p.switchedOn(state.Ports)
		}
		_, refused, err := p.switchOn(Selection{All: true}, nil)
		if err != nil || len(refused) != 5 || on()[p.nordvpn] != 6 || on()[p.hma] != 2 {
			t.Fatalf("switchOn: %+v, %v; on %v", refused, err, on())
		}
		for i, o := range refused {
			if want := []string{limit, limit, limit, limit, "--max-ports"}[i]; !strings.Contains(o.Problem, want) {
				t.Errorf("refused %+v, want %q", o, want)
			}
		}
		p.close()

		// More than 6 are on in the file.
		state = nordState(8)
		p = testPorts(t, state)
		p.account.secrets.NordLynxKey = testKey("a")
		p.recover()
		p.set(func() {
			for number := range 8 {
				if held := p.heldBack(number + 1); held != (number >= 6) {
					t.Errorf("Port %d held back: %v", number+1, held)
				}
			}
		})
		// A Port that was held back has no place, and gets none while 6 are on.
		if _, refused, err := p.switchOn(Selection{Number: 8}, nil); err != nil || len(refused) != 1 || !strings.Contains(refused[0].Problem, limit) {
			t.Errorf("start = %+v, %v", refused, err)
		}
		p.close()
	})
}

func TestNordServers(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 1)
		defer n.close()
		ip := func(i int) string { return fmt.Sprintf("198.51.%d.%d", i/250, i%250) }
		first := 0 // the least loaded one
		held, key := "", testKey("k")
		n.nord.list.fetch = func(context.Context) ([]nordvpn.Location, error) {
			l := nordvpn.Location{Location: store.Location{Name: nordLocation, Key: nordLocation}}
			for i := range 300 {
				s := nordvpn.Server{IP: netip.MustParseAddr(ip(first + i)), PublicKey: testKey("k")}
				if s.IP.String() == held {
					s.PublicKey = key
				}
				l.Pool = append(l.Pool, s)
			}
			return []nordvpn.Location{l}, nil
		}
		look := func() []store.Server {
			t.Helper()
			if failed := n.nord.discover(t.Context(), []string{nordLocation, "nordvpn:xx-gone"}); failed[nordLocation] != nil || failed["nordvpn:xx-gone"] == nil {
				t.Fatalf("discover = %v", failed)
			}
			return n.state().Pools[nordLocation]
		}
		known := look()
		if known[0].IP != ip(0) || known[99].IP != ip(99) || known[0].PublicKey != testKey("k") {
			t.Errorf("known = %+v", known)
		}
		// Port 1 takes one of them and is switched off.
		held = ip(5)
		n.set(func() {
			next := n.account.state
			next.Ports = slices.Clone(next.Ports)
			next.Ports[0].Server, next.Ports[0].On = held, false
			n.account.state = next
		})
		of := func(known []store.Server) store.Server {
			i := slices.IndexFunc(known, func(s store.Server) bool { return s.IP == held })
			if i < 0 {
				t.Fatalf("the Server of the Port is gone")
			}
			return known[i]
		}
		// It is no longer among the first 100, but listed with a new key.
		first, key = -100, testKey("n")
		first = 0
		n.nord.list.fetch = func(fetch func(context.Context) ([]nordvpn.Location, error)) func(context.Context) ([]nordvpn.Location, error) {
			return func(ctx context.Context) ([]nordvpn.Location, error) {
				list, err := fetch(ctx)
				if first == 0 {
					slices.Reverse(list[0].Pool)
				}
				return list, err
			}
		}(n.nord.list.fetch)
		time.Sleep(13 * time.Hour)
		known = look()
		if s := of(known); s.PublicKey != testKey("n") || len(known) != 101 || known[0].IP != ip(299) {
			t.Errorf("%d known, the Port's = %+v", len(known), s)
		}
		// Days of other Servers.
		for day := range 5 {
			first = 1000 * (day + 1)
			for range 5 {
				time.Sleep(150 * time.Minute)
				if known = look(); len(known) > 201 {
					t.Fatalf("day %d: %d known", day, len(known))
				}
			}
		}
		if s := of(known); s.PublicKey != testKey("n") || len(known) != 101 {
			t.Errorf("%d known, the Port's = %+v", len(known), s)
		}
	})
}

// Trying another key says nothing about the one before: neither its lockout nor its
// proof is forgotten.
func TestEachKeyHasItsRecord(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 6)
		n.run(t, 1, 2, 3, 4, 5, 6)
		time.Sleep(time.Hour)
		n.wantStarts(t, "a", 3, stateFailed, locked)
		n.login(t, testKey("b"))
		time.Sleep(time.Hour)
		n.wantStarts(t, "b", 6, stateFailed, locked)
		// Only what a sign-in allows.
		n.login(t, testKey("a"))
		time.Sleep(time.Hour)
		n.wantStarts(t, "a again", 7, stateFailed, locked)
		n.login(t, testKey("b"))
		time.Sleep(time.Hour)
		n.wantStarts(t, "b again", 8, stateFailed, locked)

		n.answer(true)
		n.login(t, testKey("a"))
		time.Sleep(time.Minute)
		n.wantStarts(t, "a works", 14, stateOnline, "")
		// The Ports are online with a still; b is locked, and start has nothing to do.
		n.set(func() {
			n.account.secrets.NordLynxKey = testKey("b")
			if k := n.account.nordKey(); k.Attempts != unprovenAttempts {
				t.Errorf("b = %+v", k)
			}
		})
		n.startAll(t, "start while online", "")
		n.wantHeld(t, "start while online", errKeyLocked)
		n.login(t, testKey("b"))
		n.wantHeld(t, "b after a has worked", nil) // the sign-in allows one
		n.close()
		n = n.restart(t)
		n.login(t, testKey("a"))
		n.set(func() {
			if k := n.account.nordKey(); !k.Proven {
				t.Errorf("a has to prove itself again: %+v", k)
			}
		})
		n.close()
	})
}

// An attempt is allowed when a Port really sets out for it. Otherwise the next
// serve would make it, without the user.
func TestNothingAllowedInVain(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 6)
		n.nord.list.fetch = func(context.Context) ([]nordvpn.Location, error) { return nil, errNord }
		n.run(t, 1, 2, 3, 4, 5, 6)
		time.Sleep(time.Hour)
		n.wantStarts(t, "bad key", 3, stateFailed, locked)
		saved := n.state()
		change := func(f func(s *store.State)) {
			n.set(func() {
				next := n.account.state
				next.Ports, next.Pools = slices.Clone(saved.Ports), maps.Clone(saved.Pools)
				f(&next)
				if err := n.account.save(next); err != nil {
					t.Error(err)
				}
			})
		}

		// No Server but those that the Ports have.
		change(func(s *store.State) { s.Pools[nordLocation] = s.Pools[nordLocation][:6] })
		if _, err := n.rotate(t.Context(), RotateRequest{Number: 1}); err == nil || !strings.Contains(err.Error(), "no other free Server") {
			t.Errorf("rotate = %v", err)
		}
		n.wantHeld(t, "rotate without a Server", errKeyLocked)

		stopped := store.Port{Number: 7, Location: nordLocation, LocationKey: nordLocation, Server: saved.Ports[0].Server}
		change(func(s *store.State) { s.Ports = append(s.Ports, stopped) })
		if out, err := n.start(t.Context(), Selection{Number: 7}); err != nil || !strings.Contains(out[0].Problem, "the limit of 6") {
			t.Errorf("start = %+v, %v", out, err)
		}
		n.wantHeld(t, "start beyond the limit", errKeyLocked)

		change(func(s *store.State) {
			s.Ports = append(s.Ports[:5], stopped)
			s.Pools[nordLocation] = s.Pools[nordLocation][:5]
		})
		if out, err := n.start(t.Context(), Selection{Number: 7}); err != nil || !strings.Contains(out[0].Problem, "free Server") {
			t.Errorf("start = %+v, %v", out, err)
		}
		n.wantHeld(t, "start without a Server", errKeyLocked)
		change(func(*store.State) {})
		n.close()
		n = n.restart(t)
		n.run(t, 1, 2, 3, 4, 5, 6)
		time.Sleep(time.Hour)
		n.wantStarts(t, "the next serve", 0, stateFailed, locked)

		// A Port that does set out may, although it did not run before. Without a
		// sing-box here, that costs nothing.
		if _, err := n.stop(t.Context(), Selection{Number: 1}); err != nil {
			t.Fatal(err)
		}
		if out, err := n.start(t.Context(), Selection{Number: 1}); err != nil || strings.Contains(out[0].Problem, locked) {
			t.Errorf("start = %+v, %v", out, err)
		}
		n.wantHeld(t, "start of a stopped Port", nil)
		n.close()

		n = n.restart(t)
		n.set(func() {
			n.account.state = n.account.withNordKey(n.account.nordKeyID(), store.NordKey{Attempts: unprovenAttempts})
		})
		n.run(t, 1)
		synctest.Wait()
		if out, err := n.rotate(t.Context(), RotateRequest{Number: 1}); err != nil || strings.Contains(out.Problem, locked) {
			t.Errorf("rotate = %+v, %v", out, err)
		}
		n.wantHeld(t, "rotate", nil)
		n.close()
	})
}

// The lockout comes while a command waits: none of its Ports goes on by itself, also
// one that had only failed when the command looked at it.
func TestLockoutDuringCommand(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 3)
		defer n.close()
		for number := range 3 { // so that Port 1 fails first
			n.run(t, number+1)
			time.Sleep(6 * time.Second)
		}
		var runs []started
		n.set(func() {
			for _, port := range n.account.state.Ports {
				l := n.live[port.Number]
				runs = append(runs, started{port, l, l.settled})
			}
		})
		out, err := n.await(t.Context(), runs, "was added but failed")
		if err != nil || len(out) != 3 {
			t.Fatalf("await = %+v, %v", out, err)
		}
		for _, o := range out {
			if o.State != stateFailed || !strings.Contains(o.Problem, locked) || strings.Contains(o.Problem, "keeps retrying") {
				t.Errorf("outcome = %+v", o)
			}
		}
	})
}

// A move would end the last allowed attempt, and so lock a key that is about to
// prove itself.
func TestRotateDuringLastAttempt(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNordNet(t, 1)
		defer n.close()
		n.answer(true)
		n.set(func() {
			n.account.state = n.account.withNordKey(n.account.nordKeyID(), store.NordKey{Attempts: unprovenAttempts - 1})
		})
		n.run(t, 1)
		synctest.Wait()
		n.wantHeld(t, "under way", errKeyBusy)
		_, err := n.rotate(t.Context(), RotateRequest{Number: 1})
		if err == nil || !strings.Contains(err.Error(), "Port 1 is left as it is") || !strings.Contains(err.Error(), "under way") {
			t.Errorf("rotate = %v", err)
		}
		time.Sleep(time.Minute)
		n.wantStarts(t, "the attempt goes on", 1, stateOnline, "")
		if got := n.state().Ports[0].Server; got != "192.0.2.1" {
			t.Errorf("Server = %s", got)
		}
	})
}
