package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/store"
)

// credentialsOf makes the credentials of n so old and pretends HMA: each fetch
// takes 10 s and fails with *problem, if there is one. It returns the number of
// fetches; account.mu guards both.
func (n *network) credentialsOf(age time.Duration, problem *error) *int {
	fetches, turn := new(int), make(chan struct{}, 1)
	n.set(func() { n.account.state.Device.CredentialsAt = time.Now().Add(-age).UnixMilli() })
	n.fetch = func(ctx context.Context, needed func() bool) error {
		turn <- struct{}{}
		defer func() { <-turn }()
		still := false
		n.set(func() { still = needed() })
		if !still {
			return nil
		}
		var err error
		n.set(func() { *fetches++; err = n.account.distrust() })
		if err != nil {
			return err
		}
		time.Sleep(10 * time.Second)
		n.set(func() { err = *problem })
		if err != nil {
			n.account.postpone(err)
			return err
		}
		n.set(func() {
			device := *n.account.state.Device
			device.CredentialsAt, device.Problem, device.RetryAt = time.Now().UnixMilli(), "", 0
			err = n.account.adopt(n.account.secrets, device)
		})
		return err
	}
	return fetches
}

func (n *network) goStale() { n.set(func() { n.valid = time.Now().UnixMilli() }) }

func (n *network) wantFetches(t *testing.T, what string, fetches *int, want int) {
	t.Helper()
	synctest.Wait()
	n.set(func() {
		if *fetches != want {
			t.Errorf("%s: %d fetches, want %d", what, *fetches, want)
		}
	})
}

func (n *network) wantRefused(t *testing.T, what, want string) {
	t.Helper()
	var refused []string
	for _, s := range n.state().Pools["L"] {
		if s.RefusedAt != 0 {
			refused = append(refused, s.IP)
		}
	}
	if got := strings.Join(refused, " "); got != want {
		t.Errorf("%s: %q are marked as refused, want %q", what, got, want)
	}
}

func TestStalePassword(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 3, 6)
		defer n.close()
		var problem error
		fetches := n.credentialsOf(8*24*time.Hour, &problem)
		n.goStale()
		for i := range 3 {
			n.run(i + 1)
		}
		time.Sleep(2 * time.Minute)
		n.wantFetches(t, "three Ports", fetches, 1)
		n.wantRefused(t, "three Ports", "")
		for i, want := range []string{"s1 s1", "s2 s2", "s3 s3"} {
			n.want(t, "with the new password", i+1, want, stateOnline, "")
		}
	})
}

func TestRefusedBesideOnlinePort(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 2, 6)
		defer n.close()
		var problem error
		fetches := n.credentialsOf(24*time.Hour, &problem)
		n.run(1)
		time.Sleep(10 * time.Second)

		// Another Server accepts the same password, so it is that one Server.
		n.fail(errRefused, "s2")
		n.run(2)
		time.Sleep(10 * time.Second)
		n.want(t, "refused once", 2, "s2", stateRetrying, "another Server is next")
		n.wantRefused(t, "not certain yet", "")
		time.Sleep(time.Minute)
		n.want(t, "moved", 2, "s2 s3", stateOnline, "")
		n.wantRefused(t, "certain", "s2")
		n.wantFetches(t, "one Server", fetches, 0)

		// The password goes stale, and Port 1 does not notice.
		n.goStale()
		n.drop(2)
		time.Sleep(140 * time.Second) // the third comes after 168 s at the earliest
		n.wantFetches(t, "two refusals", fetches, 0)
		time.Sleep(10 * time.Minute)
		n.wantFetches(t, "three refusals", fetches, 1)
		n.wantRefused(t, "stale", "")
		if r := n.row(t, 2); r.State != stateOnline || len(strings.Fields(n.tried(2))) != 6 {
			t.Errorf("row = %+v after %s", r, n.tried(2))
		}
		n.want(t, "never disturbed", 1, "s1", stateOnline, "")
	})
}

// A Port that is connecting with the old password when the new one arrives.
func TestRefusedWithOldPassword(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 2, 4)
		defer n.close()
		var problem error
		fetches := n.credentialsOf(8*24*time.Hour, &problem)
		n.goStale()
		tries := 0 // guarded by account.mu
		n.begin(2, func(ctx context.Context, l *live) error {
			if _, _, err := n.credentials(l); err != nil {
				return err
			}
			n.set(func() { tries++ })
			time.Sleep(time.Minute)
			stale := false
			n.set(func() { stale = l.credentialsAt < n.valid })
			if stale {
				return errRefused
			}
			if err := n.connected(ctx, 2, l, "s2"); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		})
		time.Sleep(time.Second)
		n.run(1)
		// Its second connection begins at once, and takes a minute as well.
		time.Sleep(121 * time.Second)
		if r := n.row(t, 2); r.State != stateOnline || tries != 2 {
			t.Errorf("row = %+v after %d tries", r, tries)
		}
		n.wantFetches(t, "one for both", fetches, 1)
		n.wantRefused(t, "old password", "")
	})
}

// The answer with the new password got lost. A Port that is refused after that,
// also one that was connecting already, gets another one and blames no Server.
func TestRefusedAfterLostAnswer(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 3, 4)
		defer n.close()
		var problem error
		fetches := n.credentialsOf(time.Hour, &problem)
		n.begin(3, func(ctx context.Context, l *live) error { // online all the time
			n.set(func() { l.online("s3") })
			<-ctx.Done()
			return ctx.Err()
		})
		tries := 0 // guarded by account.mu
		n.begin(2, func(ctx context.Context, l *live) error {
			if _, _, err := n.credentials(l); err != nil {
				return err
			}
			n.set(func() { tries++ })
			time.Sleep(10 * time.Second)
			stale := false
			n.set(func() { stale = l.credentialsAt < n.valid })
			if stale {
				return errRefused
			}
			if err := n.connected(ctx, 2, l, "s2"); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		})
		time.Sleep(time.Second)
		n.goStale()
		n.set(func() {
			if err := n.account.distrust(); err != nil {
				t.Error(err)
			}
		})
		n.run(1)
		time.Sleep(35 * time.Second)
		n.want(t, "after the mark", 1, "s1 s1", stateOnline, "")
		if r := n.row(t, 2); r.State != stateOnline || tries != 2 {
			t.Errorf("row = %+v after %d tries", r, tries)
		}
		n.wantFetches(t, "one for both", fetches, 1)
		n.wantRefused(t, "lost answer", "")
	})
}

// However long every Server refuses, HMA is not asked over and over.
func TestLastingRefusal(t *testing.T) {
	const day = 24 * time.Hour
	for name, c := range map[string]struct {
		problem    error
		most       int // fetches in 27 hours
		tries      int // the most connections of a Port meanwhile
		state, why string
		refused    string
	}{
		"the password is good": {nil, 1, 4, stateFailed, "no other free Server", "s1 s2 s3"},
		"HMA refuses as well":  {refusedSignIn(errors.New("HTTP 403")), 5, 7, stateFailed, "HMA refused to renew the sign-in (HTTP 403)", ""},
		"HMA is down":          {errDown, 27 * 6, 70, stateRetrying, "refused the credentials", ""},
	} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := newNetwork(t, 2, 3)
				defer n.close()
				fetches := n.credentialsOf(8*day, &c.problem)
				n.fail(errRefused, "s1", "s2", "s3")
				n.run(1)
				n.run(2)
				time.Sleep(27 * time.Hour)
				synctest.Wait()
				n.set(func() {
					if *fetches > c.most || *fetches < 2 && c.problem != nil {
						t.Errorf("%d fetches", *fetches)
					}
				})
				for number := range 2 {
					r := n.row(t, number+1)
					if r.State == stateQueued {
						r.State = stateRetrying // at this very moment
					}
					if tries := len(strings.Fields(n.tried(number + 1))); tries > c.tries || r.State != c.state || !strings.Contains(r.LastError, c.why) {
						t.Errorf("%d tries, row = %+v", tries, r)
					}
				}
				n.wantRefused(t, "at the end", c.refused)

				// It is over, and the user does not wait for the next try.
				if c.refused != "" {
					return // each Server is set aside for 7 days
				}
				n.set(func() { c.problem = nil; clear(n.fails); n.valid = time.Now().UnixMilli() })
				n.account.tryNow()
				if _, _, err := n.switchOn(Selection{All: true}, nil); err != nil {
					t.Fatal(err)
				}
				time.Sleep(3 * time.Minute)
				for number := range 2 {
					if r := n.row(t, number+1); r.State != stateOnline || r.LastError != "" {
						t.Errorf("row = %+v", r)
					}
				}
			})
		})
	}
}

func TestOldCredentials(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 1, 3)
		var problem error
		fetches := n.credentialsOf(0, &problem)
		n.wg.Go(func() { n.rediscover(func(context.Context, []string) map[string]error { return nil }) })
		n.run(1)
		time.Sleep(10 * 24 * time.Hour)
		n.wantFetches(t, "a Port is on", fetches, 0)
		if _, err := n.stop(t.Context(), Selection{All: true}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(11 * time.Minute)
		n.wantFetches(t, "all are off", fetches, 1)
		time.Sleep(7*24*time.Hour - 20*time.Minute)
		n.wantFetches(t, "not yet 7 days", fetches, 1)

		// It is due again, and a start does not wait for the timer.
		n.set(func() { n.account.state.Device.CredentialsAt -= time.Hour.Milliseconds() })
		n.refetchOld(t.Context())
		n.wantFetches(t, "on a start", fetches, 2)

		// The clock was a month ahead at the last fetch, then was set right.
		n.set(func() { n.account.state.Device.CredentialsAt += 30 * 24 * time.Hour.Milliseconds() })
		time.Sleep(24 * time.Hour)
		n.wantFetches(t, "a time in the future", fetches, 3)

		// HMA refuses: 4 times a day.
		n.set(func() { problem = refusedSignIn(errDown); n.account.state.Device.CredentialsAt = 0 })
		time.Sleep(24*time.Hour + time.Minute)
		synctest.Wait()
		n.set(func() {
			if *fetches < 3+3 || *fetches > 3+5 {
				t.Errorf("%d fetches in a day", *fetches-3)
			}
		})
		if saved, err := store.Load(n.account.dir); err != nil || saved.Device.Problem == "" || saved.Device.RetryAt == 0 {
			t.Errorf("saved %+v, %v", saved.Device, err)
		}
		n.close()
	})
}

// HMA has returned a different Device. An online Port keeps its connection, and
// after a drop it comes back on the new Device, on its own Server.
func TestOnlinePortMovesToNewDevice(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 2, 4)
		defer n.close()
		var problem error
		fetches := n.credentialsOf(time.Hour, &problem)
		n.run(1)
		n.run(2)
		time.Sleep(time.Minute)

		n.goStale()
		n.set(func() {
			// As token does it, before the credentials of the new Device are there.
			device := *n.account.state.Device
			device.UDID, device.CredentialsAt = "new", 0
			if err := n.account.adopt(n.account.secrets, device); err != nil {
				t.Error(err)
			}
		})
		time.Sleep(time.Minute)
		n.want(t, "undisturbed", 1, "s1", stateOnline, "")
		n.wantFetches(t, "nothing refused", fetches, 0)

		n.drop(1)
		time.Sleep(time.Minute)
		// Refused once, and at once again with the password of the new Device,
		// although the other Port is online.
		n.want(t, "after the drop", 1, "s1 s1 s1", stateOnline, "")
		n.want(t, "the other Port", 2, "s2", stateOnline, "")
		n.wantFetches(t, "after the drop", fetches, 1)
		n.wantRefused(t, "after the drop", "")
		n.set(func() {
			if n.udids[1] != "new" || n.udids[2] != "" {
				t.Errorf("Devices = %v", n.udids)
			}
		})
	})
}
