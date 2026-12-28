// Package pace limits how often serve may open VPN connections. A burst of
// failed connections got an account suspended (desktop spec §6.4, "Provider
// safety"), so every sing-box start goes through it, without exception.
package pace

import (
	"context"
	"math/rand/v2"
	"time"
)

const (
	capacity   = 6
	refill     = 10 * time.Second
	concurrent = 3
	minGap     = 2 * time.Second
	maxGap     = 5 * time.Second
)

// Bucket holds up to 6 tokens and gets one back every Refill, so a full one allows
// up to 11 starts in the first minute and 6 in each one after. It is kept as the
// time at which it will be full again, so the zero FullAt is a full bucket.
type Bucket struct {
	Refill time.Duration
	FullAt time.Time
}

// Take takes one token, or says how long to wait for one. The caller keeps the
// returned Bucket in both cases.
func (b Bucket) Take(now time.Time) (Bucket, time.Duration) {
	if b.FullAt.Before(now) {
		b.FullAt = now
	}
	// Further ahead than an empty bucket means that the clock was set back.
	// Treat it as empty: no free tokens, and no endless wait either.
	if empty := now.Add(capacity * b.Refill); b.FullAt.After(empty) {
		b.FullAt = empty
	}
	if wait := b.FullAt.Sub(now) - (capacity-1)*b.Refill; wait > 0 {
		return b, wait
	}
	b.FullAt = b.FullAt.Add(b.Refill)
	return b, 0
}

// Starts decides when a sing-box process may start.
type Starts struct {
	speed time.Duration
	save  func(fullAt time.Time) error
	slots chan struct{}
	// turn is held by the one start that waits for the gap and a token. Blocked
	// senders are served in order. It guards bucket and next.
	turn   chan struct{}
	bucket Bucket
	next   time.Time
}

// NewStarts continues with the bucket saved as fullAt. save must have stored
// the new value on disk when it returns. speed divides every wait; only the
// test build passes anything but 1.
func NewStarts(speed int, fullAt time.Time, save func(fullAt time.Time) error) *Starts {
	return &Starts{
		speed:  time.Duration(speed),
		save:   save,
		slots:  make(chan struct{}, concurrent),
		turn:   make(chan struct{}, 1),
		bucket: Bucket{Refill: refill / time.Duration(speed), FullAt: fullAt},
	}
}

// TokenIn says how long it takes until there is a token, by the saved fullAt; 0
// means that there is one.
func (s *Starts) TokenIn(fullAt time.Time) time.Duration {
	_, wait := Bucket{Refill: refill / s.speed, FullAt: fullAt}.Take(time.Now())
	return wait
}

// Slot waits until fewer than 3 Ports are connecting. Call release once the
// Port is online or has failed.
func (s *Starts) Slot(ctx context.Context) (release func(), err error) {
	select {
	case s.slots <- struct{}{}:
		return func() { <-s.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Wait returns when one process may start: 2 to 5 s after the one before, and
// with a token whose use is already on disk, so that a crash cannot win it back.
func (s *Starts) Wait(ctx context.Context) error {
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	for {
		// Before a token is taken: the turn may have been won over a start that
		// was already called off.
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		wait := s.next.Sub(now)
		if wait <= 0 {
			if s.bucket, wait = s.bucket.Take(now); wait == 0 {
				if err := s.save(s.bucket.FullAt); err != nil {
					return err
				}
				s.next = time.Now().Add((minGap + rand.N(maxGap-minGap)) / s.speed)
				return ctx.Err()
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}
