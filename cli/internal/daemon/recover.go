package daemon

import (
	"cmp"
	"context"
	"log"
	"slices"

	"github.com/lang315/proxy-farm/cli/internal/store"
)

// recover starts the Ports that were on when serve ended, through the start
// queue and the bucket like any other. It does not wait for them.
func (p *ports) recover() {
	a := p.account
	a.mu.Lock()
	defer a.mu.Unlock()
	all := slices.SortedFunc(slices.Values(a.state.Ports), func(a, b store.Port) int { return cmp.Compare(a.Number, b.Number) })
	on := map[provider]int{}
	for _, port := range all {
		v := p.provider(port.LocationKey)
		signedOut, full := v.ready(), p.full(on, v)
		switch {
		case !port.On:
		case signedOut != nil:
			p.holdBack(port, signedOut.Error())
		case full != "":
			p.holdBack(port, full)
		default:
			p.launch(port)
			on[v]++
		}
	}
}

// holdBack shows a switched-on Port as failed without running it. It needs
// account.mu.
func (p *ports) holdBack(port store.Port, why string) {
	over := make(chan struct{})
	close(over)
	p.live[port.Number] = &live{state: stateFailed, lastError: why, heldBack: true, over: true, ctx: context.Background(), cancel: func() {}, settled: over, done: over}
	log.Printf("Port %d was not started: %s", port.Number, why)
}

// heldBack says whether a switched-on Port takes no place under the limit
// because it was never started. It needs account.mu.
func (p *ports) heldBack(number int) bool {
	l := p.live[number]
	return l != nil && l.heldBack
}
