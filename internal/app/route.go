package app

import (
	"context"
	"sync"

	"github.com/dhunganapradeep/netdiag/internal/tcp"
)

// ipv6Query is one route lookup for a run.
// It starts beside DNS and blocks a caller only until that lookup finishes.
type ipv6Query struct {
	probe tcp.RouteProbe
	once  sync.Once
	ok    bool
}

func (q *ipv6Query) start(ctx context.Context) {
	go q.get(ctx)
}

func (q *ipv6Query) get(ctx context.Context) bool {
	q.once.Do(func() {
		probe := q.probe
		if probe == nil {
			probe = tcp.ProbeIPv6Route
		}
		q.ok = probe(ctx)
	})
	return q.ok
}
