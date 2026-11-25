package storage

import (
	"context"
	"errors"
	"sync/atomic"

	grpc "google.golang.org/grpc"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
	"github.com/pomerium/pomerium/pkg/slices"
)

type fallbackQuerier struct {
	q                 []Querier
	shutdownRequested atomic.Bool
}

// NewFallbackQuerier creates a new fallback-querier. The first call to Query that
// does not return an error will be used.
func NewFallbackQuerier(queriers ...Querier) Querier {
	return &fallbackQuerier{
		q: queriers,
	}
}

// InvalidateCache invalidates the cache of all the queriers.
func (q *fallbackQuerier) InvalidateCache(ctx context.Context, req *databroker.QueryRequest) {
	for _, qq := range q.q {
		qq.InvalidateCache(ctx, req)
	}
}

// Query returns the first querier's results that doesn't result in an error.
func (q *fallbackQuerier) Query(ctx context.Context, req *databroker.QueryRequest, opts ...grpc.CallOption) (*databroker.QueryResponse, error) {
	if len(q.q) == 0 {
		return nil, ErrUnavailable
	}

	var merr error
	for _, qq := range q.q {
		res, err := qq.Query(ctx, req, opts...)
		if err == nil {
			return res, nil
		}
		merr = errors.Join(merr, err)
	}
	return nil, merr
}

// Stop stops all the queriers.
func (q *fallbackQuerier) Stop() {
	for _, qq := range q.q {
		qq.Stop()
	}
}

func (q *fallbackQuerier) Initialized(ctx context.Context) (bool, healthv2.Info) {
	if slices.Any(q.q, func(qq Querier) bool {
		ok, _ := qq.Initialized(ctx)
		return ok
	}) {
		return true, healthv2.Info{}
	}
	return false, healthv2.Info{Reason: "no fallback queriers initialized"}
}

func (q *fallbackQuerier) Ready(ctx context.Context) (bool, healthv2.Info) {
	if slices.Any(q.q, func(qq Querier) bool {
		ok, _ := qq.Ready(ctx)
		return ok
	}) {
		return true, healthv2.Info{}
	}
	return false, healthv2.Info{Reason: "no fallback queriers ready"}
}

func (q *fallbackQuerier) Healthy(ctx context.Context) (bool, healthv2.Info) {
	healthy := func(qq Querier) bool {
		ok, _ := qq.Healthy(ctx)
		return ok
	}
	match := slices.Any[Querier]
	if q.shutdownRequested.Load() {
		match = slices.All[Querier]
	}
	if match(q.q, healthy) {
		return true, healthv2.Info{}
	}
	return false, healthv2.Info{Reason: "no fallback queriers healthy"}
}

func (q *fallbackQuerier) OnShutdown(ctx context.Context, shutdownErr error) {
	for _, qq := range q.q {
		qq.OnShutdown(ctx, shutdownErr)
	}
	q.shutdownRequested.Store(true)
}
