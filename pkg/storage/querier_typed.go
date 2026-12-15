package storage

import (
	"context"

	grpc "google.golang.org/grpc"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

type typedQuerier struct {
	defaultQuerier Querier
	queriersByType map[string]Querier
	healthv2.Evaluator
}

// NewTypedQuerier creates a new Querier that dispatches to other queries based on the type.
func NewTypedQuerier(defaultQuerier Querier, queriersByType map[string]Querier) Querier {
	evals := []healthv2.Evaluator{defaultQuerier}
	for _, qq := range queriersByType {
		evals = append(evals, qq)
	}
	return &typedQuerier{
		defaultQuerier: defaultQuerier,
		queriersByType: queriersByType,
		Evaluator:      healthv2.NewMultiEvaluator(evals...),
	}
}

func (q *typedQuerier) InvalidateCache(ctx context.Context, req *databroker.QueryRequest) {
	qq, ok := q.queriersByType[req.Type]
	if !ok {
		qq = q.defaultQuerier
	}
	qq.InvalidateCache(ctx, req)
}

func (q *typedQuerier) Query(ctx context.Context, req *databroker.QueryRequest, opts ...grpc.CallOption) (*databroker.QueryResponse, error) {
	qq, ok := q.queriersByType[req.Type]
	if !ok {
		qq = q.defaultQuerier
	}
	return qq.Query(ctx, req, opts...)
}

func (q *typedQuerier) Stop() {
	q.defaultQuerier.Stop()
	for _, qq := range q.queriersByType {
		qq.Stop()
	}
}
