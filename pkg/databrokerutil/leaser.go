package databrokerutil

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v4"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/pomerium/pomerium/internal/log"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
)

// a retryableError is one we'll retry later
type retryableError struct {
	error
}

func (err retryableError) Is(target error) bool {
	if _, ok := target.(retryableError); ok {
		return true
	}
	return false
}

var errLeaseLost = errors.New("lease lost")

// TODO : add LeaseState tests
type LeaseState int32

const (
	LeaseAcquiring LeaseState = iota
	LeaseHeldElsewhere
	LeaseHeld
)

// A LeaserHandler is a handler for the locker.
type LeaserHandler interface {
	GetDataBrokerServiceClient() databrokerpb.DataBrokerServiceClient
	RunLeased(ctx context.Context) error
}

// A Leaser attempts to acquire a lease and if successful runs the handler. If the lease
// is released the context used for the handler will be canceled and a new lease
// acquisition will be attempted.
type Leaser struct {
	cfg       *leaserConfig
	handler   LeaserHandler
	leaseName string
	ttl       time.Duration

	state atomic.Int32
}

// NewLeaser creates a new Leaser.
func NewLeaser(leaseName string, ttl time.Duration, handler LeaserHandler, options ...LeaserOption) *Leaser {
	return &Leaser{
		cfg:       getLeaserConfig(options...),
		leaseName: leaseName,
		ttl:       ttl,
		handler:   handler,
	}
}

// NewLeasers creates a leaser using multiple handler functions
func NewLeasers(leaseName string, ttl time.Duration, client databrokerpb.DataBrokerServiceClient, handlers ...func(context.Context) error) *Leaser {
	return NewLeaser(leaseName, ttl, &leaseHandlers{client, handlers})
}

func (locker *Leaser) State() LeaseState {
	return LeaseState(locker.state.Load())
}

// Run acquires the lease and runs the handler. This continues until either:
//
// 1. ctx is canceled
// 2. a non-cancel error is returned from handler
func (locker *Leaser) Run(ctx context.Context) error {
	retryTicker := time.NewTicker(locker.ttl / 2)
	defer retryTicker.Stop()

	bo := backoff.NewExponentialBackOff()
	bo.MaxElapsedTime = 0
	for {
		err := locker.runOnce(ctx, bo.Reset)
		switch {
		case err == nil:
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-retryTicker.C:
			}
		case errors.Is(err, retryableError{}):
			locker.cfg.errorHandler(err)
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-time.After(bo.NextBackOff()):
			}
		default:
			locker.cfg.errorHandler(err)
			return err
		}
	}
}

func (locker *Leaser) runOnce(ctx context.Context, resetBackoff func()) error {
	res, err := locker.handler.GetDataBrokerServiceClient().AcquireLease(ctx, &databrokerpb.AcquireLeaseRequest{
		Name:     locker.leaseName,
		Duration: durationpb.New(locker.ttl),
	})
	// if the lease already exists, retry later
	if status.Code(err) == codes.AlreadyExists {
		locker.state.Store(int32(LeaseHeldElsewhere))
		return nil
	} else if err != nil {
		locker.state.Store(int32(LeaseAcquiring))
		log.Ctx(ctx).Error().Err(err).Str("lease-name", locker.leaseName).Msg("leaser: error acquiring lease")
		return retryableError{err}
	}
	resetBackoff()
	leaseID := res.Id
	locker.state.Store(int32(LeaseHeld))

	log.Ctx(ctx).Debug().
		Str("lease-name", locker.leaseName).
		Str("lease-id", leaseID).
		Msg("leaser: lease acquired")

	err = locker.withLease(ctx, leaseID)
	if errors.Is(err, errLeaseLost) {
		locker.state.Store(int32(LeaseHeldElsewhere))
		return nil
	}
	locker.state.Store(int32(LeaseAcquiring))
	return err
}

func (locker *Leaser) withLease(ctx context.Context, leaseID string) error {
	// always release the lock in case the parent context is canceled
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), locker.ttl)
		defer cancel()
		_, _ = locker.handler.GetDataBrokerServiceClient().ReleaseLease(ctx, &databrokerpb.ReleaseLeaseRequest{
			Name: locker.leaseName,
			Id:   leaseID,
		})
	}()

	renewTicker := time.NewTicker(locker.ttl / 2)
	defer renewTicker.Stop()

	// if renewal fails, cancel the handler
	runCtx, runCancel := context.WithCancel(ctx)
	eg, egCtx := errgroup.WithContext(runCtx)
	eg.Go(func() error {
		defer runCancel()

		for {
			select {
			case <-egCtx.Done():
				return egCtx.Err()
			case <-renewTicker.C:
			}

			_, err := locker.handler.GetDataBrokerServiceClient().RenewLease(ctx, &databrokerpb.RenewLeaseRequest{
				Name:     locker.leaseName,
				Id:       leaseID,
				Duration: durationpb.New(locker.ttl),
			})
			if status.Code(err) == codes.AlreadyExists {
				log.Ctx(ctx).Debug().
					Str("lease-name", locker.leaseName).
					Str("lease-id", leaseID).
					Msg("leaser: lease lost")
				return errLeaseLost
			} else if err != nil {
				log.Ctx(ctx).Error().Err(err).Str("lease-name", locker.leaseName).Msg("leaser: error renewing lease")
				return retryableError{err}
			}
		}
	})
	eg.Go(func() error {
		return locker.handler.RunLeased(egCtx)
	})
	err := eg.Wait()
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	return err
}

type leaseHandlers struct {
	databrokerpb.DataBrokerServiceClient
	handlers []func(ctx context.Context) error
}

// GetDataBrokerServiceClient implements databroker.LeaseHandler
func (h *leaseHandlers) GetDataBrokerServiceClient() databrokerpb.DataBrokerServiceClient {
	return h.DataBrokerServiceClient
}

// RunLeased implements databroker.LeaseHandler
func (h *leaseHandlers) RunLeased(ctx context.Context) error {
	eg, ctx := errgroup.WithContext(ctx)

	for _, fn := range h.handlers {
		x := func(f func(context.Context) error) func() error {
			return func() error { return f(ctx) }
		}
		eg.Go(x(fn))
	}

	return eg.Wait()
}
