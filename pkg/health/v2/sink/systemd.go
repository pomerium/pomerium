package sink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/rs/zerolog"

	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/contextutil"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

const (
	sdNotifyReady    = "READY=1"
	sdNotifyStopping = "STOPPING=1"
	sdNotifyWatchdog = "WATCHDOG=1"

	sdNotifyStatusMaxLen = 80
)

type SystemdOptions struct {
	// This field should use WATCHDOG_USEC.
	WatchdogInterval time.Duration

	// How long after STOPPING=1 the sink can keep sending EXTEND_TIMEOUT_USEC. Default 10mins to match Envoy.
	StopGracePeriod time.Duration

	// Interval between EXTEND_TIMEOUT_USEC messages and the extension of time setn.
	// Only sent while graceful shutdown is progressing cleanly. Default 30s.
	StopExtendProbe time.Duration
}

// Systemd writes nothing to the socket while it is disabled. When it is enabled
// again, it reports the latest snapshot. READY=1 is sent at most once over the
// life of the sink.
type Systemd struct {
	SystemdOptions
	progress ProgressPoller
	conn     io.WriteCloser
	log      zerolog.Logger

	latest     *pendingSnapshot
	lastStatus string
	statusSent bool

	reportedInit     bool
	reportedShutdown bool

	stopping sync.Once
	done     chan struct{}
}

var _ healthv2.HealthSink = (*Systemd)(nil)

func NewSystemd(
	sdNotifySock io.WriteCloser,
	progress ProgressPoller,
	opts SystemdOptions,
) *Systemd {
	return &Systemd{
		SystemdOptions: opts,
		progress:       progress,
		conn:           sdNotifySock,
		log:            log.With().Str("component", "sd_notify").Logger(),
		latest:         newPendingSnapshot(),
		done:           make(chan struct{}),
	}
}

// Run sends WATCHDOG=1 while the last poll is within WatchdogInterval/2.
func (s *Systemd) Run() {
	go s.processSnapshots()
	// watchdogInterval returns 0 when the watchdog is disabled.
	// https://www.freedesktop.org/software/systemd/man/latest/sd_watchdog_enabled.html#Environment
	if s.WatchdogInterval > 0 {
		go s.runWatchdog()
	}
}

// Notify sends READY=1 at most once, when the snapshot is first initialized.
func (s *Systemd) Notify(snap healthv2.Snapshot) {
	s.latest.store(snap)
}

// Shutdown sends STOPPING=1 at most once and returns after it has been written
// or its retry has given up. Safe to call concurrently with Notify.
func (s *Systemd) Shutdown(ctx context.Context) {
	s.stopping.Do(func() {
		if cause := context.Cause(ctx); !errors.Is(cause, contextutil.ErrShutdown) {
			s.log.Error().Err(cause).Msg("shutting down")
		} else {
			s.log.Info().Msg("shutting down")
		}
		s.sendWithRetry(context.WithoutCancel(ctx), sdNotifyStopping)
		s.reportedShutdown = true
		go s.runGracefulShutdownHook()
	})
}

func (s *Systemd) processSnapshots() {
	for {
		select {
		case <-s.done:
			return
		case <-s.latest.signal:
			// it is ok to block inside this function since we're not
			// in the Notify hot-path.
			s.sendStatusUpdate(s.latest.load())
		}
	}
}

func (s *Systemd) sendStatusUpdate(snap healthv2.Snapshot) {
	if !s.reportedInit && !s.reportedShutdown {
		initialized, reason := snap.InitializedAndReason()
		switch {
		case !initialized && reason != "":
			s.setStatus("Initialization error : " + reason)
			return
		case !initialized:
			s.setStatus("Initializing")
			return
		}
		s.sendWithRetry(s.log.WithContext(context.Background()), sdNotifyReady)
		s.reportedInit = true
	}

	healthy, reason := snap.HealthyAndReason()
	switch {
	case healthy:
		s.setStatus("")
	case reason == "":
		s.setStatus("Error")
	default:
		s.setStatus("Error: " + reason)
	}
}

func (s *Systemd) setStatus(status string) {
	if s.statusSent && status == s.lastStatus {
		return
	}
	s.lastStatus, s.statusSent = status, true
	s.sendStatus(status)
}

func (s *Systemd) sendStatus(status string) {
	err := s.send(truncate(fmt.Sprintf("STATUS=%s", status), sdNotifyStatusMaxLen))
	if err != nil {
		s.statusSent = false
	} else {
		s.statusSent = true
	}
}

func (s *Systemd) runWatchdog() {
	t := time.NewTicker(s.WatchdogInterval / 2)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			if s.shouldHeartbeat() {
				_ = s.send(sdNotifyWatchdog)
			} else {
				s.log.Warn().Time("last-poll", s.progress.LastPoll()).Msg("health manager stalled, skipping watchdog heartbeat")
			}
		}
	}
}

func (s *Systemd) gracefulShutdownDeadline() time.Duration {
	if s.StopGracePeriod == 0 {
		return time.Second * 600
	}
	return s.StopGracePeriod
}

func (s *Systemd) stopProbeDuration() time.Duration {
	if s.StopExtendProbe == 0 {
		return time.Second * 30
	}
	return s.StopExtendProbe
}

// Extends the `TimeoutStopSec` of the systemd service while graceful shutdown completes.
// The default TimeoutStopSec seems to be distribution specific, on Ubuntu 26.04 it is 1m30s.
func (s *Systemd) runGracefulShutdownHook() {
	interval := s.stopProbeDuration()
	t := time.NewTicker(interval)
	defer t.Stop()
	deadline := s.gracefulShutdownDeadline()
	for {
		select {
		case <-time.After(deadline):
			return
		case <-s.done:
			return
		case <-t.C:
			snap := s.latest.load()
			// with the Ubuntu defaults & our defaults, this would tolerate ~3 unhealthy probes during graceful
			// shutdown which feels reasonable.
			if snap.Healthy() {
				_ = s.send(fmt.Sprintf("EXTEND_TIMEOUT_USEC=%d", interval.Microseconds()))
			}
		}
	}
}

func (s *Systemd) stop() {
	close(s.done)
}

func (s *Systemd) shouldHeartbeat() bool {
	return time.Since(s.progress.LastPoll()) <= s.WatchdogInterval/2
}

func (s *Systemd) send(msg string) error {
	_, err := s.conn.Write([]byte(msg))
	if err != nil {
		s.log.Error().Err(err).Str("msg", msg).Msg("failed to notify systemd")
	}
	return err
}

func (s *Systemd) sendWithRetry(ctx context.Context, msg string) {
	retrier := backoff.WithContext(backoff.NewExponentialBackOff(
		backoff.WithInitialInterval(time.Second),
		backoff.WithMaxInterval(5*time.Second),
	), ctx)
	err := backoff.Retry(func() error {
		_, err := s.conn.Write([]byte(msg))
		if err != nil {
			log.Ctx(ctx).Error().Err(err).Str("msg", msg).Msg("failed to notify systemd")
		}
		return err
	}, retrier)
	if err == nil {
		log.Ctx(ctx).Info().Str("msg", msg).Msg("notified systemd")
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
