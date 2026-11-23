package sink

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/rs/zerolog"

	"github.com/pomerium/pomerium/internal/log"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

const (
	sdNotifyReady    = "READY=1"
	sdNotifyStopping = "STOPPING=1"
	sdNotifyWatchdog = "WATCHDOG=1"

	sdNotifyStatusMaxLen = 80
)

type SystemdOptions struct {
	WatchdogInterval time.Duration
}

// Systemd writes nothing to the socket while it is disabled. When it is enabled
// again, it reports the latest snapshot. READY=1 is sent at most once over the
// life of the sink.
type Systemd struct {
	SystemdOptions
	progress pollProgress
	conn     io.WriteCloser
	log      zerolog.Logger

	latest       *pendingSnapshot
	reportedInit bool
	lastStatus   string
	statusSent   bool

	stopping sync.Once
	done     chan struct{}
}

// conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: opts.Addr, Net: "unixgram"})
// if err != nil {
// 	return nil, err
// }

var _ healthv2.HealthSink = (*Systemd)(nil)

func NewSystemd(
	sdNotifySock io.WriteCloser,
	progress pollProgress,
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
		cause := context.Cause(ctx)
		ctx = log.Ctx(ctx).With().Str("component", "sd_notify").Logger().WithContext(context.WithoutCancel(ctx))
		log.Ctx(ctx).Info().Err(cause).Msg("shutting down")
		s.sendWithRetry(ctx, sdNotifyStopping)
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
			s.sendUpdate(s.latest.load())
		}
	}
}

func (s *Systemd) sendUpdate(snap healthv2.Snapshot) {
	if !s.reportedInit {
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
		s.setStatus("Error : " + reason)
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
				s.send(sdNotifyWatchdog)
			} else {
				s.log.Warn().Time("last-poll", s.progress.LastPoll()).Msg("health manager stalled, skipping watchdog heartbeat")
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
