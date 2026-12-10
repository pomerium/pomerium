//go:build linux

package pomerium

import (
	"context"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
	"github.com/pomerium/pomerium/pkg/health/v2/sink"
)

// systemdOptions reports false when NOTIFY_SOCKET is unset.
// https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html#Notes
func setupSdNotify(ctx context.Context, ppoll sink.ProgressPoller, cfg *config.Config) (healthv2.HealthSink, bool) {
	if cfg.Options.HealthCheckSystemdDisabled {
		return nil, false
	}
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil, false
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return nil, false
	}
	wInterval := watchdogInterval()
	log.Ctx(ctx).Info().
		Str("sock-addr", addr).
		Dur("watchdog-interval", wInterval).
		Msg("sd_notify notifications enabled")

	return sink.NewSystemd(conn, ppoll, sink.SystemdOptions{
		WatchdogInterval: wInterval,
	}), true
}

// watchdogInterval returns 0 when the watchdog is disabled.
// https://www.freedesktop.org/software/systemd/man/latest/sd_watchdog_enabled.html#Environment
func watchdogInterval() time.Duration {
	usec, err := strconv.Atoi(os.Getenv("WATCHDOG_USEC"))
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(os.Getenv("WATCHDOG_PID"))
	if err != nil || pid != os.Getpid() {
		return 0
	}
	return time.Duration(usec) * time.Microsecond
}
