//go:build darwin

package envoy

import (
	"context"
	"syscall"

	"github.com/pomerium/pomerium/internal/log"
)

var sysProcAttr = &syscall.SysProcAttr{
	Setpgid: true,
}

func (srv *Server) runProcessCollector(_ context.Context) {}

func (srv *Server) prepareRunEnvoyCommand(ctx context.Context, sharedArgs []string) (exePath string, args []string) {
	if srv.cmd != nil && srv.cmd.Process != nil {
		if srv.cmdRetired != nil {
			srv.cmdRetired.Store(true)
		}
		log.Ctx(ctx).Info().Msg("envoy: terminating previous envoy process")
		_ = srv.cmd.Process.Kill()
		srv.cmd = nil
		srv.cmdExited = nil
		srv.cmdRetired = nil
	}

	args = make([]string, len(sharedArgs))
	copy(args, sharedArgs)

	return srv.envoyPath, args
}
