package envoyconfig

import (
	"github.com/pomerium/pomerium/config/envoyconfig/filemgr"
)

// A Builder builds envoy config from pomerium config.
type Builder struct {
	localConnectAddress   string
	localGRPCAddress      string
	localHTTPAddress      string
	localDebugAddress     string
	localMetricsAddress   string
	filemgr               *filemgr.Manager
	addIPV6InternalRanges bool

	// dynamic extensions detected by the dynamic extension config
	// passed to BuildBootstrap
	extensionsToLoad []string
}

// New creates a new Builder.
func New(
	localConnectAddress string,
	localGRPCAddress string,
	localHTTPAddress string,
	localDebugAddress string,
	localMetricsAddress string,
	fileManager *filemgr.Manager,
	addIPV6InternalRanges bool,
) *Builder {
	return &Builder{
		localConnectAddress:   localConnectAddress,
		localGRPCAddress:      localGRPCAddress,
		localHTTPAddress:      localHTTPAddress,
		localDebugAddress:     localDebugAddress,
		localMetricsAddress:   localMetricsAddress,
		filemgr:               fileManager,
		addIPV6InternalRanges: addIPV6InternalRanges,
		extensionsToLoad:      []string{},
	}
}
