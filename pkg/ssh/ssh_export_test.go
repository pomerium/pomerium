package ssh

import (
	"context"
	"maps"
	"slices"

	"github.com/envoyproxy/go-control-plane/pkg/cache/v3"

	extensions_ssh "github.com/pomerium/envoy-custom/api/extensions/filters/network/ssh"
	"github.com/pomerium/pomerium/pkg/ssh/api"
)

func (a *Auth) UnexportedHandlePublicKeyMethodRequest(
	ctx context.Context,
	streamInfo StreamInfo,
	authInfo StreamAuthInfo,
	user api.UserRequest,
	req *extensions_ssh.PublicKeyMethodRequest,
) (AuthMethodResponse, error) {
	return a.handlePublicKeyMethodRequest(ctx, streamInfo, authInfo, user, req)
}

func (sm *StreamManager) UnexportedEdsCache() *cache.LinearCache {
	return sm.edsCache
}

func (sm *StreamManager) UnexportedWaitForInitialSync(ctx context.Context) error {
	return sm.waitForInitialSync(ctx)
}

func (sm *StreamManager) SimulateInitialSyncDoneForTest() {
	sm.onInitialSyncDoneSession()
	sm.onInitialSyncDoneBinding()
}

func (i *InMemoryPolicyIndexer) UnexportedState() *inMemoryIndexerState { //revive:disable-line:unexported-return
	return &i.state
}

func (m *StreamAccessRequestManager) RequestCacheSizeForTest() int {
	return m.requestCache.Size()
}

func (m *StreamAccessRequestManager) RequestKeysForTest() []string {
	m.requestCache.mu.Lock()
	defer m.requestCache.mu.Unlock()
	return slices.Collect(maps.Keys(m.requestCache.requests))
}

var UnexportedSessionIDFromFingerprint = sessionIDFromFingerprint
