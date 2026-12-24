package authorize

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dtestutil "github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

type testAccessTrackerProvider struct {
	dataBrokerServiceClient databroker.DataBrokerServiceClient
}

func (provider *testAccessTrackerProvider) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient {
	return provider.dataBrokerServiceClient
}

func TestAccessTracker(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	db := dtestutil.NewTestDatabroker(t)
	for i := range 3 {
		_, err := session.Put(ctx, db, &session.Session{Id: fmt.Sprintf("session-%d", i)})
		require.NoError(t, err)
		_, err = databroker.Put(ctx, db, &user.ServiceAccount{Id: fmt.Sprintf("service-account-%d", i)})
		require.NoError(t, err)
	}

	tracker := NewAccessTracker(&testAccessTrackerProvider{dataBrokerServiceClient: db}, 200, time.Second)
	go tracker.Run(ctx)

	for i := range 100 {
		tracker.TrackSessionAccess(fmt.Sprintf("session-%d", i%3))
		tracker.TrackServiceAccountAccess(fmt.Sprintf("service-account-%d", i%3))
	}

	assert.Eventually(t, func() bool {
		for i := range 3 {
			s, err := session.Get(ctx, db, fmt.Sprintf("session-%d", i))
			if err != nil || !s.GetAccessedAt().IsValid() {
				return false
			}
			sa, err := user.GetServiceAccount(ctx, db, fmt.Sprintf("service-account-%d", i))
			if err != nil || !sa.GetAccessedAt().IsValid() {
				return false
			}
		}
		return true
	}, 10*time.Second, 100*time.Millisecond)
}
