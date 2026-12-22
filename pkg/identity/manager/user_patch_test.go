package manager

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	internaldb "github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestUpdateUserPreservesDeviceCredentials(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	lis := bufconn.Listen(1024 * 1024)
	srv := googlegrpc.NewServer()
	dbSrv := internaldb.NewBackendServer(noop.NewTracerProvider())
	t.Cleanup(dbSrv.Stop)
	databroker.RegisterDataBrokerServiceServer(srv, dbSrv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := googlegrpc.NewClient("passthrough://bufnet",
		googlegrpc.WithContextDialer(func(_ context.Context, _ string) (net.Conn, error) { return lis.Dial() }),
		googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := databroker.NewDataBrokerServiceClient(conn)

	// Seed a user with an enrolled WebAuthn device credential.
	existing := &user.User{
		Id:                  "u-webauthn",
		Name:                "Old Name",
		Email:               "old@example.com",
		DeviceCredentialIds: []string{"cred-1", "cred-2"},
	}
	_, err = databroker.Put(ctx, client, existing)
	require.NoError(t, err)

	// Manager updates user info with a stale User struct lacking DeviceCredentialIds.
	mgr := New(nil, WithDataBrokerClient(client))
	mgr.updateUser(ctx, &user.User{
		Id:    "u-webauthn",
		Name:  "New Name",
		Email: "new@example.com",
	})

	got, err := user.Get(ctx, client, "u-webauthn")
	require.NoError(t, err)
	assert.Equal(t, "New Name", got.GetName())
	assert.Equal(t, "new@example.com", got.GetEmail())
	assert.Equal(t, []string{"cred-1", "cred-2"}, got.GetDeviceCredentialIds(),
		"updateUser must patch identity fields without clobbering device_credential_ids")
}
