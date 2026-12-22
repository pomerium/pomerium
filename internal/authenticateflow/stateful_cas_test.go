package authenticateflow

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	internaldb "github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

type noopSSHSignInHandler struct{}

func (noopSSHSignInHandler) SuccessRedirect(w http.ResponseWriter, _ *http.Request, _ SignSuccessRawData) {
	w.WriteHeader(http.StatusOK)
}

func TestAuthenticatePendingSessionConcurrentApprovalSingleWinner(t *testing.T) {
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

	sess := session.Create("idp-1", "sess-ssh-cas", "user-1", time.Now(), time.Hour)
	_, err = session.Put(ctx, client, sess)
	require.NoError(t, err)

	sbr := &session.SessionBindingRequest{
		Protocol:  session.ProtocolSSH,
		Key:       "ssh-key-1",
		State:     session.SessionBindingRequestState_InFlight,
		CreatedAt: timestamppb.Now(),
		ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	}
	_, err = client.Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Type: "type.googleapis.com/session.SessionBindingRequest",
			Id:   "code-cas-1",
			Data: protoutil.NewAny(sbr),
		}},
	})
	require.NoError(t, err)

	flow := &Stateful{
		dataBrokerClient: client,
		signInHandler:    noopSSHSignInHandler{},
	}
	handle := &session.Handle{
		Id:                 sess.Id,
		UserId:             sess.UserId,
		IdentityProviderId: sess.IdpId,
	}

	const workers = 12
	start := make(chan struct{})
	var okCount, conflictCount atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			form := url.Values{"confirm": {"true"}}
			req := httptest.NewRequest(http.MethodPost, "/.pomerium/verify?user_code=code-cas-1", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			err := flow.AuthenticatePendingSession(w, req, handle)
			if err == nil {
				okCount.Add(1)
				return
			}
			var httpErr *httputil.HTTPError
			if assert.ErrorAs(t, err, &httpErr) && httpErr.Status == http.StatusConflict {
				conflictCount.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()

	assert.Equal(t, int32(1), okCount.Load(), "only one concurrent SSH approval may succeed")
	assert.Equal(t, int32(workers-1), conflictCount.Load(), "losers must receive 409 Conflict")
}

type unavailableDBClient struct {
	databroker.DataBrokerServiceClient
}

func (unavailableDBClient) Get(context.Context, *databroker.GetRequest, ...googlegrpc.CallOption) (*databroker.GetResponse, error) {
	return nil, status.Error(codes.Unavailable, "databroker unavailable")
}

func TestAuthenticatePendingSessionReturns503OnDatabrokerError(t *testing.T) {
	t.Parallel()
	flow := &Stateful{
		dataBrokerClient: unavailableDBClient{},
		signInHandler:    noopSSHSignInHandler{},
	}
	req := httptest.NewRequest(http.MethodPost, "/.pomerium/verify?user_code=code-1", strings.NewReader("confirm=true"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	err := flow.AuthenticatePendingSession(httptest.NewRecorder(), req, &session.Handle{Id: "s1", UserId: "u1"})
	var httpErr *httputil.HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusServiceUnavailable, httpErr.Status)
}
