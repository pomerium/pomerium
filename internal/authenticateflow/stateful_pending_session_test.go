package authenticateflow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/databroker/mock_databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/ssh/code"
)

type fakeCodeReader struct {
	code.Reader
	request *session.SessionBindingRequest
}

func (r fakeCodeReader) GetBindingRequest(context.Context, code.CodeID) (*session.SessionBindingRequest, bool) {
	return r.request, true
}

func TestStatefulAuthenticatePendingSession(t *testing.T) {
	t.Parallel()

	const (
		identityBindingType       = "type.googleapis.com/session.IdentityBinding"
		sessionBindingType        = "type.googleapis.com/session.SessionBinding"
		sessionBindingRequestType = "type.googleapis.com/session.SessionBindingRequest"
	)

	for _, tc := range []struct {
		name        string
		form        string
		expectTypes []string
		expectState session.SessionBindingRequestState
	}{
		{
			"deny", "confirm=false",
			[]string{sessionBindingRequestType},
			session.SessionBindingRequestState_Revoked,
		},
		{
			"deny ignores remember me", "confirm=false&create_id_binding=true",
			[]string{sessionBindingRequestType},
			session.SessionBindingRequestState_Revoked,
		},
		{
			"missing confirm ignores remember me", "create_id_binding=true",
			[]string{sessionBindingRequestType},
			session.SessionBindingRequestState_Revoked,
		},
		{
			"authorize", "confirm=true",
			[]string{sessionBindingType, sessionBindingRequestType},
			session.SessionBindingRequestState_Accepted,
		},
		{
			"authorize with remember me", "confirm=true&create_id_binding=true",
			[]string{identityBindingType, sessionBindingType, sessionBindingRequestType},
			session.SessionBindingRequestState_Accepted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := mock_databroker.NewMockDataBrokerServiceClient(gomock.NewController(t))
			client.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
				DoAndReturn(func(_ context.Context, req *databroker.GetRequest, _ ...grpc.CallOption) (*databroker.GetResponse, error) {
					if req.GetType() == "type.googleapis.com/session.Session" {
						return &databroker.GetResponse{Record: databroker.NewRecord(&session.Session{
							Id:        "SESSION",
							ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
						})}, nil
					}
					return nil, status.Error(codes.NotFound, "not found")
				})
			var records []*databroker.Record
			client.EXPECT().Put(gomock.Any(), gomock.Any(), gomock.Any()).
				DoAndReturn(func(_ context.Context, req *databroker.PutRequest, _ ...grpc.CallOption) (*databroker.PutResponse, error) {
					records = req.GetRecords()
					return &databroker.PutResponse{}, nil
				})

			flow := &Stateful{
				dataBrokerClient: client,
				codeReader: fakeCodeReader{request: &session.SessionBindingRequest{
					Key:       "KEY",
					Protocol:  session.ProtocolSSH,
					State:     session.SessionBindingRequestState_InFlight,
					ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
				}},
				signInHandler: &defaultSignInHandler{},
			}

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/.pomerium/sign_in?user_code=CODE", strings.NewReader(tc.form))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			err := flow.AuthenticatePendingSession(w, r, &session.Handle{Id: "SESSION", UserId: "USER"})
			require.NoError(t, err)

			var types []string
			for _, record := range records {
				types = append(types, record.GetType())
			}
			require.Equal(t, tc.expectTypes, types)

			var sbr session.SessionBindingRequest
			require.NoError(t, records[len(records)-1].GetData().UnmarshalTo(&sbr))
			assert.Equal(t, tc.expectState, sbr.GetState())
		})
	}
}
