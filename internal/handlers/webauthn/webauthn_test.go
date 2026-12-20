package webauthn

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/urlutil"
	dtestutil "github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
)

func TestGetOrCreateDeviceEnrollment_TokenIsolation(t *testing.T) {
	t.Parallel()

	sharedKey := []byte("0123456789abcdef0123456789abcdef")

	newRequest := func(t *testing.T, enrollmentID string) *http.Request {
		t.Helper()
		token, err := webauthnutil.NewEnrollmentToken(sharedKey, time.Minute, enrollmentID)
		require.NoError(t, err)
		q := url.Values{urlutil.QueryEnrollmentToken: {token}}
		return httptest.NewRequest(http.MethodPost, "/.pomerium/webauthn?"+q.Encode(), nil)
	}

	refusals := []struct {
		name       string
		enrollment func(id string) *device.Enrollment
		callerID   string
		wantErr    string
	}{
		{
			name:       "another person's enrollment link is refused",
			enrollment: func(id string) *device.Enrollment { return &device.Enrollment{Id: id, TypeId: "any", UserId: "alice"} },
			callerID:   "bob",
			wantErr:    "wrong user id",
		},
		{
			name:       "wrong device type is refused",
			enrollment: func(id string) *device.Enrollment { return &device.Enrollment{Id: id, TypeId: "corp-laptop", UserId: "alice"} },
			callerID:   "alice",
			wantErr:    "wrong device type",
		},
		{
			name: "already used enrollment link is refused",
			enrollment: func(id string) *device.Enrollment {
				return &device.Enrollment{Id: id, TypeId: "any", UserId: "alice", CredentialId: "cred-old", EnrolledAt: timestamppb.Now()}
			},
			callerID: "alice",
			wantErr:  "already used",
		},
	}

	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := dtestutil.NewTestDatabroker(t)
			enrollID := uuid.NewString()
			require.NoError(t, device.PutEnrollment(t.Context(), db, tc.enrollment(enrollID)))

			state := &State{Client: db, SharedKey: sharedKey}
			_, err := getOrCreateDeviceEnrollment(t.Context(), newRequest(t, enrollID), state, "any", "cred-new", &user.User{Id: tc.callerID})
			require.Error(t, err)
			var httpErr *httputil.HTTPError
			require.ErrorAs(t, err, &httpErr)
			assert.Equal(t, http.StatusForbidden, httpErr.Status)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}

	t.Run("owner's unused enrollment link succeeds", func(t *testing.T) {
		t.Parallel()
		db := dtestutil.NewTestDatabroker(t)
		enrollID := uuid.NewString()
		require.NoError(t, device.PutEnrollment(t.Context(), db, &device.Enrollment{
			Id:     enrollID,
			TypeId: "any",
			UserId: "alice",
		}))

		state := &State{Client: db, SharedKey: sharedKey}
		got, err := getOrCreateDeviceEnrollment(t.Context(), newRequest(t, enrollID), state, "any", "cred-ok", &user.User{Id: "alice"})
		require.NoError(t, err)
		assert.Equal(t, enrollID, got.GetId())
		assert.Equal(t, "cred-ok", got.GetCredentialId())
		assert.True(t, got.GetEnrolledAt().IsValid())
	})
}
