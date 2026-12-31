package criteria_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
)

func TestDomains(t *testing.T) {
	t.Parallel()

	t.Run("no session", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`, []*databroker.Record{}, Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{false, A{criteria.ReasonUserUnauthenticated}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("by domain", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
			[]*databroker.Record{
				makeRecord(&session.Session{
					Id:     "SESSION_ID",
					UserId: "USER_ID",
				}),
				makeRecord(&user.User{
					Id:    "USER_ID",
					Email: "test@example.com",
				}),
			},
			Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{true, A{criteria.ReasonDomainOK}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("quoted literal good", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
			[]*databroker.Record{
				makeRecord(&session.Session{
					Id:     "SESSION_ID",
					UserId: "USER_ID",
				}),
				makeRecord(&user.User{
					Id:    "USER_ID",
					Email: `"test@test"@example.com`,
				}),
			},
			Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{true, A{criteria.ReasonDomainOK}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("quoted literal bad", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
			[]*databroker.Record{
				makeRecord(&session.Session{
					Id:     "SESSION_ID",
					UserId: "USER_ID",
				}),
				makeRecord(&user.User{
					Id:    "USER_ID",
					Email: `"test@example.com"@example.test`,
				}),
			},
			Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{false, A{criteria.ReasonDomainUnauthorized}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("by impersonate email", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
			[]*databroker.Record{
				makeRecord(&session.Session{
					Id:     "SESSION_ID",
					UserId: "USER_ID",
				}),
				makeRecord(&user.User{
					Id:    "USER_ID",
					Email: "test1@example.com",
				}),
			},
			Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{true, A{criteria.ReasonDomainOK}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("by directory user", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
			[]*databroker.Record{
				makeRecord(&session.Session{
					Id:     "SESSION_ID",
					UserId: "USER_ID",
				}),
				makeStructRecord(directory.UserRecordType, "USER_ID", map[string]any{
					"email": "user@example.com",
				}),
			},
			Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{true, A{criteria.ReasonDomainOK}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("verified by session claim", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
			[]*databroker.Record{
				makeRecord(&session.Session{
					Id:     "SESSION_ID",
					UserId: "USER_ID",
					Claims: map[string]*structpb.ListValue{
						"email_verified": {
							Values: []*structpb.Value{structpb.NewBoolValue(true)},
						},
					},
				}),
				makeRecord(&user.User{
					Id:    "USER_ID",
					Email: "test@example.com",
				}),
			},
			Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{true, A{criteria.ReasonDomainOK}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("verified by user claim", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
			[]*databroker.Record{
				makeRecord(&session.Session{
					Id:     "SESSION_ID",
					UserId: "USER_ID",
				}),
				makeRecord(&user.User{
					Id:    "USER_ID",
					Email: "test@example.com",
					Claims: map[string]*structpb.ListValue{
						"email_verified": {
							Values: []*structpb.Value{structpb.NewBoolValue(true)},
						},
					},
				}),
			},
			Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{true, A{criteria.ReasonDomainOK}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("unverified", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
			[]*databroker.Record{
				makeRecord(&session.Session{
					Id:     "SESSION_ID",
					UserId: "USER_ID",
				}),
				makeRecord(&user.User{
					Id:    "USER_ID",
					Email: "test@example.com",
					Claims: map[string]*structpb.ListValue{
						"email_verified": {
							Values: []*structpb.Value{structpb.NewBoolValue(false)},
						},
					},
				}),
			},
			Input{Session: InputSession{ID: "SESSION_ID"}})
		require.NoError(t, err)
		require.Equal(t, A{false, A{criteria.ReasonDomainUnauthorized}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("string email_verified", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			value  string
			expect A
		}{
			{"true", "true", A{true, A{criteria.ReasonDomainOK}, M{}}},
			{"false", "false", A{false, A{criteria.ReasonDomainUnauthorized}, M{}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				claims := map[string]*structpb.ListValue{
					"email_verified": {
						Values: []*structpb.Value{structpb.NewStringValue(tc.value)},
					},
				}
				res, err := evaluate(t, `
allow:
  and:
    - domain:
        is: example.com
`,
					[]*databroker.Record{
						makeRecord(&session.Session{
							Id:     "SESSION_ID",
							UserId: "USER_ID",
							Claims: claims,
						}),
						makeRecord(&user.User{
							Id:     "USER_ID",
							Email:  "test@example.com",
							Claims: claims,
						}),
					},
					Input{Session: InputSession{ID: "SESSION_ID"}})
				require.NoError(t, err)
				require.Equal(t, tc.expect, res["allow"])
				require.Equal(t, A{false, A{}}, res["deny"])
			})
		}
	})
}
