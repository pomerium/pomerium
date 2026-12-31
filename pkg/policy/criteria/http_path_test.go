package criteria_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
)

func TestHTTPPath(t *testing.T) {
	t.Parallel()

	t.Run("ok", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - http_path:
        is: /test
`, []*databroker.Record{}, Input{HTTP: InputHTTP{Path: "/test"}})
		require.NoError(t, err)
		require.Equal(t, A{true, A{criteria.ReasonHTTPPathOK}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("unauthorized", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - http_path:
        is: /test
`, []*databroker.Record{}, Input{HTTP: InputHTTP{Path: "/not-test"}})
		require.NoError(t, err)
		require.Equal(t, A{false, A{criteria.ReasonHTTPPathUnauthorized}, M{}}, res["allow"])
		require.Equal(t, A{false, A{}}, res["deny"])
	})
}
