package criteria_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/policy/criteria"
)

func TestAccept(t *testing.T) {
	t.Parallel()

	res, err := evaluate(t, `
allow:
  and:
    - accept: 1
`, nil, Input{})
	require.NoError(t, err)
	require.Equal(t, A{true, A{criteria.ReasonAccept}, M{}}, res["allow"])
	require.Equal(t, A{false, A{}}, res["deny"])
}
