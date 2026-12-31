package criteria_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
)

func TestInvalidClientCertificate(t *testing.T) {
	t.Parallel()

	cases := []struct {
		label    string
		input    Input
		expected A
	}{
		{
			"not presented",
			Input{},
			A{true, A{criteria.ReasonClientCertificateRequired}, M{}},
		},
		{
			"invalid",
			Input{
				HTTP: InputHTTP{
					ClientCertificate: ClientCertificateInfo{Presented: true},
				},
			},
			A{true, A{criteria.ReasonInvalidClientCertificate}, M{}},
		},
		{
			"valid",
			Input{
				HTTP: InputHTTP{
					ClientCertificate: ClientCertificateInfo{Presented: true},
				},
				IsValidClientCertificate: true,
			},
			A{false, A{criteria.ReasonValidClientCertificate}, M{}},
		},
	}

	const policy = `
deny:
  or:
    - invalid_client_certificate: true`

	for i := range cases {
		c := cases[i]
		t.Run(c.label, func(t *testing.T) {
			t.Parallel()

			res, err := evaluate(t, policy, []*databroker.Record{}, c.input)
			require.NoError(t, err)
			assert.Equal(t, A{false, A{}}, res["allow"])
			assert.Equal(t, c.expected, res["deny"])
		})
	}
}
