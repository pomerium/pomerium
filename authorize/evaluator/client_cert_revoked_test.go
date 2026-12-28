package evaluator

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/storage"
)

func TestEvaluator_PerPolicyCAClientCertRevoked(t *testing.T) {
	t.Parallel()

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	perPolicyCA := &config.Policy{
		To:                    singleToURL("https://mtls-policy.example.com"),
		TLSDownstreamClientCA: base64.StdEncoding.EncodeToString([]byte(testCA)),
	}
	e, err := New(ctx, store.New(), nil,
		WithPolicies([]*config.Policy{perPolicyCA}),
		WithClientCRL([]byte(testCRL)),
		WithAddDefaultClientCertificateRule(true),
	)
	require.NoError(t, err)

	res, err := e.Evaluate(ctx, &Request{
		Policy: perPolicyCA,
		HTTP: RequestHTTP{
			Method: http.MethodGet,
			URL:    "https://from.example.com",
			ClientCertificate: ClientCertificateInfo{
				Presented: true,
				Leaf:      testRevokedCert,
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, NewRuleResult(true, criteria.ReasonInvalidClientCertificate), res.Deny)
}
