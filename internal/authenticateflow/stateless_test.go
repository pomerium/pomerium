package authenticateflow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/encoding/jws"
	"github.com/pomerium/pomerium/internal/httputil"
	mstore "github.com/pomerium/pomerium/internal/sessions/mock"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	dtestutil "github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	identitypb "github.com/pomerium/pomerium/pkg/grpc/identity"
	"github.com/pomerium/pomerium/pkg/hpke"
)

type staticKeyFetcher struct{ key *hpke.PublicKey }

func (f staticKeyFetcher) FetchPublicKey(context.Context) (*hpke.PublicKey, error) {
	return f.key, nil
}

func TestStatelessCallbackRejectsWrongSenderKey(t *testing.T) {
	t.Parallel()

	proxyKey := hpke.DerivePrivateKey(cryptutil.NewKey())
	expectedAuthKey := hpke.DerivePrivateKey(cryptutil.NewKey())
	rogueAuthKey := hpke.DerivePrivateKey(cryptutil.NewKey())

	encoder, err := jws.NewHS256Signer(cryptutil.NewKey())
	require.NoError(t, err)
	flow := &Stateless{
		sharedEncoder:          encoder,
		sessionStore:           &mstore.Store{},
		hpkePrivateKey:         proxyKey,
		authenticateKeyFetcher: staticKeyFetcher{key: expectedAuthKey.PublicKey()},
		options:                config.NewDefaultOptions(),
		dataBrokerClient:       dtestutil.NewTestDatabroker(t),
	}

	// Seal an otherwise valid callback payload with a different sender key so
	// removing the sender-key check succeeds instead of failing downstream.
	claims, err := structpb.NewStruct(map[string]any{"sub": "user-1"})
	require.NoError(t, err)
	params := url.Values{urlutil.QueryRedirectURI: {"https://app.example.com/"}}
	profile := &identitypb.Profile{ProviderId: "idp-1", Claims: claims}
	cbURL, err := urlutil.CallbackURL(rogueAuthKey, proxyKey.PublicKey(), params, profile, hpke.EncryptURLValuesV2)
	require.NoError(t, err)

	err = flow.Callback(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, cbURL, nil))
	var httpErr *httputil.HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusBadRequest, httpErr.Status)
}
