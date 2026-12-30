package hpke

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxBodySize = 1024 * 1024 * 4

	jwkType  = "OKP"
	jwkID    = "pomerium/hpke"
	jwkCurve = "X25519"
)

// JWK is the JSON Web Key representation of an HPKE key.
// Defined in RFC8037.
type JWK struct {
	Type  string `json:"kty"`
	ID    string `json:"kid"`
	Curve string `json:"crv"`
	X     string `json:"x"`
	D     string `json:"d,omitempty"`
}

// FetchPublicKey fetches the HPKE public key from the hpke-public-key endpoint.
func FetchPublicKey(ctx context.Context, client *http.Client, endpoint string) (*PublicKey, error) {
	key, _, _, err := fetchPublicKey(ctx, client, endpoint)
	return key, err
}

func fetchPublicKey(ctx context.Context, client *http.Client, endpoint string) (*PublicKey, time.Duration, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, false, fmt.Errorf("hpke: error building hpke-public-key http request: %w", err)
	}

	res, err := client.Do(req)
	if err != nil {
		return nil, 0, false, fmt.Errorf("hpke: error requesting hpke-public-key endpoint: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode/100 != 2 {
		return nil, 0, false, fmt.Errorf("hpke: error requesting hpke-public-key endpoint, invalid status code: %d", res.StatusCode)
	}

	bs, err := io.ReadAll(io.LimitReader(res.Body, defaultMaxBodySize))
	if err != nil {
		return nil, 0, false, fmt.Errorf("hpke: error reading hpke-public-key endpoint: %w", err)
	}

	key, err := PublicKeyFromBytes(bs)
	if err != nil {
		return nil, 0, false, err
	}

	ttl, cacheable := parseCacheControlMaxAge(res.Header.Get("Cache-Control"))
	return key, ttl, cacheable, nil
}

// A KeyFetcher fetches public keys.
type KeyFetcher interface {
	FetchPublicKey(ctx context.Context) (*PublicKey, error)
}

type fetcher struct {
	client   *http.Client
	endpoint string

	mu        sync.Mutex
	cachedKey *PublicKey
	expiresAt time.Time
}

func (f *fetcher) FetchPublicKey(ctx context.Context) (*PublicKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.cachedKey != nil && time.Now().Before(f.expiresAt) {
		return f.cachedKey, nil
	}

	key, ttl, cacheable, err := fetchPublicKey(ctx, f.client, f.endpoint)
	if err != nil {
		return nil, err
	}

	if cacheable {
		f.cachedKey = key
		f.expiresAt = time.Now().Add(ttl)
	} else {
		f.cachedKey = nil
		f.expiresAt = time.Time{}
	}
	return key, nil
}

// NewKeyFetcher returns a KeyFetcher that caches the fetched public key in
// memory according to the response Cache-Control max-age directive.
func NewKeyFetcher(endpoint string, transport http.RoundTripper) KeyFetcher {
	return &fetcher{
		client:   &http.Client{Transport: transport},
		endpoint: endpoint,
	}
}

func parseCacheControlMaxAge(header string) (time.Duration, bool) {
	var maxAge time.Duration
	var hasMaxAge bool
	for part := range strings.SplitSeq(header, ",") {
		directive := strings.ToLower(strings.TrimSpace(part))
		if directive == "no-store" || directive == "no-cache" {
			return 0, false
		}
		if val, ok := strings.CutPrefix(directive, "max-age="); ok {
			secs, err := strconv.Atoi(strings.Trim(val, `"`))
			if err != nil || secs < 0 {
				return 0, false
			}
			maxAge = time.Duration(secs) * time.Second
			hasMaxAge = true
		}
	}
	return maxAge, hasMaxAge
}
