// Package store contains a datastore for authorization policy evaluation.
package store

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/nullable"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/storage"
)

// A Store stores data for policy evaluation.
type Store struct {
	googleCloudServerlessAuthenticationServiceAccount atomic.Pointer[string]
	jwtClaimHeaders                                   atomic.Pointer[map[string]string]
	jwtGroupsFilter                                   atomic.Pointer[config.JWTGroupsFilter]
	defaultJWTIssuerFormat                            atomic.Pointer[nullable.Value[configpb.IssuerFormat]]
	signingKey                                        atomic.Pointer[jose.JSONWebKey]
	jwtAssertionKeys                                  atomic.Pointer[jose.JSONWebKeySet]
	mcpAccessTokenProvider                            atomic.Pointer[MCPAccessTokenProvider]
}

type MCPAccessTokenProvider interface {
	// GetCrossHostAccessToken returns an access token for the given session ID and expiration time,
	// that may be used by the MCP client to interact with the MCP servers fronted by Pomerium.
	GetCrossHostAccessToken(sessionID string, expiresAt time.Time) (string, error)
}

// New creates a new Store.
func New() *Store {
	return new(Store)
}

func (s *Store) GetGoogleCloudServerlessAuthenticationServiceAccount() string {
	v := s.googleCloudServerlessAuthenticationServiceAccount.Load()
	if v == nil {
		return ""
	}
	return *v
}

func (s *Store) GetJWTClaimHeaders() map[string]string {
	m := s.jwtClaimHeaders.Load()
	if m == nil {
		return nil
	}
	return *m
}

func (s *Store) GetJWTGroupsFilter() config.JWTGroupsFilter {
	if f := s.jwtGroupsFilter.Load(); f != nil {
		return *f
	}
	return config.JWTGroupsFilter{}
}

func (s *Store) GetDefaultJWTIssuerFormat() configpb.IssuerFormat {
	if f := s.defaultJWTIssuerFormat.Load(); f != nil && f.IsSet {
		return f.Value
	}
	return configpb.IssuerFormat_IssuerHostOnly
}

func (s *Store) GetSigningKey() *jose.JSONWebKey {
	return s.signingKey.Load()
}

// GetJWTAssertionKeys returns the public keys JWT assertions issued by
// Pomerium are signed with.
func (s *Store) GetJWTAssertionKeys() jose.JSONWebKeySet {
	if keys := s.jwtAssertionKeys.Load(); keys != nil {
		return *keys
	}
	return jose.JSONWebKeySet{}
}

func (s *Store) GetMCPAccessTokenProvider() MCPAccessTokenProvider {
	p := s.mcpAccessTokenProvider.Load()
	if p == nil {
		return nil
	}
	return *p
}

// UpdateGoogleCloudServerlessAuthenticationServiceAccount updates the google cloud serverless authentication
// service account in the store.
func (s *Store) UpdateGoogleCloudServerlessAuthenticationServiceAccount(serviceAccount string) {
	s.googleCloudServerlessAuthenticationServiceAccount.Store(&serviceAccount)
}

// UpdateJWTClaimHeaders updates the jwt claim headers in the store.
func (s *Store) UpdateJWTClaimHeaders(jwtClaimHeaders map[string]string) {
	s.jwtClaimHeaders.Store(&jwtClaimHeaders)
}

// UpdateJWTGroupsFilter updates the JWT groups filter in the store.
func (s *Store) UpdateJWTGroupsFilter(groups config.JWTGroupsFilter) {
	s.jwtGroupsFilter.Store(&groups)
}

// UpdateDefaultJWTIssuerFormat updates the JWT groups filter in the store.
func (s *Store) UpdateDefaultJWTIssuerFormat(format nullable.Value[configpb.IssuerFormat]) {
	s.defaultJWTIssuerFormat.Store(&format)
}

// UpdateSigningKey updates the signing key in the store.
func (s *Store) UpdateSigningKey(signingKey *jose.JSONWebKey) {
	s.signingKey.Store(signingKey)
}

// UpdateJWTAssertionKeys updates the public keys JWT assertions issued by
// Pomerium are signed with.
func (s *Store) UpdateJWTAssertionKeys(keys jose.JSONWebKeySet) {
	s.jwtAssertionKeys.Store(&keys)
}

func (s *Store) UpdateMCPAccessTokenProvider(mcpAccessTokenProvider MCPAccessTokenProvider) {
	if mcpAccessTokenProvider != nil {
		s.mcpAccessTokenProvider.Store(&mcpAccessTokenProvider)
	}
}

// UsableRecord returns a record that has not expired at the time, or nil if there
// is none for any reason.
func (s *Store) UsableRecord(ctx context.Context, lookup engine.Lookup, recordType, recordIDOrIndex string, now time.Time) proto.Message {
	msg, err := lookup(ctx, recordType, recordIDOrIndex)
	if err != nil && !errors.Is(err, engine.ErrNotFound) {
		log.Ctx(ctx).Error().Err(err).Msg("authorize/store: error retrieving record")
	}
	if engine.Expired(msg, now) {
		return nil
	}
	return msg
}

// LookupDataBrokerRecord returns a record, or an error that says why there is
// none. The record may have expired.
func (s *Store) LookupDataBrokerRecord(ctx context.Context, recordType, recordIDOrIndex string) (proto.Message, error) {
	req := &databroker.QueryRequest{
		Type:  recordType,
		Limit: 1,
	}
	req.SetFilterByIDOrIndex(recordIDOrIndex)

	res, err := storage.GetQuerier(ctx).Query(ctx, req, grpc.WaitForReady(true))
	if err != nil {
		return nil, err
	}

	if len(res.GetRecords()) == 0 {
		return nil, engine.ErrNotFound
	}

	return res.GetRecords()[0].GetData().UnmarshalNew()
}
