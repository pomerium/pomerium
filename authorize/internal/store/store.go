// Package store contains a datastore for authorization policy evaluation.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	opastorage "github.com/open-policy-agent/opa/storage"
	"github.com/open-policy-agent/opa/storage/inmem"
	"github.com/open-policy-agent/opa/types"
	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/nullable"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

// A Store stores data for the OPA rego policy evaluation.
type Store struct {
	opastorage.Store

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
	return &Store{
		Store: inmem.New(),
	}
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
	s.write("/google_cloud_serverless_authentication_service_account", serviceAccount)
	s.googleCloudServerlessAuthenticationServiceAccount.Store(&serviceAccount)
}

// UpdateJWTClaimHeaders updates the jwt claim headers in the store.
func (s *Store) UpdateJWTClaimHeaders(jwtClaimHeaders map[string]string) {
	s.write("/jwt_claim_headers", jwtClaimHeaders)
	s.jwtClaimHeaders.Store(&jwtClaimHeaders)
}

// UpdateJWTGroupsFilter updates the JWT groups filter in the store.
func (s *Store) UpdateJWTGroupsFilter(groups config.JWTGroupsFilter) {
	// This isn't used by the Rego code, so we don't need to write it to the opastorage.Store instance.
	s.jwtGroupsFilter.Store(&groups)
}

// UpdateDefaultJWTIssuerFormat updates the JWT groups filter in the store.
func (s *Store) UpdateDefaultJWTIssuerFormat(format nullable.Value[configpb.IssuerFormat]) {
	// This isn't used by the Rego code, so we don't need to write it to the opastorage.Store instance.
	s.defaultJWTIssuerFormat.Store(&format)
}

// UpdateRoutePolicies updates the route policies in the store.
func (s *Store) UpdateRoutePolicies(routePolicies []*config.Policy) {
	s.write("/route_policies", routePolicies)
}

// UpdateSigningKey updates the signing key stored in the database. Signing operations
// in rego use JWKs, so we take in that format.
func (s *Store) UpdateSigningKey(signingKey *jose.JSONWebKey) {
	s.write("/signing_key", signingKey)
	s.signingKey.Store(signingKey)
}

// UpdateJWTAssertionKeys updates the public keys JWT assertions issued by
// Pomerium are signed with.
func (s *Store) UpdateJWTAssertionKeys(keys jose.JSONWebKeySet) {
	s.jwtAssertionKeys.Store(&keys)
}

func (s *Store) UpdateMCPAccessTokenProvider(mcpAccessTokenProvider MCPAccessTokenProvider) {
	// This isn't used by the Rego code, so we don't need to write it to the opastorage.Store instance.
	if mcpAccessTokenProvider != nil {
		s.mcpAccessTokenProvider.Store(&mcpAccessTokenProvider)
	}
}

func (s *Store) write(rawPath string, value any) {
	ctx := context.TODO()
	err := opastorage.Txn(ctx, s.Store, opastorage.WriteParams, func(txn opastorage.Transaction) error {
		return s.writeTxn(txn, rawPath, value)
	})
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("opa-store: error writing data")
		return
	}
}

func (s *Store) writeTxn(txn opastorage.Transaction, rawPath string, value any) error {
	p, ok := opastorage.ParsePath(rawPath)
	if !ok {
		return fmt.Errorf("invalid path")
	}

	if len(p) > 1 {
		err := opastorage.MakeDir(context.Background(), s, txn, p[:len(p)-1])
		if err != nil {
			return err
		}
	}

	var op opastorage.PatchOp = opastorage.ReplaceOp
	_, err := s.Read(context.Background(), txn, p)
	if opastorage.IsNotFound(err) {
		op = opastorage.AddOp
	} else if err != nil {
		return err
	}

	return s.Write(context.Background(), txn, op, p, value)
}

// GetDataBrokerRecordOption returns a function option that can retrieve databroker data.
func (s *Store) GetDataBrokerRecordOption() func(*rego.Rego) {
	return rego.Function2(&rego.Function{
		Name: "get_databroker_record",
		Decl: types.NewFunction(
			types.Args(types.S, types.S),
			types.NewObject(nil, types.NewDynamicProperty(types.S, types.S)),
		),
	}, func(bctx rego.BuiltinContext, op1 *ast.Term, op2 *ast.Term) (*ast.Term, error) {
		ctx, span := trace.Continue(bctx.Context, "rego.get_databroker_record")
		defer span.End()

		recordType, ok := op1.Value.(ast.String)
		if !ok {
			return nil, fmt.Errorf("invalid record type: %T", op1)
		}
		span.SetAttributes(attribute.String("record_type", recordType.String()))

		recordIDOrIndex, ok := op2.Value.(ast.String)
		if !ok {
			return nil, fmt.Errorf("invalid record id: %T", op2)
		}
		span.SetAttributes(attribute.String("record_id", recordIDOrIndex.String()))

		msg := s.GetDataBrokerRecord(ctx, string(recordType), string(recordIDOrIndex))
		if msg == nil {
			return ast.NullTerm(), nil
		}

		obj := toMap(msg)

		regoValue, err := ast.InterfaceToValue(obj)
		if err != nil {
			log.Ctx(ctx).Error().Err(err).Msg("authorize/store: error converting object to rego")
			return ast.NullTerm(), nil
		}

		return ast.NewTerm(regoValue), nil
	})
}

// GetDataBrokerRecord returns a record, or nil if there is no usable record for
// any reason.
func (s *Store) GetDataBrokerRecord(ctx context.Context, recordType, recordIDOrIndex string) proto.Message {
	return s.UsableRecord(ctx, s.LookupDataBrokerRecord, recordType, recordIDOrIndex, time.Now())
}

// UsableRecord is GetDataBrokerRecord with another way to look up the record and
// the time at which it must not have expired.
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

func toMap(msg proto.Message) map[string]any {
	bs, _ := json.Marshal(msg)
	var obj map[string]any
	_ = json.Unmarshal(bs, &obj)
	return obj
}
