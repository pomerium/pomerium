package mcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/log"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

// ErrAlreadyConsumed indicates a one-time authorization code or refresh token
// was already consumed or rotated by another concurrent request.
var ErrAlreadyConsumed = errors.New("record already consumed")

// HandlerStorage defines the storage operations used by Handler.
// This interface exists primarily for testing - the concrete Storage type
// implements it, and tests can provide mock implementations to simulate failures.
type HandlerStorage interface {
	RegisterClient(ctx context.Context, req *rfc7591v1.ClientRegistration) (string, error)
	GetClient(ctx context.Context, id string) (*rfc7591v1.ClientRegistration, error)
	CreateAuthorizationRequest(ctx context.Context, req *oauth21proto.AuthorizationRequest) (string, error)
	GetAuthorizationRequest(ctx context.Context, id string) (*oauth21proto.AuthorizationRequest, error)
	GetAuthorizationRequestVersioned(ctx context.Context, id string) (*oauth21proto.AuthorizationRequest, string, error)
	DeleteAuthorizationRequest(ctx context.Context, id string) error
	DeleteAuthorizationRequestIfMatch(ctx context.Context, id, version string) error
	GetSession(ctx context.Context, id string) (*session.Session, uint64, error)
	PutSession(ctx context.Context, s *session.Session) (uint64, error)
	PutMCPRefreshToken(ctx context.Context, token *oauth21proto.MCPRefreshToken) error
	PutMCPRefreshTokenIfMatch(ctx context.Context, token *oauth21proto.MCPRefreshToken, version string) error
	GetMCPRefreshToken(ctx context.Context, id string) (*oauth21proto.MCPRefreshToken, error)
	GetMCPRefreshTokenVersioned(ctx context.Context, id string) (*oauth21proto.MCPRefreshToken, string, error)
	DeleteMCPRefreshToken(ctx context.Context, id string) error
	PutUpstreamMCPToken(ctx context.Context, token *oauth21proto.UpstreamMCPToken) error
	GetUpstreamMCPToken(ctx context.Context, userID, routeID, upstreamServer string) (*oauth21proto.UpstreamMCPToken, error)
	DeleteUpstreamMCPToken(ctx context.Context, userID, routeID, upstreamServer string) error
	PutPendingUpstreamAuth(ctx context.Context, pending *oauth21proto.PendingUpstreamAuth) error
	GetPendingUpstreamAuth(ctx context.Context, userID, host string) (*oauth21proto.PendingUpstreamAuth, error)
	DeletePendingUpstreamAuth(ctx context.Context, userID, host string) error
	GetPendingUpstreamAuthByState(ctx context.Context, stateID string) (*oauth21proto.PendingUpstreamAuth, error)
	GetUpstreamOAuthClient(ctx context.Context, issuer, downstreamHost string) (*oauth21proto.UpstreamOAuthClient, error)
	PutUpstreamOAuthClient(ctx context.Context, client *oauth21proto.UpstreamOAuthClient) error
	HasMCPClientConsent(ctx context.Context, userID, routeID, clientID string) (bool, error)
	PutMCPClientConsent(ctx context.Context, userID, routeID, clientID string) error
}

// Storage implements HandlerStorage using a databroker client.
type Storage struct {
	clientGetter databroker.ClientGetter
}

// NewStorage creates a new Storage instance.
func NewStorage(client databroker.ClientGetter) *Storage {
	return &Storage{clientGetter: client}
}

func (storage *Storage) client() databroker.DataBrokerServiceClient {
	return storage.clientGetter.GetDataBrokerServiceClient()
}

func (storage *Storage) RegisterClient(
	ctx context.Context,
	req *rfc7591v1.ClientRegistration,
) (string, error) {
	data := protoutil.NewAny(req)
	id := uuid.NewString()
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:   id,
			Data: data,
			Type: data.TypeUrl,
		}},
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (storage *Storage) GetClient(
	ctx context.Context,
	id string,
) (*rfc7591v1.ClientRegistration, error) {
	v := new(rfc7591v1.ClientRegistration)
	rec, err := storage.client().Get(ctx, &databroker.GetRequest{
		Type: protoutil.GetTypeURL(v),
		Id:   id,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get client by ID: %w", err)
	}

	err = anypb.UnmarshalTo(rec.Record.Data, v, proto.UnmarshalOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal client registration request: %w", err)
	}

	return v, nil
}

func (storage *Storage) CreateAuthorizationRequest(
	ctx context.Context,
	req *oauth21proto.AuthorizationRequest,
) (string, error) {
	data := protoutil.NewAny(req)
	id := uuid.NewString()
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:   id,
			Data: data,
			Type: data.TypeUrl,
		}},
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (storage *Storage) GetAuthorizationRequest(
	ctx context.Context,
	id string,
) (*oauth21proto.AuthorizationRequest, error) {
	v, _, err := storage.GetAuthorizationRequestVersioned(ctx, id)
	return v, err
}

func (storage *Storage) GetAuthorizationRequestVersioned(
	ctx context.Context,
	id string,
) (*oauth21proto.AuthorizationRequest, string, error) {
	v := new(oauth21proto.AuthorizationRequest)
	rec, err := storage.client().Get(ctx, &databroker.GetRequest{
		Type: protoutil.GetTypeURL(v),
		Id:   id,
	})
	if err != nil {
		return nil, "", fmt.Errorf("failed to get authorization request by ID: %w", err)
	}

	err = anypb.UnmarshalTo(rec.Record.Data, v, proto.UnmarshalOptions{})
	if err != nil {
		return nil, "", fmt.Errorf("failed to unmarshal authorization request: %w", err)
	}

	return v, strconv.FormatUint(rec.GetRecord().GetVersion(), 10), nil
}

func (storage *Storage) DeleteAuthorizationRequestIfMatch(
	ctx context.Context,
	id, version string,
) error {
	v, err := strconv.ParseUint(version, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid authorization request version %q: %w", version, err)
	}
	data := protoutil.NewAny(&oauth21proto.AuthorizationRequest{})
	_, err = databroker.PutIfMatchVersion(ctx, storage.client(), &databroker.Record{
		Id:        id,
		Data:      data,
		Type:      data.TypeUrl,
		Version:   v,
		DeletedAt: timestamppb.Now(),
	})
	if databroker.IsRecordVersionMismatch(err) {
		return ErrAlreadyConsumed
	}
	if err != nil {
		return fmt.Errorf("failed to delete authorization request by ID: %w", err)
	}
	return nil
}

func (storage *Storage) DeleteAuthorizationRequest(
	ctx context.Context,
	id string,
) error {
	data := protoutil.NewAny(&oauth21proto.AuthorizationRequest{})
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:        id,
			Data:      data,
			Type:      data.TypeUrl,
			DeletedAt: timestamppb.Now(),
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to delete authorization request by ID: %w", err)
	}
	return nil
}

func (storage *Storage) GetSession(ctx context.Context, id string) (*session.Session, uint64, error) {
	v := new(session.Session)
	rec, err := storage.client().Get(ctx, &databroker.GetRequest{
		Type: protoutil.GetTypeURL(v),
		Id:   id,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get session by ID: %w", err)
	}

	err = anypb.UnmarshalTo(rec.Record.Data, v, proto.UnmarshalOptions{})
	if err != nil {
		return nil, 0, fmt.Errorf("failed to unmarshal session: %w", err)
	}

	return v, rec.GetRecord().GetVersion(), nil
}

// PutMCPRefreshToken stores an MCP refresh token record.
func (storage *Storage) PutMCPRefreshToken(
	ctx context.Context,
	token *oauth21proto.MCPRefreshToken,
) error {
	data := protoutil.NewAny(token)
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:   token.Id,
			Data: data,
			Type: data.TypeUrl,
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to store MCP refresh token: %w", err)
	}
	event := log.Ctx(ctx).Info().
		Str("record-type", data.TypeUrl).
		Str("record-id", token.Id).
		Str("client-id", token.ClientId).
		Str("user-id", token.UserId).
		Bool("revoked", token.Revoked).
		Bool("has-upstream-refresh-token", token.UpstreamRefreshToken != "")
	if token.IssuedAt != nil {
		event.Time("issued-at", token.IssuedAt.AsTime())
	}
	if token.ExpiresAt != nil {
		event.Time("expires-at", token.ExpiresAt.AsTime())
	}
	event.Msg("stored mcp refresh token")
	return nil
}

// GetMCPRefreshToken retrieves an MCP refresh token record by ID.
func (storage *Storage) GetMCPRefreshToken(
	ctx context.Context,
	id string,
) (*oauth21proto.MCPRefreshToken, error) {
	v, _, err := storage.GetMCPRefreshTokenVersioned(ctx, id)
	return v, err
}

func (storage *Storage) GetMCPRefreshTokenVersioned(
	ctx context.Context,
	id string,
) (*oauth21proto.MCPRefreshToken, string, error) {
	v := new(oauth21proto.MCPRefreshToken)
	rec, err := storage.client().Get(ctx, &databroker.GetRequest{
		Type: protoutil.GetTypeURL(v),
		Id:   id,
	})
	if err != nil {
		return nil, "", fmt.Errorf("failed to get MCP refresh token by ID: %w", err)
	}

	err = anypb.UnmarshalTo(rec.Record.Data, v, proto.UnmarshalOptions{})
	if err != nil {
		return nil, "", fmt.Errorf("failed to unmarshal MCP refresh token: %w", err)
	}

	return v, strconv.FormatUint(rec.GetRecord().GetVersion(), 10), nil
}

func (storage *Storage) PutMCPRefreshTokenIfMatch(
	ctx context.Context,
	token *oauth21proto.MCPRefreshToken,
	version string,
) error {
	v, err := strconv.ParseUint(version, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid refresh token version %q: %w", version, err)
	}
	data := protoutil.NewAny(token)
	_, err = databroker.PutIfMatchVersion(ctx, storage.client(), &databroker.Record{
		Id:      token.Id,
		Data:    data,
		Type:    data.TypeUrl,
		Version: v,
	})
	if databroker.IsRecordVersionMismatch(err) {
		return ErrAlreadyConsumed
	}
	if err != nil {
		return fmt.Errorf("failed to store MCP refresh token: %w", err)
	}
	return nil
}

// DeleteMCPRefreshToken removes an MCP refresh token record.
func (storage *Storage) DeleteMCPRefreshToken(
	ctx context.Context,
	id string,
) error {
	data := protoutil.NewAny(&oauth21proto.MCPRefreshToken{})
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:        id,
			Data:      data,
			Type:      data.TypeUrl,
			DeletedAt: timestamppb.Now(),
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to delete MCP refresh token: %w", err)
	}
	log.Ctx(ctx).Info().
		Str("record-id", id).
		Msg("deleted mcp refresh token")
	return nil
}

// upstreamMCPTokenID builds the composite key for an UpstreamMCPToken record.
// All three fields must be non-empty.
func upstreamMCPTokenID(userID, routeID, upstreamServer string) (string, error) {
	if userID == "" || routeID == "" || upstreamServer == "" {
		return "", fmt.Errorf("upstream MCP token requires non-empty user_id, route_id, and upstream_server")
	}
	return databroker.CompositeRecordID(map[string]any{"user_id": userID, "route_id": routeID, "upstream_server": upstreamServer}), nil
}

// PutUpstreamMCPToken stores or updates an upstream MCP token record.
// The record ID is derived from the token's UserId, RouteId, and UpstreamServer fields.
func (storage *Storage) PutUpstreamMCPToken(
	ctx context.Context,
	token *oauth21proto.UpstreamMCPToken,
) error {
	id, err := upstreamMCPTokenID(token.UserId, token.RouteId, token.UpstreamServer)
	if err != nil {
		return err
	}
	data := protoutil.NewAny(token)
	_, err = storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:   id,
			Data: data,
			Type: data.TypeUrl,
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to store upstream MCP token: %w", err)
	}
	log.Ctx(ctx).Info().
		Str("record-type", data.TypeUrl).
		Str("record-id", id).
		Str("user-id", token.UserId).
		Str("route-id", token.RouteId).
		Str("upstream-server", token.UpstreamServer).
		Msg("stored upstream mcp token")
	return nil
}

// GetUpstreamMCPToken retrieves an upstream MCP token by composite key.
func (storage *Storage) GetUpstreamMCPToken(
	ctx context.Context,
	userID, routeID, upstreamServer string,
) (*oauth21proto.UpstreamMCPToken, error) {
	id, err := upstreamMCPTokenID(userID, routeID, upstreamServer)
	if err != nil {
		return nil, err
	}
	v := new(oauth21proto.UpstreamMCPToken)
	rec, err := storage.client().Get(ctx, &databroker.GetRequest{
		Type: protoutil.GetTypeURL(v),
		Id:   id,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get upstream MCP token: %w", err)
	}

	err = anypb.UnmarshalTo(rec.Record.Data, v, proto.UnmarshalOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal upstream MCP token: %w", err)
	}

	return v, nil
}

// DeleteUpstreamMCPToken removes an upstream MCP token record.
func (storage *Storage) DeleteUpstreamMCPToken(
	ctx context.Context,
	userID, routeID, upstreamServer string,
) error {
	id, err := upstreamMCPTokenID(userID, routeID, upstreamServer)
	if err != nil {
		return err
	}
	data := protoutil.NewAny(&oauth21proto.UpstreamMCPToken{})
	_, err = storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:        id,
			Data:      data,
			Type:      data.TypeUrl,
			DeletedAt: timestamppb.Now(),
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to delete upstream MCP token: %w", err)
	}
	log.Ctx(ctx).Info().
		Str("user-id", userID).
		Str("route-id", routeID).
		Str("upstream-server", upstreamServer).
		Msg("deleted upstream mcp token")
	return nil
}

// PutSession stores a session in the databroker.
func (storage *Storage) PutSession(ctx context.Context, s *session.Session) (uint64, error) {
	res, err := session.Put(ctx, storage.client(), s)
	if err != nil {
		return 0, err
	}
	return res.GetRecord().GetVersion(), nil
}

// pendingUpstreamAuthID builds the composite key for a PendingUpstreamAuth record.
func pendingUpstreamAuthID(userID, host string) string {
	return databroker.CompositeRecordID(map[string]any{"user_id": userID, "downstream_host": host})
}

// PutPendingUpstreamAuth stores a pending upstream authorization state.
// The record ID is a composite of user_id + downstream_host, so at most one
// pending auth exists per user+host pair (Put naturally overwrites any previous record).
func (storage *Storage) PutPendingUpstreamAuth(
	ctx context.Context,
	pending *oauth21proto.PendingUpstreamAuth,
) error {
	id := pendingUpstreamAuthID(pending.UserId, pending.DownstreamHost)
	if pending.UserId == "" || pending.DownstreamHost == "" {
		return fmt.Errorf("pending upstream auth requires non-empty user_id and downstream_host")
	}
	data := protoutil.NewAny(pending)
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:   id,
			Data: data,
			Type: data.TypeUrl,
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to store pending upstream auth: %w", err)
	}
	return nil
}

// GetPendingUpstreamAuth retrieves a pending upstream authorization state by user ID and downstream host.
func (storage *Storage) GetPendingUpstreamAuth(
	ctx context.Context,
	userID, host string,
) (*oauth21proto.PendingUpstreamAuth, error) {
	v := new(oauth21proto.PendingUpstreamAuth)
	rec, err := storage.client().Get(ctx, &databroker.GetRequest{
		Type: protoutil.GetTypeURL(v),
		Id:   pendingUpstreamAuthID(userID, host),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get pending upstream auth: %w", err)
	}

	if err := anypb.UnmarshalTo(rec.Record.Data, v, proto.UnmarshalOptions{}); err != nil {
		return nil, fmt.Errorf("failed to unmarshal pending upstream auth: %w", err)
	}

	return v, nil
}

// DeletePendingUpstreamAuth removes a pending upstream authorization state by user ID and downstream host.
func (storage *Storage) DeletePendingUpstreamAuth(
	ctx context.Context,
	userID, host string,
) error {
	data := protoutil.NewAny(&oauth21proto.PendingUpstreamAuth{})
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:        pendingUpstreamAuthID(userID, host),
			Data:      data,
			Type:      data.TypeUrl,
			DeletedAt: timestamppb.Now(),
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to delete pending upstream auth: %w", err)
	}
	return nil
}

// GetPendingUpstreamAuthByState looks up a pending upstream auth by its OAuth state parameter.
// Uses the databroker's native field indexing on state_id via Query.
func (storage *Storage) GetPendingUpstreamAuthByState(
	ctx context.Context,
	stateID string,
) (*oauth21proto.PendingUpstreamAuth, error) {
	v := new(oauth21proto.PendingUpstreamAuth)
	res, err := storage.client().Query(ctx, &databroker.QueryRequest{
		Type:  protoutil.GetTypeURL(v),
		Limit: 1,
		Filter: &structpb.Struct{Fields: map[string]*structpb.Value{
			"state_id": structpb.NewStringValue(stateID),
		}},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to query pending upstream auth by state: %w", err)
	}

	if len(res.GetRecords()) == 0 {
		return nil, fmt.Errorf("no pending upstream auth found for state %s", stateID)
	}

	if err := anypb.UnmarshalTo(res.GetRecords()[0].GetData(), v, proto.UnmarshalOptions{}); err != nil {
		return nil, fmt.Errorf("failed to unmarshal pending upstream auth: %w", err)
	}

	return v, nil
}

// upstreamOAuthClientID builds the composite key for an UpstreamOAuthClient record.
func upstreamOAuthClientID(issuer, downstreamHost string) string {
	return databroker.CompositeRecordID(map[string]any{"type": "dcr", "issuer": issuer, "downstream_host": downstreamHost})
}

// GetUpstreamOAuthClient retrieves a cached DCR client registration by AS issuer and downstream host.
func (storage *Storage) GetUpstreamOAuthClient(
	ctx context.Context,
	issuer, downstreamHost string,
) (*oauth21proto.UpstreamOAuthClient, error) {
	v := new(oauth21proto.UpstreamOAuthClient)
	rec, err := storage.client().Get(ctx, &databroker.GetRequest{
		Type: protoutil.GetTypeURL(v),
		Id:   upstreamOAuthClientID(issuer, downstreamHost),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get upstream OAuth client: %w", err)
	}

	err = anypb.UnmarshalTo(rec.Record.Data, v, proto.UnmarshalOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal upstream OAuth client: %w", err)
	}

	return v, nil
}

// PutUpstreamOAuthClient stores a DCR client registration.
// DCR is per-instance (not per-user): one registration is shared across all users
// for a given AS issuer + downstream host combination.
func (storage *Storage) PutUpstreamOAuthClient(
	ctx context.Context,
	client *oauth21proto.UpstreamOAuthClient,
) error {
	if client.Issuer == "" || client.DownstreamHost == "" {
		return fmt.Errorf("upstream OAuth client requires non-empty issuer and downstream_host")
	}
	id := upstreamOAuthClientID(client.Issuer, client.DownstreamHost)
	data := protoutil.NewAny(client)
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:   id,
			Data: data,
			Type: data.TypeUrl,
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to store upstream OAuth client: %w", err)
	}
	log.Ctx(ctx).Info().
		Str("record-id", id).
		Str("issuer", client.Issuer).
		Str("downstream-host", client.DownstreamHost).
		Str("client-id", client.ClientId).
		Msg("stored upstream oauth client registration")
	return nil
}

func mcpClientConsentID(userID, routeID, clientID string) string {
	return databroker.CompositeRecordID(map[string]any{"user_id": userID, "route_id": routeID, "client_id": clientID})
}

// HasMCPClientConsent reports whether the user approved the MCP client on the route.
func (storage *Storage) HasMCPClientConsent(
	ctx context.Context,
	userID, routeID, clientID string,
) (bool, error) {
	_, err := storage.client().Get(ctx, &databroker.GetRequest{
		Type: protoutil.GetTypeURL(new(oauth21proto.MCPClientConsent)),
		Id:   mcpClientConsentID(userID, routeID, clientID),
	})
	if status.Code(err) == codes.NotFound {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to get MCP client consent: %w", err)
	}
	return true, nil
}

// PutMCPClientConsent stores the user's approval of an MCP client on a route.
func (storage *Storage) PutMCPClientConsent(
	ctx context.Context,
	userID, routeID, clientID string,
) error {
	if userID == "" || routeID == "" || clientID == "" {
		return fmt.Errorf("MCP client consent requires non-empty user_id, route_id, and client_id")
	}
	data := protoutil.NewAny(&oauth21proto.MCPClientConsent{UserId: userID, RouteId: routeID, ClientId: clientID})
	_, err := storage.client().Put(ctx, &databroker.PutRequest{
		Records: []*databroker.Record{{
			Id:   mcpClientConsentID(userID, routeID, clientID),
			Data: data,
			Type: data.TypeUrl,
		}},
	})
	if err != nil {
		return fmt.Errorf("failed to store MCP client consent: %w", err)
	}
	return nil
}
