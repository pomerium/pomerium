package databroker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/hashicorp/go-set/v3"
	"github.com/volatiletech/null/v9"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/version"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/iterutil"
	"github.com/pomerium/pomerium/pkg/logfields"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/zero/importutil"
)

const (
	// GlobalSettingsID is the default global settings id if none is provided.
	GlobalSettingsID = "78408adf-56e4-41d0-af6a-ca1b2d8d2cb6"
	// LocalRecordIDPrefix is the id prefix for local records.
	LocalRecordIDPrefix = "local-"
)

type backendConfigServer struct {
	*backendServer

	localMu      sync.Mutex
	localRecords map[string]storage.RecordCollection

	allowCEL  atomic.Bool // every proxy can evaluate CEL
	comparing atomic.Bool // OPA still decides, so it may be the only one to know a policy
}

func (srv *backendConfigServer) CreateKeyPair(
	ctx context.Context,
	req *connect.Request[configpb.CreateKeyPairRequest],
) (*connect.Response[configpb.CreateKeyPairResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.CreateKeyPair")
	defer span.End()

	entity := proto.CloneOf(req.Msg.GetKeyPair())
	if entity == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("key pair is required"))
	}
	entity.CreatedAt = timestamppb.Now()

	record, err := srv.createEntity(ctx, entity, &entity.Id)
	if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.GetModifiedAt()

	return connect.NewResponse(&configpb.CreateKeyPairResponse{
		KeyPair: entity,
	}), nil
}

func (srv *backendConfigServer) CreatePolicy(
	ctx context.Context,
	req *connect.Request[configpb.CreatePolicyRequest],
) (*connect.Response[configpb.CreatePolicyResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.CreatePolicy")
	defer span.End()

	entity := proto.CloneOf(req.Msg.GetPolicy())
	if entity == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("policy is required"))
	}
	entity.CreatedAt = timestamppb.Now()

	if err := srv.validatePolicy(ctx, entity, nil); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid policy: %w", err))
	}

	record, err := srv.createEntity(ctx, entity, &entity.Id)
	if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.GetModifiedAt()

	return connect.NewResponse(&configpb.CreatePolicyResponse{
		Policy: entity,
	}), nil
}

func (srv *backendConfigServer) CreateRoute(
	ctx context.Context,
	req *connect.Request[configpb.CreateRouteRequest],
) (*connect.Response[configpb.CreateRouteResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.CreateRoute")
	defer span.End()

	entity := proto.CloneOf(req.Msg.GetRoute())
	if entity == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("route is required"))
	}
	if strings.HasPrefix(entity.GetId(), LocalRecordIDPrefix) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("local routes cannot be created"))
	}
	entity.CreatedAt = timestamppb.Now()

	if err := srv.validateRoute(ctx, entity, nil); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid route: %w", err))
	}

	record, err := srv.createEntity(ctx, entity, &entity.Id)
	if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.GetModifiedAt()

	return connect.NewResponse(&configpb.CreateRouteResponse{
		Route: entity,
	}), nil
}

func (srv *backendConfigServer) CreateServiceAccount(
	ctx context.Context,
	req *connect.Request[configpb.CreateServiceAccountRequest],
) (*connect.Response[configpb.CreateServiceAccountResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.CreateServiceAccount")
	defer span.End()

	if req.Msg.GetServiceAccount() == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("service account is required"))
	}

	dbEntity := configServiceAccountToUserServiceAccount(req.Msg.GetServiceAccount())
	if dbEntity.Id == "" {
		dbEntity.Id = uuid.NewString()
	}
	id := &dbEntity.Id
	record, err := srv.createEntity(ctx, dbEntity, &id)
	if err != nil {
		return nil, err
	}

	jwt, err := srv.generateServiceAccountJWT(dbEntity)
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&configpb.CreateServiceAccountResponse{
		ServiceAccount: userServiceAccountToConfigServiceAccount(record, dbEntity),
		Jwt:            jwt,
	}), nil
}

func (srv *backendConfigServer) DeleteKeyPair(
	ctx context.Context,
	req *connect.Request[configpb.DeleteKeyPairRequest],
) (*connect.Response[configpb.DeleteKeyPairResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.DeleteKeyPair")
	defer span.End()

	if req.Msg.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("key pair id is required"))
	}

	entity := &configpb.KeyPair{Id: new(req.Msg.GetId())}
	err := srv.deleteEntity(ctx, entity)
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&configpb.DeleteKeyPairResponse{}), nil
}

func (srv *backendConfigServer) DeletePolicy(
	ctx context.Context,
	req *connect.Request[configpb.DeletePolicyRequest],
) (*connect.Response[configpb.DeletePolicyResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.DeletePolicy")
	defer span.End()

	if req.Msg.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("policy id is required"))
	}

	entity := &configpb.Policy{Id: new(req.Msg.GetId())}
	err := srv.deleteEntity(ctx, entity)
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&configpb.DeletePolicyResponse{}), nil
}

func (srv *backendConfigServer) DeleteRoute(
	ctx context.Context,
	req *connect.Request[configpb.DeleteRouteRequest],
) (*connect.Response[configpb.DeleteRouteResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.DeleteRoute")
	defer span.End()

	if req.Msg.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("route id is required"))
	}
	if strings.HasPrefix(req.Msg.GetId(), LocalRecordIDPrefix) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("local routes cannot be deleted"))
	}

	entity := &configpb.Route{Id: new(req.Msg.GetId())}
	err := srv.deleteEntity(ctx, entity)
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&configpb.DeleteRouteResponse{}), nil
}

func (srv *backendConfigServer) DeleteServiceAccount(
	ctx context.Context,
	req *connect.Request[configpb.DeleteServiceAccountRequest],
) (*connect.Response[configpb.DeleteServiceAccountResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.DeleteServiceAccount")
	defer span.End()

	if req.Msg.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("service account id is required"))
	}

	entity := &user.ServiceAccount{Id: req.Msg.GetId()}
	err := srv.deleteEntity(ctx, entity)
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&configpb.DeleteServiceAccountResponse{}), nil
}

func (srv *backendConfigServer) GetKeyPair(
	ctx context.Context,
	req *connect.Request[configpb.GetKeyPairRequest],
) (*connect.Response[configpb.GetKeyPairResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.GetKeyPair")
	defer span.End()

	if req.Msg.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("id is required"))
	}

	entity := &configpb.KeyPair{
		Id: new(req.Msg.GetId()),
	}
	record, err := srv.getEntity(ctx, entity)
	if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.GetModifiedAt()

	return connect.NewResponse(&configpb.GetKeyPairResponse{
		KeyPair: entity,
	}), nil
}

func (srv *backendConfigServer) GetPolicy(
	ctx context.Context,
	req *connect.Request[configpb.GetPolicyRequest],
) (*connect.Response[configpb.GetPolicyResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.GetPolicy")
	defer span.End()

	if req.Msg.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("id is required"))
	}

	entity := &configpb.Policy{
		Id: new(req.Msg.GetId()),
	}
	record, err := srv.getEntity(ctx, entity)
	if err != nil {
		return nil, err
	}
	withoutScripts(entity)
	entity.ModifiedAt = record.GetModifiedAt()

	return connect.NewResponse(&configpb.GetPolicyResponse{
		Policy: entity,
	}), nil
}

func (srv *backendConfigServer) GetRoute(
	ctx context.Context,
	req *connect.Request[configpb.GetRouteRequest],
) (*connect.Response[configpb.GetRouteResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.GetRoute")
	defer span.End()

	if req.Msg.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("id is required"))
	}

	entity := &configpb.Route{
		Id: new(req.Msg.GetId()),
	}
	record, err := srv.getEntity(ctx, entity)
	if err != nil {
		return nil, err
	}
	withoutScripts(entity)
	entity.ModifiedAt = record.GetModifiedAt()

	return connect.NewResponse(&configpb.GetRouteResponse{
		Route: entity,
	}), nil
}

func (srv *backendConfigServer) GetServerInfo(
	_ context.Context,
	_ *connect.Request[configpb.GetServerInfoRequest],
) (*connect.Response[configpb.GetServerInfoResponse], error) {
	return connect.NewResponse(&configpb.GetServerInfoResponse{
		ServerType: configpb.ServerType_SERVER_TYPE_CORE,
		Version:    version.FullVersion(),
	}), nil
}

func (srv *backendConfigServer) GetServiceAccount(
	ctx context.Context,
	req *connect.Request[configpb.GetServiceAccountRequest],
) (*connect.Response[configpb.GetServiceAccountResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.GetServiceAccount")
	defer span.End()

	if req.Msg.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("id is required"))
	}

	entity := &user.ServiceAccount{
		Id: req.Msg.GetId(),
	}
	record, err := srv.getEntity(ctx, entity)
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&configpb.GetServiceAccountResponse{
		ServiceAccount: userServiceAccountToConfigServiceAccount(record, entity),
	}), nil
}

func (srv *backendConfigServer) GetSettings(
	ctx context.Context,
	req *connect.Request[configpb.GetSettingsRequest],
) (*connect.Response[configpb.GetSettingsResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.GetSettings")
	defer span.End()

	entity := new(configpb.Settings)
	switch req.Msg.For.(type) {
	case *configpb.GetSettingsRequest_ClusterId, *configpb.GetSettingsRequest_NamespaceId:
		// core only supports a single cluster, so always return not found
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("settings not found"))
	case *configpb.GetSettingsRequest_Id:
		if req.Msg.GetId() == "" {
			entity.Id = new(GlobalSettingsID)
		} else {
			entity.Id = new(req.Msg.GetId())
		}
	default:
		entity.Id = new(GlobalSettingsID)
	}

	record, err := srv.getEntity(ctx, entity)
	// for settings, treat a not found error as an empty settings object
	if storage.IsNotFound(err) && entity.GetId() == GlobalSettingsID {
		// do nothing
	} else if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.GetModifiedAt()

	return connect.NewResponse(&configpb.GetSettingsResponse{
		Settings: entity,
	}), nil
}

func (srv *backendConfigServer) ListAvailableLogFields(
	ctx context.Context,
	_ *connect.Request[configpb.ListAvailableLogFieldsRequest],
) (*connect.Response[configpb.ListAvailableLogFieldsResponse], error) {
	_, span := srv.tracer.Start(ctx, "databroker.connect.ListAvailableLogFields")
	defer span.End()

	return connect.NewResponse(&configpb.ListAvailableLogFieldsResponse{
		AvailableAccessLogFields:    iterutil.CollectStrings(slices.Values(logfields.AllAccessLogFields())),
		AvailableAuthorizeLogFields: iterutil.CollectStrings(slices.Values(logfields.AllAuthorizeLogFields())),
		DefaultAccessLogFields:      iterutil.CollectStrings(slices.Values(logfields.DefaultAccessLogFields())),
		DefaultAuthorizeLogFields:   iterutil.CollectStrings(slices.Values(logfields.DefaultAuthorizeLogFields())),
	}), nil
}

func (srv *backendConfigServer) ListKeyPairs(
	ctx context.Context,
	req *connect.Request[configpb.ListKeyPairsRequest],
) (*connect.Response[configpb.ListKeyPairsResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.ListKeyPairs")
	defer span.End()

	recordType := grpcutil.GetTypeURL(new(configpb.KeyPair))

	records, totalCount, err := srv.listRecords[configpb.KeyPair](ctx, recordType,
		req.Msg.Offset, req.Msg.Limit,
		req.Msg.Filter, req.Msg.OrderBy)
	if err != nil {
		return nil, err
	}

	entities := make([]*configpb.KeyPair, len(records))
	for i, r := range records {
		entities[i] = new(configpb.KeyPair)
		err = r.Data.UnmarshalTo(entities[i])
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error converting record to key pair: %w", err))
		}
		entities[i].ModifiedAt = r.ModifiedAt
	}

	return connect.NewResponse(&configpb.ListKeyPairsResponse{
		KeyPairs:   entities,
		TotalCount: totalCount,
	}), nil
}

func (srv *backendConfigServer) ListPolicies(
	ctx context.Context,
	req *connect.Request[configpb.ListPoliciesRequest],
) (*connect.Response[configpb.ListPoliciesResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.ListPolicies")
	defer span.End()

	recordType := grpcutil.GetTypeURL(new(configpb.Policy))

	records, totalCount, err := srv.listRecords[configpb.Policy](ctx, recordType,
		req.Msg.Offset, req.Msg.Limit,
		req.Msg.Filter, req.Msg.OrderBy)
	if err != nil {
		return nil, err
	}

	entities := make([]*configpb.Policy, len(records))
	for i, r := range records {
		entities[i] = new(configpb.Policy)
		err = r.Data.UnmarshalTo(entities[i])
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error converting record to policy: %w", err))
		}
		withoutScripts(entities[i])
		entities[i].ModifiedAt = r.ModifiedAt
	}

	return connect.NewResponse(&configpb.ListPoliciesResponse{
		Policies:   entities,
		TotalCount: totalCount,
	}), nil
}

func (srv *backendConfigServer) ListRoutes(
	ctx context.Context,
	req *connect.Request[configpb.ListRoutesRequest],
) (*connect.Response[configpb.ListRoutesResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.ListRoutes")
	defer span.End()

	recordType := grpcutil.GetTypeURL(new(configpb.Route))

	records, totalCount, err := srv.listRecords[configpb.Route](ctx, recordType,
		req.Msg.Offset, req.Msg.Limit,
		req.Msg.Filter, req.Msg.OrderBy)
	if err != nil {
		return nil, err
	}

	entities := make([]*configpb.Route, len(records))
	for i, r := range records {
		entities[i] = new(configpb.Route)
		err = r.Data.UnmarshalTo(entities[i])
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error converting record to route: %w", err))
		}
		withoutScripts(entities[i])
		entities[i].ModifiedAt = r.ModifiedAt
	}

	return connect.NewResponse(&configpb.ListRoutesResponse{
		Routes:     entities,
		TotalCount: totalCount,
	}), nil
}

func (srv *backendConfigServer) ListServiceAccounts(
	ctx context.Context,
	req *connect.Request[configpb.ListServiceAccountsRequest],
) (*connect.Response[configpb.ListServiceAccountsResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.ListServiceAccounts")
	defer span.End()

	recordType := grpcutil.GetTypeURL(new(user.ServiceAccount))
	records, totalCount, err := srv.listRecords[user.ServiceAccount](ctx, recordType,
		req.Msg.Offset, req.Msg.Limit,
		req.Msg.Filter, req.Msg.OrderBy)
	if err != nil {
		return nil, err
	}

	entities := make([]*configpb.ServiceAccount, len(records))
	for i, r := range records {
		var data user.ServiceAccount
		err = r.Data.UnmarshalTo(&data)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error converting record to service account: %w", err))
		}
		entities[i] = userServiceAccountToConfigServiceAccount(r, &data)
	}

	return connect.NewResponse(&configpb.ListServiceAccountsResponse{
		ServiceAccounts: entities,
		TotalCount:      totalCount,
	}), nil
}

func (srv *backendConfigServer) ListSettings(
	ctx context.Context,
	req *connect.Request[configpb.ListSettingsRequest],
) (*connect.Response[configpb.ListSettingsResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.ListSettings")
	defer span.End()

	recordType := grpcutil.GetTypeURL(new(configpb.Settings))

	records, totalCount, err := srv.listRecords[configpb.Settings](ctx, recordType,
		req.Msg.Offset, req.Msg.Limit,
		req.Msg.Filter, req.Msg.OrderBy)
	if err != nil {
		return nil, err
	}

	entities := make([]*configpb.Settings, len(records))
	for i, r := range records {
		entities[i] = new(configpb.Settings)
		err = r.Data.UnmarshalTo(entities[i])
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error converting record to settings: %w", err))
		}
		entities[i].ModifiedAt = r.ModifiedAt
	}

	return connect.NewResponse(&configpb.ListSettingsResponse{
		Settings:   entities,
		TotalCount: totalCount,
	}), nil
}

func (srv *backendConfigServer) UpdateKeyPair(
	ctx context.Context,
	req *connect.Request[configpb.UpdateKeyPairRequest],
) (*connect.Response[configpb.UpdateKeyPairResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.UpdateKeyPair")
	defer span.End()

	entity := proto.CloneOf(req.Msg.GetKeyPair())
	if entity == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("key pair is required"))
	} else if entity.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("key pair id is required"))
	}

	original := proto.CloneOf(entity)
	_, err := srv.getEntity(ctx, original)
	if err != nil {
		return nil, err
	}

	entity, err = applyUpdateMask(original, entity, req.Msg.UpdateMask)
	if err != nil {
		return nil, err
	}
	entity.CreatedAt = original.CreatedAt

	record, err := srv.putEntity(ctx, entity)
	if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.ModifiedAt

	return connect.NewResponse(&configpb.UpdateKeyPairResponse{
		KeyPair: entity,
	}), nil
}

func (srv *backendConfigServer) UpdatePolicy(
	ctx context.Context,
	req *connect.Request[configpb.UpdatePolicyRequest],
) (*connect.Response[configpb.UpdatePolicyResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.UpdatePolicy")
	defer span.End()

	entity := proto.CloneOf(req.Msg.GetPolicy())
	if entity == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("policy is required"))
	} else if entity.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("policy id is required"))
	}

	stored := proto.CloneOf(entity)
	_, err := srv.getEntity(ctx, stored)
	if err != nil {
		return nil, err
	}
	original := proto.CloneOf(stored)
	withoutScripts(original)

	entity, err = applyUpdateMask(original, entity, req.Msg.UpdateMask)
	if err != nil {
		return nil, err
	}
	entity.CreatedAt = original.CreatedAt

	if err := srv.validatePolicy(ctx, entity, stored); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid policy: %w", err))
	}

	record, err := srv.putEntity(ctx, keepScripts(entity, stored))
	if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.ModifiedAt

	return connect.NewResponse(&configpb.UpdatePolicyResponse{
		Policy: entity,
	}), nil
}

func (srv *backendConfigServer) UpdateRoute(
	ctx context.Context,
	req *connect.Request[configpb.UpdateRouteRequest],
) (*connect.Response[configpb.UpdateRouteResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.UpdateRoute")
	defer span.End()

	entity := proto.CloneOf(req.Msg.GetRoute())
	if entity == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("route is required"))
	} else if entity.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("route id is required"))
	}
	if strings.HasPrefix(entity.GetId(), LocalRecordIDPrefix) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("local routes cannot be updated"))
	}

	stored := proto.CloneOf(entity)
	_, err := srv.getEntity(ctx, stored)
	if err != nil {
		return nil, err
	}
	original := proto.CloneOf(stored)
	withoutScripts(original)

	entity, err = applyUpdateMask(original, entity, req.Msg.UpdateMask)
	if err != nil {
		return nil, err
	}
	entity.CreatedAt = original.CreatedAt

	if err := srv.validateRoute(ctx, entity, stored); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid route: %w", err))
	}

	record, err := srv.putEntity(ctx, keepScripts(entity, stored))
	if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.ModifiedAt

	return connect.NewResponse(&configpb.UpdateRouteResponse{
		Route: entity,
	}), nil
}

func (srv *backendConfigServer) UpdateServiceAccount(
	ctx context.Context,
	req *connect.Request[configpb.UpdateServiceAccountRequest],
) (*connect.Response[configpb.UpdateServiceAccountResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.UpdateServiceAccount")
	defer span.End()

	if req.Msg.GetServiceAccount() == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("service account is required"))
	} else if req.Msg.GetServiceAccount().GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("service account id is required"))
	}

	dbOriginal := &user.ServiceAccount{
		Id: req.Msg.GetServiceAccount().GetId(),
	}
	record, err := srv.getEntity(ctx, dbOriginal)
	if err != nil {
		return nil, err
	}

	original := userServiceAccountToConfigServiceAccount(record, dbOriginal)
	entity := proto.CloneOf(req.Msg.GetServiceAccount())

	entity, err = applyUpdateMask(original, entity, req.Msg.UpdateMask)
	if err != nil {
		return nil, err
	}
	entity.AccessedAt = timestamppb.Now()
	entity.CreatedAt = original.CreatedAt

	dbEntity := configServiceAccountToUserServiceAccount(entity)
	record, err = srv.putEntity(ctx, dbEntity)
	if err != nil {
		return nil, err
	}

	jwt, err := srv.generateServiceAccountJWT(dbEntity)
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&configpb.UpdateServiceAccountResponse{
		ServiceAccount: userServiceAccountToConfigServiceAccount(record, dbEntity),
		Jwt:            jwt,
	}), nil
}

func (srv *backendConfigServer) UpdateSettings(
	ctx context.Context,
	req *connect.Request[configpb.UpdateSettingsRequest],
) (*connect.Response[configpb.UpdateSettingsResponse], error) {
	ctx, span := srv.tracer.Start(ctx, "databroker.connect.UpdateSettings")
	defer span.End()

	entity := proto.CloneOf(req.Msg.GetSettings())
	if entity == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("settings are required"))
	}
	if entity.Id == nil {
		entity.Id = new(GlobalSettingsID)
	}
	if strings.HasPrefix(entity.GetId(), LocalRecordIDPrefix) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("local settings cannot be updated"))
	}

	original := proto.CloneOf(entity)
	_, err := srv.getEntity(ctx, original)
	before := proto.CloneOf(original)
	if storage.IsNotFound(err) {
		original.CreatedAt = timestamppb.Now()
		before = nil
	} else if err != nil {
		return nil, err
	}

	entity, err = applyUpdateMask(original, entity, req.Msg.UpdateMask)
	if err != nil {
		return nil, err
	}
	entity.CreatedAt = original.CreatedAt

	if err := srv.validateSettings(entity); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid settings: %w", err))
	}
	if !slices.EqualFunc(before.GetDataSources(), entity.GetDataSources(), func(a, b *configpb.Settings_DataSource) bool { return proto.Equal(a, b) }) {
		if err := srv.validateDataSources(ctx, entity); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid data sources: %w", err))
		}
	}

	record, err := srv.putEntity(ctx, entity)
	if err != nil {
		return nil, err
	}
	entity.ModifiedAt = record.ModifiedAt

	return connect.NewResponse(&configpb.UpdateSettingsResponse{
		Settings: entity,
	}), nil
}

func (srv *backendConfigServer) createEntity(
	ctx context.Context,
	entity proto.Message,
	idPtr **string,
) (*databrokerpb.Record, error) {
	recordType := grpcutil.GetTypeURL(entity)
	recordTypeName := string(entity.ProtoReflect().Descriptor().Name())

	db, err := srv.getBackend(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error getting storage backend (type=%s): %w", recordTypeName, err))
	}

	// if no id was passed generate a uuid,
	// otherwise make sure an entity with this id doesn't already exist
	if *idPtr == nil {
		*idPtr = new(uuid.NewString())
	} else {
		_, err := db.Get(ctx, recordType, **idPtr)
		if err == nil {
			return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("%s already exists (id=%s)", recordTypeName, **idPtr))
		} else if !storage.IsNotFound(err) {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error checking if %s exists (id=%s): %w", recordTypeName, **idPtr, err))
		}
	}

	data, err := anypb.New(withScripts(entity))
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error converting %s to any (id=%s): %w", recordTypeName, **idPtr, err))
	}

	records := []*databrokerpb.Record{{
		Type: recordType,
		Id:   **idPtr,
		Data: data,
	}}
	_, err = db.Put(ctx, records)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error creating %s (id=%s): %w", recordTypeName, **idPtr, err))
	}

	return records[0], nil
}

func (srv *backendConfigServer) deleteEntity(
	ctx context.Context,
	entity interface {
		proto.Message
		GetId() string
	},
) error {
	recordType := grpcutil.GetTypeURL(entity)
	recordTypeName := string(entity.ProtoReflect().Descriptor().Name())

	db, err := srv.getBackend(ctx)
	if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("error getting storage backend (type=%s id=%s): %w", recordTypeName, entity.GetId(), err))
	}

	record, err := db.Get(ctx, recordType, entity.GetId())
	if storage.IsNotFound(err) {
		return nil
	} else if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("error retrieving %s (id=%s): %w", recordTypeName, entity.GetId(), err))
	}
	record.DeletedAt = timestamppb.Now()

	_, err = db.Put(ctx, []*databrokerpb.Record{record})
	if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("error deleting %s (id=%s): %w", recordTypeName, entity.GetId(), err))
	}

	return nil
}

func (srv *backendConfigServer) generateServiceAccountJWT(
	serviceAccount *user.ServiceAccount,
) (string, error) {
	srv.mu.RLock()
	sharedKey := srv.sharedKey
	srv.mu.RUnlock()
	var expiresAt null.Time
	if serviceAccount.ExpiresAt.IsValid() {
		expiresAt = null.TimeFrom(serviceAccount.ExpiresAt.AsTime())
	}
	jwt, err := cryptutil.SignServiceAccount(sharedKey, serviceAccount.Id, serviceAccount.UserId, serviceAccount.IssuedAt.AsTime(), expiresAt)
	if err != nil {
		return "", connect.NewError(connect.CodeInternal, fmt.Errorf("error signing service account: %w", err))
	}
	return jwt, nil
}

func (srv *backendConfigServer) getEntity(
	ctx context.Context,
	entity interface {
		proto.Message
		GetId() string
	},
) (*databrokerpb.Record, error) {
	recordType := grpcutil.GetTypeURL(entity)
	recordTypeName := string(entity.ProtoReflect().Descriptor().Name())

	record, err := srv.getRecordFromBackend(ctx, recordType, recordTypeName, entity.GetId())
	if storage.IsNotFound(err) {
		record, err = srv.getRecordFromLocal(ctx, recordType, recordTypeName, entity.GetId())
	}
	if err != nil {
		return nil, err
	}

	err = record.Data.UnmarshalTo(entity)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error unmarshaling %s (id=%s): %w", recordTypeName, entity.GetId(), err))
	}

	return record, nil
}

func (srv *backendConfigServer) getRecordFromBackend(
	ctx context.Context,
	recordType, recordTypeName, recordID string,
) (*databrokerpb.Record, error) {
	db, err := srv.getBackend(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error getting storage backend (type=%s id=%s): %w", recordTypeName, recordID, err))
	}

	record, err := db.Get(ctx, recordType, recordID)
	if storage.IsNotFound(err) {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("%s not found (id=%s): %w", recordTypeName, recordID, err))
	} else if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error getting %s (id=%s): %w", recordTypeName, recordID, err))
	}

	return record, nil
}

func (srv *backendConfigServer) getRecordFromLocal(
	_ context.Context,
	recordType, recordTypeName, recordID string,
) (*databrokerpb.Record, error) {
	srv.localMu.Lock()
	defer srv.localMu.Unlock()

	c, ok := srv.localRecords[recordType]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("%s not found (id=%s)", recordTypeName, recordID))
	}

	r, ok := c.Get(recordID)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("%s not found (id=%s)", recordTypeName, recordID))
	}

	return r, nil
}

func (srv *backendConfigServer) listRecords[T any, TMsg interface {
	*T
	proto.Message
}](
	ctx context.Context,
	recordType string,
	offset *uint64,
	limit *uint64,
	filter *structpb.Struct,
	orderBy *string,
) (entities []*databrokerpb.Record, total uint64, err error) {
	expr, err := storage.FilterExpressionFromStruct(filter)
	if err != nil {
		return nil, 0, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid filter expression: %w", err))
	}

	var records []*databrokerpb.Record

	backendRecords, err := srv.listAllRecordsFromBackend(ctx, recordType, expr)
	if err != nil {
		return nil, 0, err
	}
	records = append(records, backendRecords...)

	configRecords := srv.listAllRecordsFromLocal(recordType, expr)
	records = append(records, configRecords...)

	total = uint64(len(records))

	err = sortRecords[T, TMsg](records, orderBy)
	if err != nil {
		return nil, 0, err
	}

	if offset != nil {
		if *offset > uint64(len(records)) {
			records = nil
		} else {
			records = records[*offset:]
		}
	}

	if limit != nil {
		if *limit < uint64(len(records)) {
			records = records[:*limit]
		}
	}

	return records, total, nil
}

func (srv *backendConfigServer) listAllRecordsFromBackend(
	ctx context.Context,
	recordType string,
	expr storage.FilterExpression,
) ([]*databrokerpb.Record, error) {
	db, err := srv.getBackend(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	_, _, seq, err := db.SyncLatest(streamCtx, recordType, expr)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	var records []*databrokerpb.Record
	for record, err := range seq {
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		records = append(records, record)
	}

	return records, nil
}

func (srv *backendConfigServer) listAllRecordsFromLocal(
	recordType string,
	expr storage.FilterExpression,
) []*databrokerpb.Record {
	srv.localMu.Lock()
	defer srv.localMu.Unlock()

	c, ok := srv.localRecords[recordType]
	if !ok {
		return nil
	}

	// just silently ignore errors related to expr filtering
	records, _ := c.List(expr)
	return records
}

func (srv *backendConfigServer) putEntity(
	ctx context.Context,
	entity interface {
		proto.Message
		GetId() string
	},
) (*databrokerpb.Record, error) {
	recordType := grpcutil.GetTypeURL(entity)
	recordTypeName := string(entity.ProtoReflect().Descriptor().Name())

	db, err := srv.getBackend(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	data, err := anypb.New(withScripts(entity))
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error converting %s to any (id=%s): %w", recordTypeName, entity.GetId(), err))
	}

	records := []*databrokerpb.Record{{
		Type: recordType,
		Id:   entity.GetId(),
		Data: data,
	}}
	_, err = db.Put(ctx, records)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("error updating %s (id=%s): %w", recordTypeName, entity.GetId(), err))
	}

	return records[0], nil
}

func (srv *backendConfigServer) updateLocalRecords(cfg *config.Config) {
	// store all the known route IDs, so we can clean up names
	routeIDs := set.New[string](0)
	for r := range cfg.Options.GetAllPolicies() {
		routeID, _ := r.RouteID()
		routeIDs.Insert(routeID)
	}

	pbcfg := cfg.Options.ToProto()
	srv.allowCEL.Store(cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagPolicyCEL))
	srv.comparing.Store(cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagPolicyCompareWithOPA))

	srv.localMu.Lock()
	defer srv.localMu.Unlock()

	srv.localRecords = map[string]storage.RecordCollection{}

	// add settings
	c := storage.NewRecordCollection()
	recordType := grpcutil.GetTypeURL(new(configpb.Settings))
	srv.localRecords[recordType] = c
	settings := proto.CloneOf(pbcfg.GetSettings())
	if settings != nil && !proto.Equal(settings, new(configpb.Settings)) {
		settings.Id = new(LocalRecordIDPrefix + "settings")
		if settings.OriginatorId == nil {
			settings.OriginatorId = new("local")
		}
		protoutil.ScrubSensitive(settings)
		c.Put(&databrokerpb.Record{
			Id:   settings.GetId(),
			Type: recordType,
			Data: protoutil.NewAny(settings),
		})
	}

	// add routes
	c = storage.NewRecordCollection()
	recordType = grpcutil.GetTypeURL(new(configpb.Route))
	srv.localRecords[recordType] = c
	var routes []*configpb.Route
	for _, route := range pbcfg.GetRoutes() {
		route = proto.CloneOf(route)
		if route != nil && !proto.Equal(route, new(configpb.Route)) {
			routes = append(routes, route)
		}
	}
	// for generated names, replace them with names from the import util
	names := importutil.GenerateRouteNames(routes)
	for i, route := range routes {
		route.Id = new(fmt.Sprintf(LocalRecordIDPrefix+"route-%d", i))
		if route.OriginatorId == nil {
			route.OriginatorId = new("local")
		}
		if routeIDs.Contains(route.GetName()) {
			route.Name = new(names[i])
		}
		protoutil.ScrubSensitive(route)
		c.Put(&databrokerpb.Record{
			Id:   route.GetId(),
			Type: recordType,
			Data: protoutil.NewAny(route),
		})
	}
}

func (srv *backendConfigServer) validatePolicy(ctx context.Context, entity, stored *configpb.Policy) error {
	compiler, err := srv.policyCompiler(ctx, nil)
	if err != nil {
		return err
	}
	if err := checkPolicySource(compiler, entity); err != nil {
		return err
	}
	if err := srv.checkCEL(&config.Policy{SubPolicies: []config.SubPolicy{{SourcePPL: entity.GetSourcePpl()}}}); err != nil {
		return err
	}
	withoutScripts(entity)
	kept := keepScripts(entity, stored)
	if err := srv.validateRoutesOf(ctx, compiler, kept); err != nil {
		return err
	}
	if srv.comparing.Load() {
		ppl, err := parser.ParseYAML(strings.NewReader(entity.GetSourcePpl()))
		if err != nil || !config.OnlyEngine(ppl, kept.GetRego()) {
			return nil // OPA still runs custom Rego
		}
	}
	return config.CheckRego(entity.GetSourcePpl() != "", entity.GetRego())
}

// validateRoutesOf checks the routes that use a policy. A policy can be valid by
// itself and not beside another that uses the other language or custom Rego.
func (srv *backendConfigServer) validateRoutesOf(ctx context.Context, compiler *engine.Compiler, changed *configpb.Policy) error {
	if changed.GetId() == "" {
		return nil
	}
	// ListRoutes leaves out the scripts, and OPA may still need them
	records, _, err := srv.listRecords[configpb.Route](ctx, grpcutil.GetTypeURL(new(configpb.Route)), nil, nil, nil, nil)
	if err != nil {
		return err
	}
	for _, record := range records {
		r := new(configpb.Route)
		if err := record.GetData().UnmarshalTo(r); err != nil {
			return err
		}
		if !slices.Contains(referencedPolicies(r), changed.GetId()) {
			continue
		}
		check := func(changed *configpb.Policy) error {
			p, err := srv.resolveRoute(ctx, r, changed)
			if err != nil {
				return err
			}
			return srv.compileResolved(compiler, p)
		}
		if err := check(changed); err != nil && check(nil) == nil {
			return fmt.Errorf("route %s (%s): %w", r.GetName(), r.GetId(), err)
		}
	}
	return nil
}

func referencedPolicies(r *configpb.Route) []string {
	ids := slices.Clone(r.GetPolicyIds())
	if id := r.GetUpstreamTunnel().GetSshPolicyId(); id != "" {
		ids = append(ids, id)
	}
	return slices.DeleteFunc(ids, func(id string) bool { return id == "" })
}

// resolveRoute returns a route with its policies, as a proxy receives it. The
// changed policy replaces the stored one.
func (srv *backendConfigServer) resolveRoute(ctx context.Context, r *configpb.Route, changed *configpb.Policy) (*config.Policy, error) {
	bundle := NewConfigBundle()
	for _, id := range referencedPolicies(r) {
		p := changed
		if id != changed.GetId() {
			p = &configpb.Policy{Id: new(id)}
			if _, err := srv.getEntity(ctx, p); connect.CodeOf(err) == connect.CodeNotFound {
				continue
			} else if err != nil {
				return nil, err
			}
		}
		bundle.Policies[id] = p
	}
	r = proto.CloneOf(r)
	r.KubernetesServiceAccountTokenKeyPairId = nil
	r.TlsClientKeyPairId = nil
	r.TlsCustomCaKeyPairId = nil
	r.TlsDownstreamClientCaKeyPairId = nil
	return config.NewPolicyFromProto(bundle.snapshotRoute(r))
}

// compileResolved compiles every policy of a route.
func (srv *backendConfigServer) compileResolved(compiler *engine.Compiler, p *config.Policy) error {
	if srv.comparing.Load() && !p.OnlyEngine() {
		// OPA still runs custom Rego, so check only the source
		for i := range p.SubPolicies {
			p.SubPolicies[i].Rego = nil
		}
		if p.UpstreamTunnel != nil {
			p.UpstreamTunnel.SSHPolicyRego = nil
		}
	}
	_, err := p.Compile(compiler, false)
	return err
}

// withScripts returns the entity as it is stored. An older proxy reads the stored
// record and only runs Rego, so a source it cannot use needs a script beside it.
// If it can generate the script itself, there is none to go out of date.
func withScripts(entity proto.Message) proto.Message {
	scripts := func(id, source string, rego []string) []string {
		ppl, err := parser.ParseYAML(strings.NewReader(source))
		if source == "" || len(rego) == 0 && err == nil && policy.CanGenerateRego(ppl) {
			return rego
		}
		return snapshotRego(id, source, rego)
	}
	switch entity := entity.(type) {
	case *configpb.Policy:
		entity = proto.CloneOf(entity)
		entity.Rego = scripts(entity.GetId(), entity.GetSourcePpl(), entity.GetRego())
		return entity
	case *configpb.Route:
		entity = proto.CloneOf(entity)
		for _, p := range entity.GetPolicies() {
			// an older proxy ignores the source of a policy in a route
			p.Rego = snapshotRego(p.GetId(), p.GetSourcePpl(), p.GetRego())
		}
		if t := entity.GetUpstreamTunnel(); t != nil {
			source := config.TunnelPolicySource(t)
			config.SetTunnelPolicySource(t, source)
			t.SshPolicyRego = scripts(entity.GetId(), source, t.GetSshPolicyRego())
		}
		return entity
	default:
		return entity
	}
}

// withoutScripts removes the generated scripts beside a source. The source
// decides, so clients neither see them nor get to send one that differs.
func withoutScripts(entity proto.Message) {
	custom := func(source string, rego []string) []string {
		if source == "" {
			return rego
		}
		return slices.DeleteFunc(slices.Clone(rego), func(s string) bool {
			return strings.TrimSpace(s) == "" || config.IsGeneratedRego(s)
		})
	}
	switch entity := entity.(type) {
	case *configpb.Policy:
		entity.Rego = custom(entity.GetSourcePpl(), entity.GetRego())
	case *configpb.Route:
		for _, p := range entity.GetPolicies() {
			withoutScripts(p)
		}
		if t := entity.GetUpstreamTunnel(); t != nil {
			if source := config.TunnelPolicySource(t); source != "" {
				t.SshPolicy = &configpb.PPLPolicy{Raw: []byte(source)}
				t.SshPolicyRego = custom(source, t.GetSshPolicyRego())
			}
			t.SshPolicySource = nil
		}
	}
}

// keepScripts returns the entity with the stored script beside each source that did
// not change. Core has no script for some criteria, and an older proxy needs it.
func keepScripts[T proto.Message](entity, stored T) T {
	entity = proto.CloneOf(entity)
	generated := func(source, storedSource string, rego []string) []string {
		if source == "" || source != storedSource {
			return nil
		}
		return slices.DeleteFunc(slices.Clone(rego), func(s string) bool { return !config.IsGeneratedRego(s) })
	}
	switch stored := any(stored).(type) {
	case *configpb.Policy:
		p := any(entity).(*configpb.Policy)
		p.Rego = append(p.Rego, generated(p.GetSourcePpl(), stored.GetSourcePpl(), stored.GetRego())...)
	case *configpb.Route:
		r := any(entity).(*configpb.Route)
		for _, p := range r.GetPolicies() {
			i := slices.IndexFunc(stored.GetPolicies(), func(s *configpb.Policy) bool { return s.GetSourcePpl() == p.GetSourcePpl() })
			if i >= 0 {
				p.Rego = append(p.Rego, generated(p.GetSourcePpl(), p.GetSourcePpl(), stored.GetPolicies()[i].GetRego())...)
			}
		}
		if t := r.GetUpstreamTunnel(); t != nil {
			t.SshPolicyRego = append(t.SshPolicyRego, generated(
				config.TunnelPolicySource(t), config.TunnelPolicySource(stored.GetUpstreamTunnel()), stored.GetUpstreamTunnel().GetSshPolicyRego())...)
		}
	}
	return entity
}

// checkCEL refuses CEL until an administrator says that every proxy is ready.
// The databroker cannot tell: it does not know every proxy that reads it.
func (srv *backendConfigServer) checkCEL(p *config.Policy) error {
	if p.HasCEL() && !srv.allowCEL.Load() {
		return fmt.Errorf("this policy uses CEL, and a proxy that cannot evaluate CEL would refuse every request to its routes; "+
			"upgrade every proxy, then set the runtime flag %s", config.RuntimeFlagPolicyCEL)
	}
	return nil
}

func checkPolicySource(compiler *engine.Compiler, entity *configpb.Policy) error {
	p := &config.Policy{SubPolicies: []config.SubPolicy{{
		ID: entity.GetId(), Name: entity.GetName(), SourcePPL: entity.GetSourcePpl(),
		AllowedUsers: entity.GetAllowedUsers(), AllowedDomains: entity.GetAllowedDomains(),
		AllowedIDPClaims: identity.NewFlattenedClaimsFromPB(entity.GetAllowedIdpClaims()),
	}}}
	_, err := p.Compile(compiler, false)
	return err
}

// policyCompiler returns a compiler with the data sources a proxy uses, which are
// those of the stored settings if there are any, and otherwise those of the local
// options. If changed is set, it replaces the stored settings with the same id.
func (srv *backendConfigServer) policyCompiler(ctx context.Context, changed *configpb.Settings) (*engine.Compiler, error) {
	res, err := srv.ListSettings(ctx, connect.NewRequest(new(configpb.ListSettingsRequest)))
	if err != nil {
		return nil, err
	}
	var stored, local []config.DataSource
	all := slices.DeleteFunc(res.Msg.GetSettings(), func(s *configpb.Settings) bool {
		return changed != nil && s.GetId() == changed.GetId()
	})
	if changed != nil {
		all = append(all, changed)
	}
	for _, settings := range all {
		sources := config.DataSourcesFromProto(settings.GetDataSources())
		if strings.HasPrefix(settings.GetId(), LocalRecordIDPrefix) {
			local = append(local, sources...)
		} else {
			stored = append(stored, sources...)
		}
	}
	if len(stored) > 0 {
		return config.NewPolicyCompiler(stored)
	}
	return config.NewPolicyCompiler(local)
}

// validateDataSources checks that every route and policy that compiles today
// still compiles with the changed settings.
func (srv *backendConfigServer) validateDataSources(ctx context.Context, changed *configpb.Settings) error {
	after, err := srv.policyCompiler(ctx, changed)
	if err != nil {
		return err
	}
	before, err := srv.policyCompiler(ctx, nil)
	if err != nil {
		before = nil // the change may be the repair
	}
	broken := func(compile func(*engine.Compiler) error) error {
		err := compile(after)
		if err != nil && before != nil && compile(before) != nil {
			return nil // already broken for another reason
		}
		return err
	}
	policies, err := srv.ListPolicies(ctx, connect.NewRequest(new(configpb.ListPoliciesRequest)))
	if err != nil {
		return err
	}
	for _, p := range policies.Msg.GetPolicies() {
		if err := broken(func(c *engine.Compiler) error { return checkPolicySource(c, p) }); err != nil {
			return fmt.Errorf("policy %s (%s): %w", p.GetName(), p.GetId(), err)
		}
	}
	routes, err := srv.ListRoutes(ctx, connect.NewRequest(new(configpb.ListRoutesRequest)))
	if err != nil {
		return err
	}
	for _, r := range routes.Msg.GetRoutes() {
		p, err := config.NewPolicyFromProto(r)
		if err != nil {
			continue // already broken
		}
		if err := broken(func(c *engine.Compiler) error { return compileRoute(c, p, r) }); err != nil {
			return fmt.Errorf("route %s (%s): %w", r.GetName(), r.GetId(), err)
		}
	}
	return nil
}

// compileRoute compiles the policy of a stored route, or of a route in the local
// configuration, which has its policy in PplPolicies.
func compileRoute(c *engine.Compiler, p *config.Policy, r *configpb.Route) error {
	_, err := p.Compile(c, false)
	for _, ppl := range r.GetPplPolicies() {
		parsed, parseErr := parser.ParseYAML(bytes.NewReader(ppl.GetRaw()))
		if parseErr != nil {
			return parseErr
		}
		_, compileErr := c.Compile(engine.Source{Name: "ppl_policies", Policy: parsed})
		err = errors.Join(err, compileErr)
	}
	return err
}

func (srv *backendConfigServer) validateRoute(ctx context.Context, entity, stored *configpb.Route) error {
	if entity.GetUpstreamTunnel().GetSshPolicySource() != "" {
		return errors.New("ssh_policy_source is for stored configuration; set ssh_policy")
	}
	withoutScripts(entity)
	p, err := srv.resolveRoute(ctx, keepScripts(entity, stored), nil)
	if err != nil {
		return err
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if err := srv.checkCEL(p); err != nil {
		return err
	}
	compiler, err := srv.policyCompiler(ctx, nil)
	if err != nil {
		return err
	}
	return srv.compileResolved(compiler, p)
}

func (srv *backendConfigServer) validateSettings(entity *configpb.Settings) error {
	options := config.NewDefaultOptions()
	options.ApplySettings(context.Background(), nil, entity)
	return options.Validate()
}

func applyUpdateMask[T interface {
	proto.Message
	GetCreatedAt() *timestamppb.Timestamp
	GetId() string
	GetModifiedAt() *timestamppb.Timestamp
}](original, updated T, mask *fieldmaskpb.FieldMask) (T, error) {
	if mask == nil {
		return updated, nil
	}

	beforeCreatedAt := original.GetCreatedAt()
	beforeID := original.GetId()
	beforeModifiedAt := original.GetModifiedAt()

	original = proto.CloneOf(original)
	err := protoutil.OverwriteMasked(original, updated, mask)
	if err != nil {
		var zero T
		return zero, connect.NewError(connect.CodeInvalidArgument, err)
	}
	updated = original

	afterCreatedAt := updated.GetCreatedAt()
	afterID := updated.GetId()
	afterModifiedAt := updated.GetModifiedAt()

	if !beforeCreatedAt.AsTime().Equal(afterCreatedAt.AsTime()) {
		var zero T
		return zero, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("created_at is a read-only property"))
	}
	if beforeID != afterID {
		var zero T
		return zero, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("id is a read-only property"))
	}
	if !beforeModifiedAt.AsTime().Equal(afterModifiedAt.AsTime()) {
		var zero T
		return zero, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("modified_at is a read-only property"))
	}

	return updated, nil
}

func sortRecords[T any, TMsg interface {
	*T
	proto.Message
}](
	records []*databrokerpb.Record,
	orderBy *string,
) error {
	// no order by, just leave the slice as-is
	if orderBy == nil {
		return nil
	}

	var compares []protoutil.CompareFunc[TMsg]
	for _, o := range storage.OrderByFromString(*orderBy) {
		m := &fieldmaskpb.FieldMask{}
		m.Paths = strings.Split(o.Field, ".")
		c, err := protoutil.CompareFuncForFieldMask[T, TMsg](m)
		if err != nil {
			return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid order by %s: %w", o.Field, err))
		}
		if !o.Ascending {
			invert := c
			c = func(x, y TMsg) int {
				return -1 * invert(x, y)
			}
		}
		compares = append(compares, c)
	}

	slices.SortStableFunc(records, func(x, y *databrokerpb.Record) int {
		var xt, yt T
		xErr := x.Data.UnmarshalTo(TMsg(&xt))
		yErr := y.Data.UnmarshalTo(TMsg(&yt))
		switch {
		case xErr != nil && yErr != nil:
			return 0
		case xErr != nil:
			return 1
		case yErr != nil:
			return -1
		}

		for _, c := range compares {
			v := c(TMsg(&xt), TMsg(&yt))
			if v != 0 {
				return v
			}
		}
		return 0
	})

	return nil
}

func configServiceAccountToUserServiceAccount(src *configpb.ServiceAccount) *user.ServiceAccount {
	return &user.ServiceAccount{
		AccessedAt:   src.AccessedAt,
		Description:  src.Description,
		ExpiresAt:    src.ExpiresAt,
		Id:           src.GetId(),
		IssuedAt:     src.CreatedAt,
		NamespaceId:  src.NamespaceId,
		OriginatorId: src.OriginatorId,
		UserId:       src.GetUserId(),
	}
}

func userServiceAccountToConfigServiceAccount(record *databrokerpb.Record, serviceAccount *user.ServiceAccount) *configpb.ServiceAccount {
	var userID *string
	if serviceAccount.UserId != "" {
		userID = new(serviceAccount.UserId)
	}
	return &configpb.ServiceAccount{
		AccessedAt:   serviceAccount.AccessedAt,
		CreatedAt:    serviceAccount.IssuedAt,
		Description:  serviceAccount.Description,
		ExpiresAt:    serviceAccount.ExpiresAt,
		Id:           new(serviceAccount.Id),
		ModifiedAt:   record.ModifiedAt,
		NamespaceId:  serviceAccount.NamespaceId,
		OriginatorId: serviceAccount.OriginatorId,
		UserId:       userID,
	}
}
