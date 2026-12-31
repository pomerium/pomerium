package policy

import (
	"context"
	"encoding/base64"
	"slices"
	"sync"
	"time"

	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/pomerium/pomerium/pkg/databrokerutil"
	"github.com/pomerium/pomerium/pkg/grpc"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

// sharedSecret is the test-only secret in pomerium.yaml.
const sharedSecret = "0CdEkgO02jgxmgSC2AdkqIbFELAN4CGw0v0RY85xNr4="

func dialDatabroker(ctx context.Context) (*googlegrpc.ClientConn, error) {
	key, _ := base64.StdEncoding.DecodeString(sharedSecret)
	return grpc.NewGRPCClientConn(ctx, &grpc.Options{Address: databrokerAddress, SignedJWTKey: key},
		googlegrpc.WithTransportCredentials(credentials.NewClientTLSFromCert(CA, "databroker.localhost.pomerium.io")))
}

func record(typ, id string, data map[string]any) *databroker.Record {
	return &databroker.Record{Type: typ, Id: id, Data: protoutil.NewAny(protoutil.ToStruct(data).GetStructValue())}
}

func put(ctx context.Context, records ...*databroker.Record) error {
	cc, err := dialDatabroker(ctx)
	if err != nil {
		return err
	}
	defer cc.Close()
	_, err = databroker.NewDataBrokerServiceClient(cc).Put(ctx, &databroker.PutRequest{Records: records})
	return err
}

// store saves a policy and a route that uses it, and returns the policy's ID.
func store(ctx context.Context, client configpb.ConfigServiceClient, name, rule string) (id string, err error) {
	if id, err = storePolicy(ctx, client, name, rule); err != nil {
		return "", err
	}
	return id, storeRoute(ctx, client, name, id)
}

func storePolicy(ctx context.Context, client configpb.ConfigServiceClient, name, rule string) (id string, err error) {
	p, err := client.CreatePolicy(ctx, &configpb.CreatePolicyRequest{Policy: &configpb.Policy{Name: &name, SourcePpl: &rule}})
	if err != nil {
		return "", err
	}
	return p.GetPolicy().GetId(), nil
}

func storeRoute(ctx context.Context, client configpb.ConfigServiceClient, name string, policies ...string) error {
	pass := true
	_, err := client.CreateRoute(ctx, &configpb.CreateRouteRequest{Route: &configpb.Route{
		Name: &name, From: Origin(name), To: []string{"http://recorder:9000"}, PolicyIds: policies,
		SetRequestHeaders: map[string]string{HeaderApp: name}, PassIdentityHeaders: &pass,
	}})
	return err
}

// save replaces the rule of a stored policy, either by sending the whole policy
// or by naming the one field that changed.
func save(ctx context.Context, client configpb.ConfigServiceClient, id, name, rule string, masked bool) error {
	req := &configpb.UpdatePolicyRequest{Policy: &configpb.Policy{Id: &id, Name: &name, SourcePpl: &rule}}
	if masked {
		req.UpdateMask = &fieldmaskpb.FieldMask{Paths: []string{"source_ppl"}}
	}
	_, err := client.UpdatePolicy(ctx, req)
	return err
}

// Approve lets an administrator approve every device the person registered, or
// withdraws that.
func Approve(ctx context.Context, name string, yes bool) error {
	k := new(Keycloak)
	person, err := k.Find(ctx, name)
	if err != nil {
		return err
	}
	cc, err := dialDatabroker(ctx)
	if err != nil {
		return err
	}
	client := databroker.NewDataBrokerServiceClient(cc)
	var enrollments []*device.Enrollment
	if _, _, err := databrokerutil.SyncLatestRecords(ctx, client, func(e *device.Enrollment) {
		if e.GetUserId() == person.ID {
			enrollments = append(enrollments, e)
		}
	}); err != nil {
		return err
	}
	for _, e := range enrollments {
		e.ApprovedBy = ""
		if yes {
			e.ApprovedBy = "administrator"
		}
		if _, err := databroker.Put(ctx, client, e); err != nil {
			return err
		}
	}
	return nil
}

// Sessions notes when the databroker publishes that a person left a group, or
// that their session is gone.
type Sessions struct {
	client databroker.DataBrokerServiceClient

	mu     sync.Mutex
	latest map[string]*session.Session
	left   map[[2]string]time.Time
	ended  map[string]time.Time
}

// WatchSessions follows every session until the context ends.
func WatchSessions(ctx context.Context) (*Sessions, error) {
	cc, err := dialDatabroker(ctx)
	if err != nil {
		return nil, err
	}
	s := &Sessions{
		client: databroker.NewDataBrokerServiceClient(cc),
		latest: map[string]*session.Session{}, left: map[[2]string]time.Time{}, ended: map[string]time.Time{},
	}
	go databrokerutil.NewSyncer(ctx, "policy-acceptance", s, databrokerutil.WithTypeURL(grpcutil.GetTypeURL(new(session.Session)))).Run(ctx)
	return s, nil
}

// GetDataBrokerServiceClient implements databrokerutil.SyncerHandler.
func (s *Sessions) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient { return s.client }

// ClearRecords implements databrokerutil.SyncerHandler.
func (s *Sessions) ClearRecords(context.Context) {}

// UpdateRecords implements databrokerutil.SyncerHandler.
func (s *Sessions) UpdateRecords(_ context.Context, _ uint64, records []*databroker.Record) {
	now := time.Now()
	groups := func(x *session.Session) (names []string) {
		for _, v := range x.GetClaims()["groups"].GetValues() {
			names = append(names, v.GetStringValue())
		}
		return names
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range records {
		old, x := s.latest[r.GetId()], new(session.Session)
		if r.GetDeletedAt() != nil {
			s.ended[old.GetUserId()] = now
			continue
		}
		if r.GetData().UnmarshalTo(x) != nil {
			continue
		}
		for _, g := range groups(old) {
			if !slices.Contains(groups(x), g) {
				s.left[[2]string{x.GetUserId(), g}] = now
			}
		}
		s.latest[r.GetId()] = x
	}
}

// Left says when the databroker published that a person had left a group.
func (s *Sessions) Left(userID, group string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.left[[2]string{userID, group}]
	return t, ok
}

// Ended says when the databroker published that a person's session was gone.
func (s *Sessions) Ended(userID string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.ended[userID]
	return t, ok
}
