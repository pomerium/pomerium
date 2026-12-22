package code

import (
	"context"
	"fmt"

	"github.com/cenkalti/backoff/v4"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/storage"
)

type revoker struct {
	clientB databroker.ClientGetter
}

var _ Revoker = (*revoker)(nil)

func NewRevoker(client databroker.ClientGetter) Revoker {
	return &revoker{
		clientB: client,
	}
}

func (r *revoker) RevokeCode(ctx context.Context, codeID CodeID) error {
	_, err := storage.DeleteDataBrokerRecord(ctx, r.clientB.GetDataBrokerServiceClient(), "type.googleapis.com/session.SessionBindingRequest", string(codeID))
	return err
}

func (r *revoker) RevokeIdentityBinding(ctx context.Context, h *session.Handle, bindingID BindingID) error {
	rec, err := r.clientB.GetDataBrokerServiceClient().Get(ctx, &databroker.GetRequest{
		Type: "type.googleapis.com/session.IdentityBinding",
		Id:   string(bindingID),
	})
	if err != nil {
		return fmt.Errorf("failed to fetch identity binding : %w", err)
	}
	ib := session.IdentityBinding{}
	if err := rec.GetRecord().GetData().UnmarshalTo(&ib); err != nil {
		return fmt.Errorf("incompatible identity binding data : %w", err)
	}

	if ib.UserId != h.UserId {
		return fmt.Errorf("mismatched user on identity binding and session handle : %s vs %s", ib.UserId, h.UserId)
	}

	if _, err := storage.DeleteDataBrokerRecord(ctx, r.clientB.GetDataBrokerServiceClient(), "type.googleapis.com/session.IdentityBinding", string(bindingID)); err != nil {
		return fmt.Errorf("deleting identity binding : %w", err)
	}
	return nil
}

func (r *revoker) RevokeSessionBinding(ctx context.Context, h *session.Handle, bindingID BindingID) error {
	rec, err := r.clientB.GetDataBrokerServiceClient().Get(ctx, &databroker.GetRequest{
		Id:   string(bindingID),
		Type: "type.googleapis.com/session.SessionBinding",
	})
	if err != nil {
		return fmt.Errorf("failed to fetch session binding : %w", err)
	}
	sb := session.SessionBinding{}
	if err := rec.GetRecord().GetData().UnmarshalTo(&sb); err != nil {
		return fmt.Errorf("incompatible session binding data : %w", err)
	}

	if sb.UserId != h.UserId {
		return fmt.Errorf("mismatched user on session binding and session handle : %s vs %s", sb.UserId, h.UserId)
	}
	if _, err := storage.DeleteDataBrokerRecord(ctx, r.clientB.GetDataBrokerServiceClient(), "type.googleapis.com/session.SessionBinding", string(bindingID)); err != nil {
		return err
	}
	return nil
}

func (r *revoker) RevokeSessionBindingBySession(ctx context.Context, sessionID string) ([]*databroker.Record, error) {
	b := backoff.WithContext(backoff.NewExponentialBackOff(), ctx)
	recs, err := backoff.RetryWithData(func() ([]*databroker.Record, error) {
		return getSessionBindingBySession(ctx, r.clientB.GetDataBrokerServiceClient(), sessionID)
	}, b)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return []*databroker.Record{}, nil
	}
	for _, rec := range recs {
		rec.DeletedAt = timestamppb.Now()
	}
	_, err = r.clientB.GetDataBrokerServiceClient().Patch(ctx, &databroker.PatchRequest{
		Records: recs,
	})
	return recs, err
}
