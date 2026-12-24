package sessions

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/pomerium/pomerium/pkg/databrokerutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

var sessionTypeURL = protoutil.GetTypeURL(new(session.Session))

// CurrentUsers returns a list of users active within the current UTC day
func CurrentUsers(
	ctx context.Context,
	client databroker.DataBrokerServiceClient,
) ([]string, error) {
	//nolint:dogsled
	records, _, _, _, err := databrokerutil.InitialSync(ctx, client, &databroker.SyncLatestRequest{
		Type: sessionTypeURL,
	})
	if err != nil {
		return nil, fmt.Errorf("fetching sessions: %w", err)
	}

	users := make(map[string]struct{})
	utcNow := time.Now().UTC()
	threshold := time.Date(utcNow.Year(), utcNow.Month(), utcNow.Day(), 0, 0, 0, 0, time.UTC)

	for _, record := range records {
		var s session.Session
		err := record.GetData().UnmarshalTo(&s)
		if err != nil {
			return nil, fmt.Errorf("unmarshaling session: %w", err)
		}
		if s.UserId == "" { // session creation is in progress
			continue
		}
		if s.AccessedAt == nil {
			continue
		}
		if s.AccessedAt.AsTime().Before(threshold) {
			continue
		}
		users[s.UserId] = struct{}{}
	}

	return slices.AppendSeq([]string{}, maps.Keys(users)), nil
}
