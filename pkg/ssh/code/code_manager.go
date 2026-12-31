package code

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/tidwall/btree/v2"

	"github.com/pomerium/pomerium/pkg/databrokerutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
)

type Status struct {
	Code       string
	BindingKey string
	IssuedAt   time.Time
	ExpiresAt  time.Time
	State      session.SessionBindingRequestState
}

type codeManager struct {
	clientB          databroker.ClientGetter
	accessMu         *sync.RWMutex
	codeByExpiration *btree.Table[Status]
	codeTTL          time.Duration
}

var _ databrokerutil.SyncerHandler = (*codeManager)(nil)

func (c *codeManager) ClearRecords(_ context.Context) {
	c.accessMu.Lock()
	defer c.accessMu.Unlock()
	c.codeByExpiration.Clear()
}

func (c *codeManager) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient {
	return c.clientB.GetDataBrokerServiceClient()
}

func newCodeManager(
	client databroker.ClientGetter,
	codeTTL time.Duration,
) *codeManager {
	return &codeManager{
		clientB:  client,
		accessMu: &sync.RWMutex{},
		codeByExpiration: btree.NewTableOptions(btree.TableOptions[Status]{
			Compare: func(a, b Status) int {
				return cmp.Or(
					a.ExpiresAt.Compare(b.ExpiresAt),
					cmp.Compare(a.Code, b.Code),
					cmp.Compare(a.BindingKey, b.BindingKey),
				)
			},
		}),
		codeTTL: codeTTL,
	}
}

func (c *codeManager) GetByCodeID(codeID string) (Status, bool) {
	toFilter := []Status{}
	c.accessMu.RLock()
	for item := range c.codeByExpiration.All() {
		if item.Code == codeID {
			toFilter = append(toFilter, item)
		}
	}
	c.accessMu.RUnlock()

	if len(toFilter) == 0 {
		return Status{}, false
	}

	slices.SortFunc(toFilter, func(a, b Status) int {
		return a.IssuedAt.Compare(b.IssuedAt)
	})

	n := len(toFilter) - 1
	return toFilter[n], true
}

func (c *codeManager) clearExpiredLocked() {
	c.codeByExpiration.DrainOptions(Status{}, Status{ExpiresAt: time.Now().Add(-c.codeTTL)},
		btree.DrainOptions{NoReturn: true})
}

func (c *codeManager) UpdateRecords(ctx context.Context, _ uint64, records []*databroker.Record) {
	c.accessMu.Lock()
	defer c.accessMu.Unlock()
	c.clearExpiredLocked()
	for _, record := range records {
		codeID := record.GetId()

		s := &session.SessionBindingRequest{}
		if err := record.GetData().UnmarshalTo(s); err != nil {
			log.Err(err).
				Ctx(ctx).
				Str("component", "code-manager").
				Msg("UpdateRecords : failed to unmarshall session binding request")
			continue
		}
		c.codeByExpiration.Set(Status{
			Code:       codeID,
			BindingKey: s.GetKey(),
			IssuedAt:   s.GetCreatedAt().AsTime(),
			ExpiresAt:  s.GetExpiresAt().AsTime(),
			State:      s.State,
		})
	}
}
