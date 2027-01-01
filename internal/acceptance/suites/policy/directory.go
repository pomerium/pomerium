package policy

import (
	"context"
	"net/http"
	"path"
	"slices"
	"sync"
	"time"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/datasource/pkg/directory/keycloak"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

const syncClient = "directory-sync"

// A Directory reads Keycloak with the provider Console uses and writes the same
// records. The schedule and the writer are ours, so it stands in for Console's
// directory sync and does not test it.
type Directory struct {
	provider *keycloak.Provider
	client   databroker.DataBrokerServiceClient
	users    map[string]directory.User

	mu   sync.Mutex
	left map[[2]string]time.Time
}

// NewDirectory creates a Keycloak client that may read users and groups.
func NewDirectory(ctx context.Context, k *Keycloak) (*Directory, error) {
	type named struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	h, err := k.call(ctx, http.MethodPost, "/clients", map[string]any{
		"clientId": syncClient, "secret": syncClient, "serviceAccountsEnabled": true, "publicClient": false, "standardFlowEnabled": false,
	}, nil)
	if err != nil {
		return nil, err
	}
	var account named
	if _, err := k.call(ctx, http.MethodGet, "/clients/"+path.Base(h.Get("Location"))+"/service-account-user", nil, &account); err != nil {
		return nil, err
	}
	var management, roles []named
	if _, err := k.call(ctx, http.MethodGet, "/clients?clientId=realm-management", nil, &management); err != nil {
		return nil, err
	}
	if _, err := k.call(ctx, http.MethodGet, "/clients/"+management[0].ID+"/roles", nil, &roles); err != nil {
		return nil, err
	}
	wanted := slices.DeleteFunc(roles, func(r named) bool {
		return !slices.Contains([]string{"view-users", "query-groups", "query-users"}, r.Name)
	})
	if _, err := k.call(ctx, http.MethodPost, "/users/"+account.ID+"/role-mappings/clients/"+management[0].ID, wanted, nil); err != nil {
		return nil, err
	}
	cc, err := dialDatabroker(ctx)
	if err != nil {
		return nil, err
	}
	return &Directory{
		provider: keycloak.New(keycloak.WithURL(keycloakOrigin), keycloak.WithRealm("pomerium-e2e"),
			keycloak.WithClientID(syncClient), keycloak.WithClientSecret(syncClient), keycloak.WithHTTPClient(keycloakClient)),
		client: databroker.NewDataBrokerServiceClient(cc),
		left:   map[[2]string]time.Time{},
	}, nil
}

// Sync copies the directory once. It writes only what changed.
func (d *Directory) Sync(ctx context.Context) error {
	groups, users, err := d.provider.GetDirectory(ctx)
	if err != nil {
		return err
	}
	names := map[string]string{}
	var records []*databroker.Record
	for _, g := range groups {
		names[g.ID] = g.Name
		if d.users == nil {
			records = append(records, record(directory.GroupRecordType, g.ID, map[string]any{"id": g.ID, "name": g.Name}))
		}
	}
	after := map[string]directory.User{}
	for _, u := range users {
		after[u.ID] = u
		if old, ok := d.users[u.ID]; ok && slices.Equal(old.GroupIDs, u.GroupIDs) {
			continue
		}
		ids := make([]any, len(u.GroupIDs))
		for i, id := range u.GroupIDs {
			ids[i] = id
		}
		records = append(records, record(directory.UserRecordType, u.ID, map[string]any{"id": u.ID, "email": u.Email, "display_name": u.DisplayName, "group_ids": ids}))
	}
	if _, err := d.client.Put(ctx, &databroker.PutRequest{Records: records}); err != nil {
		return err
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, old := range d.users {
		for _, g := range old.GroupIDs {
			if !slices.Contains(after[id].GroupIDs, g) {
				d.left[[2]string{id, names[g]}] = now
			}
		}
	}
	d.users = after
	return nil
}

// Follow syncs on a schedule until the context ends.
func (d *Directory) Follow(ctx context.Context, every time.Duration, failed func(error)) {
	for sleep(ctx, every) == nil {
		if err := d.Sync(ctx); err != nil && ctx.Err() == nil {
			failed(err)
		}
	}
}

// Left says when a person's record without the group had been written.
func (d *Directory) Left(userID, group string) (time.Time, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	t, ok := d.left[[2]string{userID, group}]
	return t, ok
}
