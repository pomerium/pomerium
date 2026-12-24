package directory_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/pomerium/pomerium/internal/directory"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/storage"
)

func TestDecodeStoredRecords(t *testing.T) {
	t.Parallel()

	const storedUser = `{
		"type": "pomerium.io/DirectoryUser",
		"id": "u1",
		"data": {
			"@type": "type.googleapis.com/google.protobuf.Struct",
			"value": {"id":"u1","group_ids":["g1","g2"],"display_name":"User 1","email":"u1@example.com"}
		}
	}`
	const storedGroup = `{
		"type": "pomerium.io/DirectoryGroup",
		"id": "g1",
		"data": {
			"@type": "type.googleapis.com/google.protobuf.Struct",
			"value": {"id":"g1","name":"Group 1","email":"g1@example.com"}
		}
	}`

	var userRecord, groupRecord databroker.Record
	require.NoError(t, protojson.Unmarshal([]byte(storedUser), &userRecord))
	require.NoError(t, protojson.Unmarshal([]byte(storedGroup), &groupRecord))
	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier(&userRecord, &groupRecord))

	u, err := storage.GetDataBrokerObjectViaJSON[directory.User](ctx, directory.UserRecordType, "u1", 0)
	require.NoError(t, err)
	assert.Equal(t, &directory.User{
		ID:          "u1",
		GroupIDs:    []string{"g1", "g2"},
		DisplayName: "User 1",
		Email:       "u1@example.com",
	}, u)

	g, err := storage.GetDataBrokerObjectViaJSON[directory.Group](ctx, directory.GroupRecordType, "g1", 0)
	require.NoError(t, err)
	assert.Equal(t, &directory.Group{ID: "g1", Name: "Group 1", Email: "g1@example.com"}, g)
}

func TestJSON(t *testing.T) {
	t.Parallel()

	for _, v := range []any{directory.User{}, directory.Group{}} {
		got, err := json.Marshal(v)
		require.NoError(t, err)
		assert.Equal(t, `{}`, string(got))
	}
}
