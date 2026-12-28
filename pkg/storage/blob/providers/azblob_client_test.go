package providers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gocloud.dev/blob/azureblob"
)

func TestCredInfoNewClientContainerURL(t *testing.T) {
	t.Parallel()

	const svcURL = azureblob.ServiceURL("https://account.blob.core.windows.net/")
	credInfo := &credInfoT{CredType: credTypeSASViaNone}

	for _, tc := range []struct {
		name          string
		containerName azureblob.ContainerName
		expectURL     string
		expectErr     bool
	}{
		{name: "simple", containerName: "my-container", expectURL: "https://account.blob.core.windows.net/my-container"},
		{name: "root container", containerName: "$root", expectURL: "https://account.blob.core.windows.net/$root"},
		{name: "slash is escaped", containerName: "a/../b", expectURL: "https://account.blob.core.windows.net/a%2F..%2Fb"},
		{name: "empty", containerName: "", expectErr: true},
		{name: "dot", containerName: ".", expectErr: true},
		{name: "dot dot", containerName: "..", expectErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, err := credInfo.NewClient(svcURL, tc.containerName)
			if tc.expectErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expectURL, client.URL())
		})
	}
}
