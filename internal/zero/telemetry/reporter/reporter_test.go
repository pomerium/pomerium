package reporter

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_getResource(t *testing.T) {
	t.Parallel()

	r := getResource()
	var ks []string
	for _, attr := range r.Attributes() {
		ks = append(ks, string(attr.Key))
	}
	assert.Contains(t, ks, "pomerium.config.version")
	assert.Contains(t, ks, "pomerium.envoy.version")
	assert.Contains(t, ks, "pomerium.mcp.version")
	assert.Contains(t, ks, "pomerium.ssh.version")
}
