package criteria

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

func TestSSHPublicKey(t *testing.T) {
	t.Parallel()

	key1, _ := base64.StdEncoding.DecodeString("AAAAC3NzaC1lZDI1NTE5AAAAIIeAQ7VbiYJdPaxsMYTW/q5QpqtyHMtHHRBUJOcQMaLE")

	t.Run("single ok", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_publickey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIeAQ7VbiYJdPaxsMYTW/q5QpqtyHMtHHRBUJOcQMaLE key-1'
`, []*databroker.Record{}, Input{SSH: InputSSH{PublicKey: key1}})
		require.NoError(t, err)
		assert.Equal(t, A{true, A{ReasonSSHPublickeyOK}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("single unauthorized", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_publickey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPzK2WQZ0NU52W8Bk/8po+4V4oUEdCklf3GtQmiYQB/9 key-2'
`, []*databroker.Record{}, Input{SSH: InputSSH{PublicKey: key1}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("multiple ok", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_publickey:
        - 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIeAQ7VbiYJdPaxsMYTW/q5QpqtyHMtHHRBUJOcQMaLE key-1'
        - 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPzK2WQZ0NU52W8Bk/8po+4V4oUEdCklf3GtQmiYQB/9 key-2'
`, []*databroker.Record{}, Input{SSH: InputSSH{PublicKey: key1}})
		require.NoError(t, err)
		assert.Equal(t, A{true, A{ReasonSSHPublickeyOK}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("multiple unauthorized", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_publickey:
      - 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPzK2WQZ0NU52W8Bk/8po+4V4oUEdCklf3GtQmiYQB/9 key-2'
      - 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMC+uqlilwtfsI5koXGKSBU4vQRZUrse8w4+ea9BsK2v key-3'
`, []*databroker.Record{}, Input{SSH: InputSSH{PublicKey: key1}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
}

func TestSSHUserCA(t *testing.T) {
	t.Parallel()

	newSigner := func(t *testing.T) ssh.Signer {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		signer, err := ssh.NewSignerFromKey(priv)
		require.NoError(t, err)
		return signer
	}
	authorizedKey := func(pk ssh.PublicKey) string {
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	}

	caSigner := newSigner(t)
	otherCA := newSigner(t)
	userKey := newSigner(t)

	newCert := func(t *testing.T, principals ...string) []byte {
		t.Helper()
		cert := &ssh.Certificate{
			Key:             userKey.PublicKey(),
			CertType:        ssh.UserCert,
			KeyId:           "user1",
			ValidPrincipals: principals,
			ValidBefore:     ssh.CertTimeInfinity,
		}
		require.NoError(t, cert.SignCert(rand.Reader, caSigner))
		return cert.Marshal()
	}
	user1cert := newCert(t, "user1")

	t.Run("single ok", func(t *testing.T) {
		res, err := evaluate(t, fmt.Sprintf(`
allow:
  and:
    - ssh_ca: '%s'
`, authorizedKey(caSigner.PublicKey())), []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user1",
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{true, A{ReasonSSHPublickeyOK}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("single unauthorized", func(t *testing.T) {
		res, err := evaluate(t, fmt.Sprintf(`
allow:
  and:
    - ssh_ca: '%s'
`, authorizedKey(otherCA.PublicKey())), []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user1",
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("wrong principal", func(t *testing.T) {
		res, err := evaluate(t, fmt.Sprintf(`
allow:
  and:
    - ssh_ca: '%s'
`, authorizedKey(caSigner.PublicKey())), []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user2",
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("not a cert", func(t *testing.T) {
		res, err := evaluate(t, fmt.Sprintf(`
allow:
  and:
    - ssh_ca: '%s'
`, authorizedKey(caSigner.PublicKey())), []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user1",
			PublicKey: userKey.PublicKey().Marshal(),
		}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("multiple ok", func(t *testing.T) {
		res, err := evaluate(t, fmt.Sprintf(`
allow:
  and:
    - ssh_ca:
        - '%s'
        - '%s'
`, authorizedKey(otherCA.PublicKey()), authorizedKey(caSigner.PublicKey())), []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user1",
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{true, A{ReasonSSHPublickeyOK}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
}
