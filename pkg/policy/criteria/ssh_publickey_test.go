package criteria

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

func TestSSHPublicKey(t *testing.T) {
	t.Parallel()

	key1, _ := base64.StdEncoding.DecodeString("AAAAC3NzaC1lZDI1NTE5AAAAIIeAQ7VbiYJdPaxsMYTW/q5QpqtyHMtHHRBUJOcQMaLE")
	key2, _ := base64.StdEncoding.DecodeString("AAAAC3NzaC1lZDI1NTE5AAAAIPzK2WQZ0NU52W8Bk/8po+4V4oUEdCklf3GtQmiYQB/9")
	key3, _ := base64.StdEncoding.DecodeString("AAAAC3NzaC1lZDI1NTE5AAAAIMC+uqlilwtfsI5koXGKSBU4vQRZUrse8w4+ea9BsK2v")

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

	// unusual configurations
	t.Run("denylist", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  not:
    - ssh_publickey:
      - 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPzK2WQZ0NU52W8Bk/8po+4V4oUEdCklf3GtQmiYQB/9 key-2'
      - 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMC+uqlilwtfsI5koXGKSBU4vQRZUrse8w4+ea9BsK2v key-3'
`, []*databroker.Record{}, Input{SSH: InputSSH{PublicKey: key1}})
		require.NoError(t, err)
		assert.Equal(t, A{true, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("denylist separate", func(t *testing.T) {
		ppl := `
allow:
  not:
    - ssh_publickey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPzK2WQZ0NU52W8Bk/8po+4V4oUEdCklf3GtQmiYQB/9 key-2'
    - ssh_publickey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMC+uqlilwtfsI5koXGKSBU4vQRZUrse8w4+ea9BsK2v key-3'
`
		{
			res, err := evaluate(t, ppl, []*databroker.Record{}, Input{SSH: InputSSH{PublicKey: key1}})
			require.NoError(t, err)
			assert.Equal(t, A{true, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
			assert.Equal(t, A{false, A{}}, res["deny"])
		}
		{
			res, err := evaluate(t, ppl, []*databroker.Record{}, Input{SSH: InputSSH{PublicKey: key2}})
			require.NoError(t, err)
			assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
			assert.Equal(t, A{false, A{}}, res["deny"])
		}
		{
			res, err := evaluate(t, ppl, []*databroker.Record{}, Input{SSH: InputSSH{PublicKey: key3}})
			require.NoError(t, err)
			assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
			assert.Equal(t, A{false, A{}}, res["deny"])
		}
	})
}

func TestSSHUserCA(t *testing.T) {
	t.Parallel()

	user1key, _ := base64.StdEncoding.DecodeString(
		"AAAAC3NzaC1lZDI1NTE5AAAAICsM4MhgP+SBLLofK2r94X5iFB39TBAn4WndkqP8MWp7",
	)
	user1cert, _ := base64.StdEncoding.DecodeString(
		"AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAII+SC9WA63DuQkQq" +
			"niAAuY7HPHKI20Oa8CQexCzxtP+fAAAAICsM4MhgP+SBLLofK2r94X5iFB39TBAn4Wnd" +
			"kqP8MWp7AAAAAAAAAAAAAAABAAAABXVzZXIxAAAACQAAAAV1c2VyMQAAAAAAAAAA////" +
			"//////8AAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1p" +
			"dC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAA" +
			"AAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAMwAA" +
			"AAtzc2gtZWQyNTUxOQAAACDxiZ1fA4uwtedvsy6UVwGOF1YGrYZri+E2Fe/1H/dY2gAA" +
			"AFMAAAALc3NoLWVkMjU1MTkAAABAnagqsY4yaGjLVlOioK9ndKnDaA9c7L9HcqupbRWZ" +
			"NsSaiUUwTVexRNc6Z5Bfo2tExA6qiWOcqGiG72eM9txwAA==",
	)

	t.Run("single ok", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_ca: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPGJnV8Di7C152+zLpRXAY4XVgathmuL4TYV7/Uf91ja ca_user_key'
`, []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user1",
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{true, A{ReasonSSHPublickeyOK}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("single unauthorized", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_ca: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJjxHDM2CpDj4QfY5NxhDPQaOtAebNXzzFsn61kX0LCF other_key'
`, []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user1",
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("not a cert", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_ca: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJjxHDM2CpDj4QfY5NxhDPQaOtAebNXzzFsn61kX0LCF other_key'
`, []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user1",
			PublicKey: user1key,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("multiple ok", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_ca:
        - 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJjxHDM2CpDj4QfY5NxhDPQaOtAebNXzzFsn61kX0LCF other_key'
        - 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPGJnV8Di7C152+zLpRXAY4XVgathmuL4TYV7/Uf91ja ca_user_key'
`, []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user1",
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{true, A{ReasonSSHPublickeyOK}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("principal mismatch", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_ca: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPGJnV8Di7C152+zLpRXAY4XVgathmuL4TYV7/Uf91ja ca_user_key'
`, []*databroker.Record{}, Input{SSH: InputSSH{
			Username:  "user2",
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
	t.Run("empty username", func(t *testing.T) {
		res, err := evaluate(t, `
allow:
  and:
    - ssh_ca: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPGJnV8Di7C152+zLpRXAY4XVgathmuL4TYV7/Uf91ja ca_user_key'
`, []*databroker.Record{}, Input{SSH: InputSSH{
			PublicKey: user1cert,
		}})
		require.NoError(t, err)
		assert.Equal(t, A{false, A{ReasonSSHPublickeyUnauthorized}, M{}}, res["allow"])
		assert.Equal(t, A{false, A{}}, res["deny"])
	})
}
