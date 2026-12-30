package hpke

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSeal(t *testing.T) {
	k1, err := GeneratePrivateKey()
	require.NoError(t, err)
	k2, err := GeneratePrivateKey()
	require.NoError(t, err)
	k3, err := GeneratePrivateKey()
	require.NoError(t, err)

	sealed, err := Seal(k1, k2.PublicKey(), []byte("HELLO WORLD"))
	assert.NoError(t, err)
	assert.NotEmpty(t, sealed)

	message, err := Open(k2, k1.PublicKey(), sealed)
	assert.NoError(t, err)
	assert.Equal(t, []byte("HELLO WORLD"), message)

	// Opening with the wrong sender public key must fail Auth mode authentication.
	_, err = Open(k2, k3.PublicKey(), sealed)
	assert.Error(t, err)
}

func TestDerivePrivateKey(t *testing.T) {
	k1a := DerivePrivateKey([]byte("KEY 1"))
	k1b := DerivePrivateKey([]byte("KEY 1"))
	k2 := DerivePrivateKey([]byte("KEY 2"))

	assert.Equal(t, k1a.String(), k1b.String())
	assert.NotEqual(t, k1a.String(), k2.String())
}

// TestWireCompatibility verifies exact key derivation and Auth mode decryption
// compatibility against vectors produced by cloudflare/circl.
func TestWireCompatibility(t *testing.T) {
	k1 := DerivePrivateKey([]byte("KEY 1"))
	k2 := DerivePrivateKey([]byte("KEY 2"))

	assert.Equal(t, "Y1jcPrb1ZRUnE9sSxDN4FXkEMraJ5u/Q6hmyZuahVWc", k1.String())
	assert.Equal(t, "ZJk4S88eTKRC_6ChnBGtOtLeicTwlpkaIdzp31lovRw", k1.PublicKey().String())
	assert.Equal(t, "y6Od+O94npZiphbhWlzmwsdMqYV7gtyiMVqT3/SErCk", k2.String())
	assert.Equal(t, "vBSp3Dg4yuCvZkSk7QO4N2pbP4yGoG5an1wYll6eoQ0", k2.PublicKey().String())

	sealed, err := base64.RawURLEncoding.DecodeString("JFj-nxMUl9WZ1QH8npBM8pIaj9rjgyzIHEv1_inMWl_Etr95ifWoSstfBLvdpBa2el4j4vfQnab7dBs")
	require.NoError(t, err)
	plaintext, err := Open(k2, k1.PublicKey(), sealed)
	require.NoError(t, err)
	assert.Equal(t, []byte("HELLO WORLD"), plaintext)

	v1Query, err := url.ParseQuery("pomerium_hpke_query=TAB6P7AOP-pMhSm4n7dp5ILoNSG0u06KZqAzxhaGA0m1MLSnI2Db4451ClG1OtVc9_Lem8dTiwO7&pomerium_hpke_sender_pub=ZJk4S88eTKRC_6ChnBGtOtLeicTwlpkaIdzp31lovRw")
	require.NoError(t, err)
	pub, vals, err := DecryptURLValues(k2, v1Query)
	require.NoError(t, err)
	assert.True(t, pub.Equals(k1.PublicKey()))
	assert.Equal(t, url.Values{"a": {"1"}, "b": {"two"}}, vals)

	v2Query, err := url.ParseQuery("k=ZJk4S88eTKRC_6ChnBGtOtLeicTwlpkaIdzp31lovRw&q=RsM9i_8KJnlue3KZD2zMZd_K3NAp9IolgNd8HEzk5iKQNNUXGJ0679uxD4XEwpkzzihOggaddS-aS9ay7PsSpSvR9QoDVw")
	require.NoError(t, err)
	pub, vals, err = DecryptURLValues(k2, v2Query)
	require.NoError(t, err)
	assert.True(t, pub.Equals(k1.PublicKey()))
	assert.Equal(t, url.Values{"a": {"1"}, "b": {"two"}}, vals)
}
