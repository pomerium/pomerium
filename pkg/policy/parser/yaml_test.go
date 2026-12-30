package parser

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUnquotedNegation(t *testing.T) {
	for _, src := range []string{
		"deny: ! device.approved",
		"deny: !device.approved",
		"deny: !!device.approved",
		"deny:\n  ! device.approved",
		"deny:   &x ! device.approved",
		"- allow: user.authenticated\n- deny: ! device.approved",
		"{deny: ! device.approved}",
		"- deny: ! >\n    device.approved",
		"- deny: ! 'device.approved'",
		"é: 1\nx: {é: 2, deny: ! device.approved}",
	} {
		assert.ErrorContains(t, CheckYAML([]byte(src)), "quote the deny expression", src)
		_, err := ParseYAML(strings.NewReader(src))
		assert.Error(t, err, src)
	}
	for _, src := range []string{
		`deny: "!device.approved"`,
		`deny: '! device.approved'`,
		"deny: |\n  ! device.approved",
		"deny: >-\n  !device.approved",
		"deny:\n  \"!device.approved\"",
		"allow: user.id != 'a'",
		"deny: !!str device.approved",
		"allow: {and: [{accept: true}]}",
	} {
		_, err := ParseYAML(strings.NewReader(src))
		assert.NoError(t, err, src)
	}
}

func TestCheckYAMLAcrossLines(t *testing.T) {
	t.Parallel()

	for _, src := range []string{
		"deny: !\n  device.approved\n", "deny: ! \n  device.approved\n", "deny:\n  !\n  device.approved\n",
		"deny: ! # negate\n  device.approved\n", "deny: &a\t! device.approved\n", "deny: &a\n  ! device.approved\n",
		"deny: &a # note\n  ! device.approved\n", "deny: !\tdevice.approved\n", "x: &a !\n  device.approved\ndeny: *a\n",
		"- allow: &d deny\n- *d: ! device.approved\n",
	} {
		assert.Error(t, CheckYAML([]byte(src)), src)
	}
	for _, src := range []string{"deny: &a\n  device.approved\n", "deny: &a \"!device.approved\"\n", "deny: |\n  !device.approved\n", "deny: >-\n  !a\n"} {
		assert.NoError(t, CheckYAML([]byte(src)), src)
	}
}
