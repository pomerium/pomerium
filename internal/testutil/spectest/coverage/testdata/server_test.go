package testdata

import (
	"testing"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
	"github.com/pomerium/pomerium/internal/testutil/spectest/coverage/testdata/spec/rfc1"
)

func TestServer(t *testing.T) {
	spectest.Covers(t, rfc1.ServerAnswer, rfc1.ServerNot)
	spectest.Deviates(t, rfc1.ServerNot, "ENG-1", "it waits for an hour", nil)
	spectest.Deviates(t, rfc1.ErrorCode, "", "it has none", nil)
}
