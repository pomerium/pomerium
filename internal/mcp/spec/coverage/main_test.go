package main

import (
	"testing"

	"github.com/pomerium/pomerium/internal/testutil/spectest/coverage"
)

func TestSite(t *testing.T) {
	t.Parallel()
	coverage.TestSite(t, site(".."))
}
