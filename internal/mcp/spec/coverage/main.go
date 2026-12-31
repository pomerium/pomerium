// Command coverage serves the documents of package spec, with notes in the margin
// about the tests that cite their requirements. Run it in the directory of the package.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pomerium/pomerium/internal/mcp/spec"
	"github.com/pomerium/pomerium/internal/testutil/spectest/coverage"
)

func main() {
	port := flag.Int("port", 8414, "the port of localhost to serve at")
	flag.Parse()

	if err := site(".").Serve(*port); err != nil {
		fmt.Fprintln(os.Stderr, "coverage:", err)
		os.Exit(1)
	}
}

// site returns the pages of package spec, which is in dir.
func site(dir string) coverage.Site {
	return coverage.Site{
		Documents: spec.Documents(),
		Package:   "github.com/pomerium/pomerium/internal/mcp/spec",
		Dir:       dir,
		Tests:     filepath.Join(dir, ".."),
		Why:       spec.Why,
		Original:  spec.Original,
		Refers:    spec.Refers,
	}
}
