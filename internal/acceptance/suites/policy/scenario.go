// Package policy tests access decisions through a running Pomerium: real
// sign-in, real proxies and an application that verifies who it was told is
// asking. It never looks at how Pomerium reached a decision.
package policy

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"gopkg.in/yaml.v3"
)

// Answers say what a person should get from each application.
type Answers map[string]string

// Answers a scenario can expect.
const (
	Allow  = "allow"
	Refuse = "refuse"
)

// A Scenario is a set of applications, the rule for each in both languages, and
// the people who use them.
type Scenario struct {
	Name string
	Apps map[string]App
	// DataSources go into the configuration as they are. Only a Pomerium that
	// has CEL knows them.
	DataSources []map[string]any `yaml:"data_sources"`
	People      map[string]Person
}

// An App is one route.
type App struct {
	PPL any
	CEL any
}

// A Person is a new Keycloak user.
type Person struct {
	Groups []string
	// SignedOut people have no account and no session.
	SignedOut bool `yaml:"signed_out"`
	// Directory lists the groups in the person's directory record. Without it
	// there is no record.
	Directory []any
	// Leaves is a group the person is removed from.
	Leaves string
	// Does is another change: SignsOut, IsDisabled or IsDeleted.
	Does string
	// Within replaces the usual deadline.
	Within        time.Duration
	Before, After Answers
}

// What can happen to a person besides leaving a group. A session that ended
// must be useless to anyone who kept its cookie.
const (
	SignsOut   = "sign-out"
	IsDisabled = "disable"
	IsDeleted  = "delete"
)

func (p Person) changes() bool { return p.Leaves != "" || p.Does != "" }

// Load reads a scenario.
func (s *Scenario) Load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	return dec.Decode(s)
}

// Origin is the address of an application.
func Origin(app string) string { return "https://" + app + ".localhost.pomerium.io:8443" }

// WriteConfig adds the scenario's routes to pomerium.yaml and writes the result
// where compose.yaml looks for a configuration of that name.
func (s *Scenario) WriteConfig(name, language string) error {
	raw, err := os.ReadFile("pomerium.yaml")
	if err != nil {
		return err
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	routes := []any{
		map[string]any{
			"from":                                Origin("authenticate"),
			"to":                                  "https://authenticate:8443",
			"tls_server_name":                     "authenticate.localhost.pomerium.io",
			"tls_custom_ca_file":                  "/certs/ca.crt",
			"allow_public_unauthenticated_access": true,
		},
	}
	for _, name := range slices.Sorted(maps.Keys(s.Apps)) {
		rule := map[string]any{"ppl": s.Apps[name].PPL, "cel": s.Apps[name].CEL}[language]
		if rule == nil {
			return fmt.Errorf("%s has no rule in %q", name, language)
		}
		routes = append(routes, map[string]any{
			"from":                Origin(name),
			"to":                  "http://recorder:9000",
			"policy":              rule,
			"set_request_headers": map[string]string{HeaderApp: name},
		})
	}
	cfg["routes"] = routes
	if len(s.DataSources) > 0 {
		cfg["data_sources"] = s.DataSources
	}
	raw, err = yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(GenDir, name+".yaml"), raw, 0o644)
}
