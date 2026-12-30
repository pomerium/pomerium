package config

import (
	"fmt"
	"maps"

	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/policy/engine"
)

// A DataSource makes the records of an external data source available to CEL
// policy as data.<Name>.
type DataSource struct {
	Name       string `mapstructure:"name" yaml:"name"`
	RecordType string `mapstructure:"record_type" yaml:"record_type,omitempty"`
	// ForeignKey is the field of the request, session or user that holds the
	// record ID, for example "user.id".
	ForeignKey string `mapstructure:"foreign_key" yaml:"foreign_key,omitempty"`
	// Connector selects a built-in join instead of a record type and foreign key.
	Connector string `mapstructure:"connector" yaml:"connector,omitempty"`
	// Schema maps field names to types. Without it, fields are checked when read.
	Schema map[string]string `mapstructure:"schema" yaml:"schema,omitempty"`
}

func dataSourcesToProto(src []DataSource) []*configpb.Settings_DataSource {
	var out []*configpb.Settings_DataSource
	for _, s := range src {
		out = append(out, &configpb.Settings_DataSource{
			Name:       s.Name,
			RecordType: s.RecordType,
			ForeignKey: s.ForeignKey,
			Connector:  s.Connector,
			Schema:     maps.Clone(s.Schema),
		})
	}
	return out
}

// DataSourcesFromProto converts data sources from their protobuf form.
func DataSourcesFromProto(src []*configpb.Settings_DataSource) []DataSource {
	out := make([]DataSource, len(src))
	for i, s := range src {
		out[i] = DataSource{
			Name:       s.GetName(),
			RecordType: s.GetRecordType(),
			ForeignKey: s.GetForeignKey(),
			Connector:  s.GetConnector(),
			Schema:     maps.Clone(s.GetSchema()),
		}
	}
	return out
}

// NewPolicyCompiler creates a policy compiler for a set of data sources.
func NewPolicyCompiler(sources []DataSource) (*engine.Compiler, error) {
	compiled := make([]engine.DataSource, len(sources))
	for i, src := range sources {
		var err error
		if compiled[i], err = src.compile(); err != nil {
			return nil, err
		}
	}
	return engine.NewCompiler(compiled...)
}

func (s DataSource) compile() (engine.DataSource, error) {
	out := engine.DataSource{Name: s.Name, Schema: s.Schema}
	switch s.Connector {
	case "":
		if s.RecordType == "" {
			return out, fmt.Errorf("data source %q: record_type is required", s.Name)
		}
		if err := engine.CheckForeignKey(s.ForeignKey); err != nil {
			return out, fmt.Errorf("data source %q: %w", s.Name, err)
		}
		out.Resolve = engine.ForeignKey(s.RecordType, s.ForeignKey)
	case "fleetdm":
		out.Resolve = engine.FleetDM
	default:
		return out, fmt.Errorf("data source %q: unknown connector %q", s.Name, s.Connector)
	}
	return out, nil
}
