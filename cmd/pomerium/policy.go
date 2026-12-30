package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/envoy/files"
	"github.com/pomerium/pomerium/pkg/policy/engine"
)

func policyCommand(configFile *string) *cobra.Command {
	load := func(ctx context.Context) (*config.Options, error) {
		src, err := config.NewFileOrEnvironmentSource(ctx, *configFile, files.Lockfile().Version)
		if err != nil {
			return nil, err
		}
		return src.GetConfig().Options, nil
	}
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Check the policy of every route and print its rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			options, err := load(cmd.Context())
			if err != nil {
				return err
			}
			return checkPolicy(cmd.OutOrStdout(), options)
		},
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "explain ROUTE REQUEST.json",
		Short: "Say why a route allows or refuses a sample request",
		Long: `Say why a route allows or refuses a sample request.

The sample uses the names that policies use, except that each group has its ID
and its name together. Leave out "user" for a request
that is not signed in, and leave a source out of "data" if it has no record.`,
		Example: `  pomerium policy explain https://app.example.com request.json

  {
    "user": {"id": "1", "email": "a@example.com", "groups": [{"id": "00g1", "name": "engineering"}]},
    "device": {"approved": true},
    "http": {"method": "GET", "path": "/"},
    "source": {"ip": "10.0.0.1"},
    "data": {"hr": {"employed": true}},
    "now": "2027-01-04T09:00:00Z"
  }`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			options, err := load(cmd.Context())
			if err != nil {
				return err
			}
			f, err := os.Open(args[1])
			if err != nil {
				return err
			}
			defer f.Close()
			return explainPolicy(cmd.Context(), cmd.OutOrStdout(), options, args[0], f)
		},
	})
	return cmd
}

func checkPolicy(w io.Writer, options *config.Options) error {
	compiler, err := config.NewPolicyCompiler(options.DataSources)
	if err != nil {
		return err
	}
	for route := range options.GetAllPolicies() {
		policy, err := route.Compile(compiler, options.AddDefaultClientCertificateRule())
		if err != nil {
			return fmt.Errorf("%s: %w", route.From, err)
		}
		rules := engine.Describe(policy.Route)
		if policy.UpstreamTunnel != nil {
			rules += "SSH clients that open the upstream tunnel:\n" + engine.Describe(policy.UpstreamTunnel)
		}
		fmt.Fprintf(w, "%s\n%s\n", route.From, rules)
	}
	return nil
}
