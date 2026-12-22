package main

import (
	"fmt"

	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/envoy/files"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/storage/bucket"
	"github.com/pomerium/pomerium/pkg/storage/file"
	"github.com/pomerium/pomerium/pkg/storage/postgres"
)

func buildImportStorageCommand(configFile *string) *cobra.Command {
	var fromType, from string
	cmd := &cobra.Command{
		Use:   "import-storage",
		Short: "Copy every databroker record from a file or postgres store into the empty bucket that the configuration names",
		Long:  "Stop every Pomerium replica first. The import refuses a bucket that already holds records.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			src, err := config.NewFileOrEnvironmentSource(ctx, *configFile, files.Lockfile().Version)
			if err != nil {
				return err
			}
			options := src.GetConfig().Options
			if options.DataBroker.StorageType != config.StorageBucketName {
				return fmt.Errorf("databroker_storage_type must be %q", config.StorageBucketName)
			}
			sharedKey, err := options.GetSharedKey()
			if err != nil {
				return err
			}
			uri, err := options.DataBroker.GetStorageConnectionString()
			if err != nil {
				return err
			}

			var old storage.Backend
			switch fromType {
			case config.StorageFileName:
				old = file.New(noop.NewTracerProvider(), from)
			case config.StoragePostgresName:
				old = postgres.New(ctx, from)
			default:
				return fmt.Errorf("--from-type must be %q or %q", config.StorageFileName, config.StoragePostgresName)
			}
			defer old.Close()

			dst, err := bucket.Open(ctx, noop.NewTracerProvider(), uri, sharedKey)
			if err != nil {
				return err
			}
			defer dst.Close()

			n, err := bucket.Import(ctx, old, dst)
			fmt.Fprintf(cmd.OutOrStdout(), "imported %d records\n", n)
			return err
		},
	}
	cmd.Flags().StringVar(&fromType, "from-type", "", "the old databroker_storage_type: file or postgres")
	cmd.Flags().StringVar(&from, "from", "", "the old databroker_storage_connection_string")
	return cmd
}
