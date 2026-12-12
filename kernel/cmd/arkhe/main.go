package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/arkhe-os/arkhe/cmd/arkhe/commands"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

var oracleAddr string

func main() {
	rootCmd := &cobra.Command{
		Use:           "arkhe-oracle-helper",
		Short:         "ARKHE Oracle Daemon Helper (invoked by `arkhe oracle`)",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Name() == "help" || cmd.Name() == "completion" || cmd.Name() == "__complete" || cmd.Name() == "self-complete" {
				return nil
			}
			conn, err := grpc.Dial(oracleAddr,
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			if err != nil {
				return fmt.Errorf("connect to oracle (%s): %w — verify the oracle daemon is running and check --oracle", oracleAddr, err)
			}
			commands.InitClients(conn)
			return nil
		},
	}
	rootCmd.PersistentFlags().StringVar(&oracleAddr, "oracle", "localhost:50051", "oracle daemon address")
	rootCmd.PersistentFlags().BoolVar(&commands.JSONOutput, "json", false, "output structured JSON")

	rootCmd.AddCommand(commands.ShardCmd())
	rootCmd.AddCommand(commands.PortalCmd())
	rootCmd.AddCommand(commands.SelfCompleteCmd())

	if err := rootCmd.Execute(); err != nil {
		if commands.JSONOutput {
			payload, _ := json.MarshalIndent(map[string]any{
				"ok":    false,
				"error": err.Error(),
			}, "", "  ")
			fmt.Fprintln(os.Stderr, string(payload))
		} else {
			fmt.Fprintf(os.Stderr, "arkhe-oracle-helper: %v\n", err)
		}
		os.Exit(1)
	}
}
