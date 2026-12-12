package commands

import (
	"fmt"
	"time"

	pb "github.com/arkhe-os/arkhe/cmd/arkhe/api"
	"github.com/spf13/cobra"
)

func ShardCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "shard",
		Short: "Manage compute shards",
	}
	cmd.AddCommand(shardCreateCmd())
	cmd.AddCommand(shardListCmd())
	cmd.AddCommand(shardDestroyCmd())
	cmd.AddCommand(shardStatusCmd())
	return cmd
}

func shardCreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a new shard",
		Args:  cobra.ExactArgs(1),
		RunE:  shardCreateRun,
	}
	cmd.Flags().String("motor", "continental-mind", "motor type")
	cmd.Flags().String("substrate", "9001", "substrate ID")
	cmd.Flags().Bool("gpu", false, "request GPU acceleration")
	return cmd
}

func shardCreateRun(cmd *cobra.Command, args []string) error {
	name := args[0]
	motor, _ := cmd.Flags().GetString("motor")
	substrate, _ := cmd.Flags().GetString("substrate")
	gpu, _ := cmd.Flags().GetBool("gpu")

	ctx, cancel := contextTimeout(30 * time.Second)
	defer cancel()

	resp, err := ShardClient.CreateShard(ctx, &pb.CreateShardRequest{
		SubstrateId: substrate,
		Motor:       motor,
		Gpu:         gpu,
		Labels:      map[string]string{"name": name},
	})
	if err != nil {
		return fmt.Errorf("CreateShard: %w", err)
	}
	out := cmd.OutOrStdout()
	if isJSON(cmd) {
		return writeJSON(out, map[string]any{
			"ok":           true,
			"shard_id":     resp.ShardId,
			"substrate_id": resp.SubstrateId,
			"motor":        resp.Motor,
			"status":       resp.Status,
			"endpoint":     resp.Endpoint,
		})
	}
	fmt.Fprintf(out, "Shard %s created\n", resp.ShardId)
	fmt.Fprintf(out, "  Substrate: %s\n", resp.SubstrateId)
	fmt.Fprintf(out, "  Motor:     %s\n", resp.Motor)
	fmt.Fprintf(out, "  Status:    %s\n", resp.Status)
	fmt.Fprintf(out, "  Endpoint:  %s\n", resp.Endpoint)
	return nil
}

func shardListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all shards",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := contextTimeout(10 * time.Second)
			defer cancel()

			resp, err := ShardClient.ListShards(ctx, &pb.ListShardsRequest{})
			if err != nil {
				return fmt.Errorf("ListShards: %w", err)
			}
			out := cmd.OutOrStdout()
			if isJSON(cmd) {
				type shardItem struct {
					ShardID     string `json:"shard_id"`
					SubstrateID string `json:"substrate_id"`
					Motor       string `json:"motor"`
					Status      string `json:"status"`
					Endpoint    string `json:"endpoint"`
				}
				items := make([]shardItem, 0, len(resp.Shards))
				for _, s := range resp.Shards {
					items = append(items, shardItem{
						ShardID:     s.ShardId,
						SubstrateID: s.SubstrateId,
						Motor:       s.Motor,
						Status:      s.Status,
						Endpoint:    s.Endpoint,
					})
				}
				return writeJSON(out, map[string]any{
					"ok":     true,
					"shards": items,
				})
			}
			out := cmd.OutOrStdout()
			if len(resp.Shards) == 0 {
				fmt.Fprintln(out, "No shards.")
				return nil
			}
			fmt.Fprintf(out, "%-36s %-12s %-20s %-12s %s\n", "SHARD ID", "STATUS", "MOTOR", "SUBSTRATE", "ENDPOINT")
			for _, s := range resp.Shards {
				fmt.Fprintf(out, "%-36s %-12s %-20s %-12s %s\n", s.ShardId, s.Status, s.Motor, s.SubstrateId, s.Endpoint)
			}
			return nil
		},
	}
}

func shardDestroyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "destroy <shard-id>",
		Short: "Destroy a shard",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := contextTimeout(30 * time.Second)
			defer cancel()

			_, err := ShardClient.DestroyShard(ctx, &pb.DestroyShardRequest{ShardId: args[0]})
			if err != nil {
				return fmt.Errorf("DestroyShard: %w", err)
			}
			out := cmd.OutOrStdout()
			if isJSON(cmd) {
				return writeJSON(out, map[string]any{
					"ok":       true,
					"shard_id": args[0],
					"status":   "destroyed",
				})
			}
			fmt.Fprintf(out, "Shard %s destroyed\n", args[0])
			return nil
		},
	}
}

func shardStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status <shard-id>",
		Short: "Get shard health and coherence",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := contextTimeout(10 * time.Second)
			defer cancel()

			resp, err := ShardClient.GetShardStatus(ctx, &pb.GetShardStatusRequest{ShardId: args[0]})
			if err != nil {
				return fmt.Errorf("GetShardStatus: %w", err)
			}
			out := cmd.OutOrStdout()
			if isJSON(cmd) {
				return writeJSON(out, map[string]any{
					"ok":             true,
					"shard_id":       resp.ShardId,
					"status":         resp.Status,
					"uptime_seconds": resp.UptimeSeconds,
					"coherence":      resp.Coherence,
				})
			}
			fmt.Fprintf(out, "Shard:    %s\n", resp.ShardId)
			fmt.Fprintf(out, "Status:   %s\n", resp.Status)
			fmt.Fprintf(out, "Uptime:   %ds\n", resp.UptimeSeconds)
			fmt.Fprintf(out, "\u03bb\u2082:     %.4f\n", resp.Coherence)
			return nil
		},
	}
}
