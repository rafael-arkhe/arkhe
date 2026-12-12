package commands

import (
	"fmt"

	pb "github.com/arkhe-os/arkhe/cmd/arkhe/api"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
)

var (
	ShardClient  pb.ShardServiceClient
	PortalClient pb.PortalServiceClient
)

func InitClients(conn *grpc.ClientConn) {
	ShardClient = pb.NewShardServiceClient(conn)
	PortalClient = pb.NewPortalServiceClient(conn)
}

func wrapOracleError(cmd *cobra.Command, rpc string, err error) error {
	addr := "localhost:50051"
	if cmd != nil {
		if flagVal, flagErr := cmd.Flags().GetString("oracle"); flagErr == nil && flagVal != "" {
			addr = flagVal
		}
	}
	return fmt.Errorf("%s failed (oracle %s): %w — verify that the oracle daemon is running and check the --oracle flag", rpc, addr, err)
}
