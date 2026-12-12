package commands

import (
	"encoding/json"
	"fmt"
	"io"

	pb "github.com/arkhe-os/arkhe/cmd/arkhe/api"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
)

var (
	ShardClient  pb.ShardServiceClient
	PortalClient pb.PortalServiceClient
	JSONOutput   bool
)

func InitClients(conn *grpc.ClientConn) {
	ShardClient = pb.NewShardServiceClient(conn)
	PortalClient = pb.NewPortalServiceClient(conn)
}

func isJSON(cmd *cobra.Command) bool {
	if cmd != nil {
		if f := cmd.Flags().Lookup("json"); f != nil {
			if v, err := cmd.Flags().GetBool("json"); err == nil && v {
				return true
			}
		}
	}
	return JSONOutput
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}
