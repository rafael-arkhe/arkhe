package commands

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	pb "github.com/arkhe-os/arkhe/cmd/arkhe/api"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

type fakePortalClient struct {
	statusResp    *pb.PortalStatus
	statusErr     error
	royaltiesResp *pb.QueryRoyaltiesResponse
	royaltiesErr  error
}

func (f *fakePortalClient) QueryRoyalties(ctx context.Context, in *pb.QueryRoyaltiesRequest, opts ...grpc.CallOption) (*pb.QueryRoyaltiesResponse, error) {
	return f.royaltiesResp, f.royaltiesErr
}

func (f *fakePortalClient) GetPortalStatus(ctx context.Context, in *pb.GetPortalStatusRequest, opts ...grpc.CallOption) (*pb.PortalStatus, error) {
	return f.statusResp, f.statusErr
}

type fakeShardClient struct {
	createErr  error
	listErr    error
	destroyErr error
	statusErr  error
}

func (f *fakeShardClient) CreateShard(ctx context.Context, in *pb.CreateShardRequest, opts ...grpc.CallOption) (*pb.Shard, error) {
	return nil, f.createErr
}

func (f *fakeShardClient) ListShards(ctx context.Context, in *pb.ListShardsRequest, opts ...grpc.CallOption) (*pb.ListShardsResponse, error) {
	return nil, f.listErr
}

func (f *fakeShardClient) DestroyShard(ctx context.Context, in *pb.DestroyShardRequest, opts ...grpc.CallOption) (*emptypb.Empty, error) {
	return nil, f.destroyErr
}

func (f *fakeShardClient) GetShardStatus(ctx context.Context, in *pb.GetShardStatusRequest, opts ...grpc.CallOption) (*pb.ShardStatus, error) {
	return nil, f.statusErr
}

func newTestRoot() *cobra.Command {
	root := &cobra.Command{Use: "arkhe-oracle", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("oracle", "127.0.0.1:50051", "oracle daemon address")
	root.AddCommand(PortalCmd())
	root.AddCommand(ShardCmd())
	root.AddCommand(SelfCompleteCmd())
	return root
}

func TestPortalStatusReportsLiveFinancialAndUnavailableUnwiredPortals(t *testing.T) {
	prev := PortalClient
	defer func() { PortalClient = prev }()

	PortalClient = &fakePortalClient{
		statusResp: &pb.PortalStatus{
			Status:         "ONLINE",
			TotalRoyalties: 42,
			TotalAmountBrl: 1234.50,
			BridgeStatus:   "CONNECTED",
			Coherence:      0.9876,
		},
	}

	root := newTestRoot()
	var stdout bytes.Buffer
	root.SetOut(&stdout)
	root.SetArgs([]string{"portal", "status"})

	if err := root.Execute(); err != nil {
		t.Fatalf("portal status returned unexpected error: %v", err)
	}

	out := stdout.String()
	if !strings.Contains(out, "FinancialPortal") || !strings.Contains(out, "ONLINE") || !strings.Contains(out, "42") || !strings.Contains(out, "CONNECTED") {
		t.Fatalf("expected live FinancialPortal fields in output, got:\n%s", out)
	}
	for _, fakeStatus := range []string{"SYNCHRONIZED", "ENTANGLED", "Status: ACTIVE"} {
		if strings.Contains(out, fakeStatus) {
			t.Fatalf("output must not contain hardcoded status %q, got:\n%s", fakeStatus, out)
		}
	}
	for _, unwired := range []string{"TemporalPortal", "QuantumPortal", "GovernancePortal"} {
		if !strings.Contains(out, unwired) || !strings.Contains(out, "UNAVAILABLE") {
			t.Fatalf("expected %s marked UNAVAILABLE in output, got:\n%s", unwired, out)
		}
	}
}

func TestPortalAndShardCommandsReturnWrappedOracleErrors(t *testing.T) {
	prevPortal := PortalClient
	prevShard := ShardClient
	defer func() {
		PortalClient = prevPortal
		ShardClient = prevShard
	}()

	rpcErr := errors.New("connection refused")
	PortalClient = &fakePortalClient{statusErr: rpcErr, royaltiesErr: rpcErr}
	ShardClient = &fakeShardClient{createErr: rpcErr, listErr: rpcErr, destroyErr: rpcErr, statusErr: rpcErr}

	cases := [][]string{
		{"portal", "status"},
		{"portal", "financial", "status"},
		{"portal", "financial", "dashboard"},
		{"shard", "create", "alpha"},
		{"shard", "list"},
		{"shard", "destroy", "shard-1"},
		{"shard", "status", "shard-1"},
	}

	for _, args := range cases {
		root := newTestRoot()
		root.SetArgs(append([]string{"--oracle", "127.0.0.1:59999"}, args...))
		err := root.Execute()
		if err == nil {
			t.Fatalf("expected error for %v, got nil", args)
		}
		if !errors.Is(err, rpcErr) {
			t.Fatalf("expected wrapped rpcErr for %v, got: %v", args, err)
		}
		if !strings.Contains(err.Error(), "--oracle") {
			t.Fatalf("expected --oracle recovery hint for %v, got: %v", args, err)
		}
	}
}

func TestSelfCompleteReturnsWrappedEngineError(t *testing.T) {
	root := newTestRoot()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"self-complete", "--engine-bin", "/nonexistent/arkhe-self-complete-bin"})

	err := root.Execute()
	if err == nil {
		t.Fatalf("expected error when engine binary is missing, got nil")
	}
	if !strings.Contains(err.Error(), "--engine-bin") {
		t.Fatalf("expected --engine-bin recovery hint, got: %v", err)
	}
}
