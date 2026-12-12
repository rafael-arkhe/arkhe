package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	pb "github.com/arkhe-os/arkhe/cmd/arkhe/api"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

type mockPortalClient struct {
	statusResp    *pb.PortalStatus
	statusErr     error
	royaltiesResp *pb.QueryRoyaltiesResponse
	royaltiesErr  error
}

func (m *mockPortalClient) QueryRoyalties(ctx context.Context, in *pb.QueryRoyaltiesRequest, opts ...grpc.CallOption) (*pb.QueryRoyaltiesResponse, error) {
	return m.royaltiesResp, m.royaltiesErr
}

func (m *mockPortalClient) GetPortalStatus(ctx context.Context, in *pb.GetPortalStatusRequest, opts ...grpc.CallOption) (*pb.PortalStatus, error) {
	return m.statusResp, m.statusErr
}

type mockShardClient struct {
	createErr  error
	listResp   *pb.ListShardsResponse
	listErr    error
	destroyErr error
	statusErr  error
}

func (m *mockShardClient) CreateShard(ctx context.Context, in *pb.CreateShardRequest, opts ...grpc.CallOption) (*pb.Shard, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	return nil, errors.New("rpc unavailable")
}

func (m *mockShardClient) ListShards(ctx context.Context, in *pb.ListShardsRequest, opts ...grpc.CallOption) (*pb.ListShardsResponse, error) {
	return m.listResp, m.listErr
}

func (m *mockShardClient) DestroyShard(ctx context.Context, in *pb.DestroyShardRequest, opts ...grpc.CallOption) (*emptypb.Empty, error) {
	if m.destroyErr != nil {
		return nil, m.destroyErr
	}
	return nil, errors.New("rpc unavailable")
}

func (m *mockShardClient) GetShardStatus(ctx context.Context, in *pb.GetShardStatusRequest, opts ...grpc.CallOption) (*pb.ShardStatus, error) {
	if m.statusErr != nil {
		return nil, m.statusErr
	}
	return nil, errors.New("rpc unavailable")
}

func newTestRoot() *cobra.Command {
	root := &cobra.Command{Use: "arkhe-oracle-helper", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("oracle", "127.0.0.1:50051", "oracle daemon address")
	root.PersistentFlags().BoolVar(&JSONOutput, "json", false, "output structured JSON")
	root.AddCommand(PortalCmd())
	root.AddCommand(ShardCmd())
	root.AddCommand(SelfCompleteCmd())
	return root
}

func TestPortalStatusLiveOnlyTextAndJSON(t *testing.T) {
	prev := PortalClient
	defer func() { PortalClient = prev }()

	PortalClient = &mockPortalClient{
		statusResp: &pb.PortalStatus{
			Status:         "OPERATIONAL",
			TotalRoyalties: 7,
			TotalAmountBrl: 42.50,
			BridgeStatus:   "CONNECTED",
			Coherence:      0.9912,
		},
	}

	// Text mode: live FinancialPortal only, zero hardcoded portals
	JSONOutput = false
	cmd := PortalCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"status"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("portal status failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "FinancialPortal") || !strings.Contains(out, "OPERATIONAL") {
		t.Fatalf("expected live FinancialPortal status in output, got: %s", out)
	}
	for _, fabricated := range []string{"TemporalPortal", "QuantumPortal", "GovernancePortal"} {
		if strings.Contains(out, fabricated) {
			t.Fatalf("fabricated portal %s must not appear in output: %s", fabricated, out)
		}
	}

	// JSON mode
	JSONOutput = true
	defer func() { JSONOutput = false }()
	cmdJSON := PortalCmd()
	var jsonBuf bytes.Buffer
	cmdJSON.SetOut(&jsonBuf)
	cmdJSON.SetArgs([]string{"status"})
	if err := cmdJSON.Execute(); err != nil {
		t.Fatalf("portal status --json failed: %v", err)
	}
	var parsed struct {
		OK      bool `json:"ok"`
		Portals []struct {
			Name         string `json:"name"`
			Status       string `json:"status"`
			BridgeStatus string `json:"bridge_status"`
		} `json:"portals"`
	}
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, jsonBuf.String())
	}
	if !parsed.OK || len(parsed.Portals) != 1 || parsed.Portals[0].Name != "FinancialPortal" {
		t.Fatalf("expected single live FinancialPortal in JSON, got: %+v", parsed)
	}
}

func TestRPCFailuresReturnStructuredRunEErrors(t *testing.T) {
	prevPortal := PortalClient
	prevShard := ShardClient
	defer func() {
		PortalClient = prevPortal
		ShardClient = prevShard
	}()

	JSONOutput = false
	PortalClient = &mockPortalClient{
		statusErr:    errors.New("dial tcp: connection refused"),
		royaltiesErr: errors.New("dial tcp: connection refused"),
	}
	ShardClient = &mockShardClient{
		listErr: errors.New("dial tcp: connection refused"),
	}

	portalCmd := PortalCmd()
	portalCmd.SilenceErrors = true
	portalCmd.SilenceUsage = true
	portalCmd.SetArgs([]string{"status"})
	if err := portalCmd.Execute(); err == nil || !strings.Contains(err.Error(), "GetPortalStatus") {
		t.Fatalf("expected structured GetPortalStatus error, got: %v", err)
	}

	shardCmd := ShardCmd()
	shardCmd.SilenceErrors = true
	shardCmd.SilenceUsage = true
	shardCmd.SetArgs([]string{"list"})
	if err := shardCmd.Execute(); err == nil || !strings.Contains(err.Error(), "ListShards") {
		t.Fatalf("expected structured ListShards error, got: %v", err)
	}

	scCmd := SelfCompleteCmd()
	scCmd.SilenceErrors = true
	scCmd.SilenceUsage = true
	scCmd.SetArgs([]string{"--engine-bin", "/nonexistent/arkhe-self-complete-bin"})
	if err := scCmd.Execute(); err == nil || !strings.Contains(err.Error(), "self-complete failed") {
		t.Fatalf("expected structured self-complete error, got: %v", err)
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
	PortalClient = &mockPortalClient{statusErr: rpcErr, royaltiesErr: rpcErr}
	ShardClient = &mockShardClient{createErr: rpcErr, listErr: rpcErr, destroyErr: rpcErr, statusErr: rpcErr}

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
