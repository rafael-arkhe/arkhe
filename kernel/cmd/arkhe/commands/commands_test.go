package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	pb "github.com/arkhe-os/arkhe/cmd/arkhe/api"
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
	listResp *pb.ListShardsResponse
	listErr  error
}

func (m *mockShardClient) CreateShard(ctx context.Context, in *pb.CreateShardRequest, opts ...grpc.CallOption) (*pb.Shard, error) {
	return nil, errors.New("rpc unavailable")
}

func (m *mockShardClient) ListShards(ctx context.Context, in *pb.ListShardsRequest, opts ...grpc.CallOption) (*pb.ListShardsResponse, error) {
	return m.listResp, m.listErr
}

func (m *mockShardClient) DestroyShard(ctx context.Context, in *pb.DestroyShardRequest, opts ...grpc.CallOption) (*emptypb.Empty, error) {
	return nil, errors.New("rpc unavailable")
}

func (m *mockShardClient) GetShardStatus(ctx context.Context, in *pb.GetShardStatusRequest, opts ...grpc.CallOption) (*pb.ShardStatus, error) {
	return nil, errors.New("rpc unavailable")
}

func TestPortalStatusLiveOnlyTextAndJSON(t *testing.T) {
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
