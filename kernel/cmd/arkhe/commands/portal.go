package commands

import (
	"context"
	"fmt"
	"time"

	pb "github.com/arkhe-os/arkhe/cmd/arkhe/api"
	"github.com/spf13/cobra"
)

func contextTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func PortalCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "portal",
		Short: "Manage reality portals",
	}
	cmd.AddCommand(portalFinancialCmd())
	cmd.AddCommand(portalStatusCmd())
	return cmd
}

func portalFinancialCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "financial",
		Short: "Financial portal commands",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "dashboard",
		Short: "Show recent royalty payments",
		RunE:  portalFinancialDashboard,
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show Pix bridge and reconciliation status",
		RunE:  portalFinancialStatus,
	})
	return cmd
}

func portalFinancialDashboard(cmd *cobra.Command, args []string) error {
	ctx, cancel := contextTimeout(10 * time.Second)
	defer cancel()

	resp, err := PortalClient.QueryRoyalties(ctx, &pb.QueryRoyaltiesRequest{Limit: 20})
	if err != nil {
		return wrapOracleError(cmd, "QueryRoyalties", err)
	}
	out := cmd.OutOrStdout()
	if isJSON(cmd) {
		type royaltyItem struct {
			TargetBlockID string  `json:"target_block_id"`
			SourceOrcid   string  `json:"source_orcid"`
			Amount        float64 `json:"amount"`
			PixKey        string  `json:"pix_key,omitempty"`
			Status        string  `json:"status"`
			Timestamp     uint64  `json:"timestamp"`
		}
		items := make([]royaltyItem, 0, len(resp.Royalties))
		for _, r := range resp.Royalties {
			items = append(items, royaltyItem{
				TargetBlockID: r.TargetBlockId,
				SourceOrcid:   r.SourceOrcid,
				Amount:        r.Amount,
				PixKey:        r.PixKey,
				Status:        r.Status,
				Timestamp:     r.Timestamp,
			})
		}
		return writeJSON(out, map[string]any{
			"ok":        true,
			"royalties": items,
		})
	}
	fmt.Fprintln(out, "\u250c\u2500\u2500 ARKHE FINANCIAL PORTAL \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510")
	if len(resp.Royalties) == 0 {
		fmt.Fprintln(out, "\u2502  No recent royalties.                             \u2502")
	} else {
		for _, r := range resp.Royalties {
			shortID := r.TargetBlockId
			if len(shortID) > 16 {
				shortID = shortID[:16]
			}
			fmt.Fprintf(out, "\u2502  Block %-20s \u2192 ORCID: %-16s R$%.2f [%s]\n", shortID, r.SourceOrcid, r.Amount, r.Status)
		}
	}
	fmt.Fprintln(out, "\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518")
	return nil
}

func portalFinancialStatus(cmd *cobra.Command, args []string) error {
	ctx, cancel := contextTimeout(10 * time.Second)
	defer cancel()

	resp, err := PortalClient.GetPortalStatus(ctx, &pb.GetPortalStatusRequest{})
	if err != nil {
		return wrapOracleError(cmd, "GetPortalStatus", err)
	}
	out := cmd.OutOrStdout()
	if isJSON(cmd) {
		return writeJSON(out, map[string]any{
			"ok":               true,
			"portal":           "FinancialPortal",
			"status":           resp.Status,
			"total_royalties":  resp.TotalRoyalties,
			"total_amount_brl": resp.TotalAmountBrl,
			"bridge_status":    resp.BridgeStatus,
			"coherence":        resp.Coherence,
		})
	}
	fmt.Fprintln(out, "\u250c\u2500\u2500 PORTAL FINANCIAL STATUS \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510")
	fmt.Fprintf(out, "\u2502  Portal status:    %-20s           \u2502\n", resp.Status)
	fmt.Fprintf(out, "\u2502  Total royalties:  %-20d           \u2502\n", resp.TotalRoyalties)
	fmt.Fprintf(out, "\u2502  Total (BRL):      R$ %-17.2f       \u2502\n", resp.TotalAmountBrl)
	fmt.Fprintf(out, "\u2502  Bridge status:    %-20s           \u2502\n", resp.BridgeStatus)
	fmt.Fprintf(out, "\u2502  \u03bb\u2082:             %-20.4f           \u2502\n", resp.Coherence)
	fmt.Fprintln(out, "\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518")
	return nil
}

func portalStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show live portal status",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := contextTimeout(10 * time.Second)
			defer cancel()

			resp, err := PortalClient.GetPortalStatus(ctx, &pb.GetPortalStatusRequest{})
			if err != nil {
				return wrapOracleError(cmd, "GetPortalStatus", err)
			}
			out := cmd.OutOrStdout()
			if isJSON(cmd) {
				return writeJSON(out, map[string]any{
					"ok": true,
					"portals": []map[string]any{
						{
							"name":             "FinancialPortal",
							"status":           resp.Status,
							"total_royalties":  resp.TotalRoyalties,
							"total_amount_brl": resp.TotalAmountBrl,
							"bridge_status":    resp.BridgeStatus,
							"coherence":        resp.Coherence,
						},
					},
				})
			}
			fmt.Fprintln(out, "Active Portals:")
			fmt.Fprintf(out, "  FinancialPortal  | Status: %s | Royalties: %d | Bridge: %s\n",
				resp.Status, resp.TotalRoyalties, resp.BridgeStatus)
			return nil
		},
	}
}
