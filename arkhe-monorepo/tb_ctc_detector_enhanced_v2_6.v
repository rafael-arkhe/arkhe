`timescale 1ns/1ps
`default_nettype none

// Self-checking testbench for qdiv_pipe and ctc_detector_enhanced_v2_6.
// Verifies:
//   1. valid_out is deterministically 1'b0 (never X) under !rst_n reset.
//   2. qdiv_pipe has 0-cycle skew between valid_out and quot across pulsed
//      and back-to-back divisions (normal, negative, saturation, div-by-zero).
//   3. ctc_detector_enhanced_v2_6 propagates valid_out cleanly with non-X,
//      expected Q8.24 outputs.
module tb_ctc_detector_enhanced_v2_6;

  localparam signed [31:0] ONE_Q      = 32'sh01000000; // 1.0 in Q8.24
  localparam signed [31:0] HALF_Q     = 32'sh00800000; // 0.5 in Q8.24
  localparam signed [31:0] QUARTER_Q  = 32'sh00400000; // 0.25 in Q8.24
  localparam signed [31:0] TQUART_Q   = 32'sh00C00000; // 0.75 in Q8.24

  reg clk = 1'b0;
  always #5 clk = ~clk;

  // ---------------- Standalone qdiv_pipe DUT ----------------
  reg               div_rst_n;
  reg               div_valid_in;
  reg signed [31:0] div_num;
  reg signed [31:0] div_den;
  wire              div_valid_out;
  wire signed [31:0] div_quot;

  qdiv_pipe #(.STAGES(12), .ITERS(2)) u_qdiv (
      .clk      (clk),
      .rst_n    (div_rst_n),
      .valid_in (div_valid_in),
      .num      (div_num),
      .den      (div_den),
      .valid_out(div_valid_out),
      .quot     (div_quot)
  );

  // ---------------- Top-level ctc_detector_enhanced_v2_6 DUT ----------------
  reg               ctc_rst_n;
  reg               ctc_valid_in;
  reg signed [31:0] purity_p;
  reg signed [31:0] ricci_tilde;
  reg signed [31:0] kolmogorov_cd;
  reg signed [31:0] meso;
  reg [7:0]         mode_n;

  wire              ctc_valid_out;
  wire signed [31:0] retro_capacity;
  wire signed [31:0] retro_eff;
  wire signed [31:0] pctc_prob;
  wire signed [31:0] eff_eff;
  wire signed [31:0] torsion;
  wire signed [31:0] horizon;
  wire              ctc_flag;
  wire              retro_active;
  wire              horizon_alarm;

  ctc_detector_enhanced_v2_6 u_ctc (
      .clk           (clk),
      .rst_n         (ctc_rst_n),
      .valid_in      (ctc_valid_in),
      .purity_p      (purity_p),
      .ricci_tilde   (ricci_tilde),
      .kolmogorov_cd (kolmogorov_cd),
      .meso          (meso),
      .mode_n        (mode_n),
      .valid_out     (ctc_valid_out),
      .retro_capacity(retro_capacity),
      .retro_eff     (retro_eff),
      .pctc_prob     (pctc_prob),
      .eff_eff       (eff_eff),
      .torsion       (torsion),
      .horizon       (horizon),
      .ctc_flag      (ctc_flag),
      .retro_active  (retro_active),
      .horizon_alarm (horizon_alarm)
  );

  // Expected stream for back-to-back qdiv_pipe check
  reg signed [31:0] exp_quot [0:4];
  integer seen_count;
  integer cycle;
  integer ctc_seen;

  initial begin
    // Initialize all inputs
    div_rst_n     = 1'b0;
    div_valid_in  = 1'b0;
    div_num       = 32'sd0;
    div_den       = ONE_Q;

    ctc_rst_n     = 1'b0;
    ctc_valid_in  = 1'b0;
    purity_p      = HALF_Q;
    ricci_tilde   = HALF_Q;
    kolmogorov_cd = QUARTER_Q;
    meso          = QUARTER_Q;
    mode_n        = 8'd5;

    // --------------------------------------------------------
    // Test 1: Async reset must drive valid_out === 1'b0 (no X)
    // --------------------------------------------------------
    #1;
    if (ctc_valid_out !== 1'b0) begin
      $display("FAIL: ctc_valid_out is %b (expected 1'b0) immediately under async reset !rst_n", ctc_valid_out);
      $fatal(1);
    end
    if (div_valid_out !== 1'b0) begin
      $display("FAIL: div_valid_out is %b (expected 1'b0) immediately under async reset !rst_n", div_valid_out);
      $fatal(1);
    end

    // Hold reset across two clock edges and re-check
    repeat (2) @(posedge clk);
    #1;
    if (ctc_valid_out !== 1'b0) begin
      $display("FAIL: ctc_valid_out is %b (expected 1'b0) while rst_n=0", ctc_valid_out);
      $fatal(1);
    end

    // Release reset
    @(negedge clk);
    div_rst_n = 1'b1;
    ctc_rst_n = 1'b1;

    // --------------------------------------------------------
    // Test 2: qdiv_pipe alignment (0-cycle skew between valid_out and quot)
    // Back-to-back 5 distinct samples so any 1-cycle skew fails immediately.
    // --------------------------------------------------------
    exp_quot[0] = QUARTER_Q;  //  0.25 / 1.0  =  0.25
    exp_quot[1] = HALF_Q;     //  0.50 / 1.0  =  0.50
    exp_quot[2] = -TQUART_Q;  // -0.75 / 1.0  = -0.75
    exp_quot[3] = ONE_Q;      //  1.00 / 0.5  =  1.00 (saturated)
    exp_quot[4] = ONE_Q;      //  0.50 / 0.0  =  1.00 (div-by-zero saturated)

    seen_count = 0;

    // Drive 5 consecutive samples on negedge, observe on posedge + #1
    for (cycle = 0; cycle < 25; cycle = cycle + 1) begin
      @(negedge clk);
      case (cycle)
        0: begin div_valid_in = 1'b1; div_num = QUARTER_Q; div_den = ONE_Q;  end
        1: begin div_valid_in = 1'b1; div_num = HALF_Q;    div_den = ONE_Q;  end
        2: begin div_valid_in = 1'b1; div_num = -TQUART_Q; div_den = ONE_Q;  end
        3: begin div_valid_in = 1'b1; div_num = ONE_Q;     div_den = HALF_Q; end
        4: begin div_valid_in = 1'b1; div_num = HALF_Q;    div_den = 32'sd0; end
        default: begin
          div_valid_in = 1'b0;
          div_num      = 32'sd0;
          div_den      = ONE_Q;
        end
      endcase

      @(posedge clk);
      #1;
      if (div_valid_out === 1'b1) begin
        if (seen_count >= 5) begin
          $display("FAIL: qdiv_pipe produced extra valid_out pulse at cycle %0d", cycle);
          $fatal(1);
        end
        if (div_quot !== exp_quot[seen_count]) begin
          $display("FAIL: qdiv_pipe skew/mismatch on sample %0d at cycle %0d: got 0x%08x, expected 0x%08x",
                   seen_count, cycle, div_quot, exp_quot[seen_count]);
          $fatal(1);
        end
        seen_count = seen_count + 1;
      end else if (div_valid_out !== 1'b0) begin
        $display("FAIL: qdiv_pipe div_valid_out is X/Z (%b) at cycle %0d", div_valid_out, cycle);
        $fatal(1);
      end
    end

    if (seen_count != 5) begin
      $display("FAIL: qdiv_pipe emitted %0d valid samples, expected 5", seen_count);
      $fatal(1);
    end

    // --------------------------------------------------------
    // Test 3: ctc_detector_enhanced_v2_6 end-to-end check
    // purity_p = 0.5 => p^2 = 0.25, (1-p)^2 = 0.25 => pctc_prob = 0.25 / 0.50 = 0.50 (HALF_Q)
    // mode_n   = 5   => tau = |5-3| / (5+1) = 2/6 = 1/3 => 0x00555555 (+/- 1 LSB)
    // --------------------------------------------------------
    ctc_seen = 0;
    for (cycle = 0; cycle < 22; cycle = cycle + 1) begin
      @(negedge clk);
      if (cycle == 0) begin
        ctc_valid_in  = 1'b1;
        purity_p      = HALF_Q;
        ricci_tilde   = HALF_Q;
        kolmogorov_cd = QUARTER_Q;
        meso          = QUARTER_Q;
        mode_n        = 8'd5;
      end else begin
        ctc_valid_in  = 1'b0;
      end

      @(posedge clk);
      #1;
      if (ctc_valid_out === 1'b1) begin
        ctc_seen = ctc_seen + 1;
        if (pctc_prob !== HALF_Q) begin
          $display("FAIL: ctc pctc_prob mismatch: got 0x%08x, expected 0x%08x", pctc_prob, HALF_Q);
          $fatal(1);
        end
        if (torsion < 32'sh00555554 || torsion > 32'sh00555556) begin
          $display("FAIL: ctc torsion mismatch: got 0x%08x, expected ~0x00555555", torsion);
          $fatal(1);
        end
        if (^retro_capacity === 1'bx || ^retro_eff === 1'bx || ^eff_eff === 1'bx || ^horizon === 1'bx) begin
          $display("FAIL: ctc outputs contain X when valid_out=1");
          $fatal(1);
        end
      end else if (ctc_valid_out !== 1'b0) begin
        $display("FAIL: ctc_valid_out is X/Z (%b) at cycle %0d", ctc_valid_out, cycle);
        $fatal(1);
      end
    end

    if (ctc_seen != 1) begin
      $display("FAIL: ctc_detector_enhanced_v2_6 emitted %0d valid pulses, expected 1", ctc_seen);
      $fatal(1);
    end

    $display("PASS: tb_ctc_detector_enhanced_v2_6 (reset, qdiv_pipe 0-cycle skew, ctc_detector E2E)");
    $finish;
  end

endmodule
`default_nettype wire
