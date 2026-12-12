package diameter

import (
	"bytes"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	req := NewUpdateLocationRequest("001010000000001", "dra.arkhe", "arkhe", "arkhe", 42, 99)
	frame, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := Decode(frame)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if decoded.Header.CommandCode != CmdUpdateLocation {
		t.Errorf("command code: got %d, want %d", decoded.Header.CommandCode, CmdUpdateLocation)
	}
	if !decoded.Header.IsRequest() {
		t.Error("expected request flag to be set")
	}
	if decoded.Header.HopByHop != 42 || decoded.Header.EndToEnd != 99 {
		t.Errorf("IDs mismatch: hbh=%d ete=%d", decoded.Header.HopByHop, decoded.Header.EndToEnd)
	}
	if got := decoded.GetString(AVPUserIdentity); got != "001010000000001" {
		t.Errorf("IMSI: got %q, want 001010000000001", got)
	}
	imsi, err := ParseIMSI(frame)
	if err != nil || imsi != "001010000000001" {
		t.Errorf("ParseIMSI: got (%q, %v)", imsi, err)
	}
}

func TestResultCodeUint32Compat(t *testing.T) {
	binAVP := NewUint32AVP(AVPResultCode, 2001)
	if got := binAVP.Uint32(); got != 2001 {
		t.Errorf("binary Uint32: got %d, want 2001", got)
	}
	strAVP := NewAVP(AVPResultCode, "2001")
	if got := strAVP.Uint32(); got != 2001 {
		t.Errorf("string Uint32: got %d, want 2001", got)
	}
}

func TestFrameParserStreamChunked(t *testing.T) {
	cer := NewCER("dra.arkhe", "arkhe", 1, 2)
	cea := NewCEA(cer, 2001, "udm.arkhe", "arkhe")
	f1, err := cer.Encode()
	if err != nil {
		t.Fatalf("Encode CER: %v", err)
	}
	f2, err := cea.Encode()
	if err != nil {
		t.Fatalf("Encode CEA: %v", err)
	}
	combined := append(append([]byte{}, f1...), f2...)

	parser := NewFrameParser()
	msgs, err := parser.Feed(combined[:10])
	if err != nil || len(msgs) != 0 {
		t.Fatalf("partial feed: msgs=%d err=%v", len(msgs), err)
	}
	msgs, err = parser.Feed(combined[10:])
	if err != nil {
		t.Fatalf("remainder feed: %v", err)
	}
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(msgs))
	}
	if msgs[1].Get(AVPResultCode).Uint32() != 2001 {
		t.Errorf("CEA result code: got %d, want 2001", msgs[1].Get(AVPResultCode).Uint32())
	}

	// Verify Read via io.Reader.
	p2 := NewFrameParser()
	readMsgs, err := p2.Read(bytes.NewReader(f1))
	if err != nil || len(readMsgs) != 1 {
		t.Fatalf("Read: msgs=%d err=%v", len(readMsgs), err)
	}
}
