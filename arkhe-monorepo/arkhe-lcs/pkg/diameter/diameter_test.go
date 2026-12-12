package diameter

import (
	"bytes"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	cer := NewCER("dra-1.arkhe", "arkhe", 101, 202)
	frame, err := cer.Encode()
	if err != nil {
		t.Fatalf("Encode CER: %v", err)
	}
	got, err := Decode(frame)
	if err != nil {
		t.Fatalf("Decode CER: %v", err)
	}
	if got.Header.CommandCode != CmdCapabilitiesExchange || !got.Header.IsRequest() {
		t.Fatalf("unexpected header: %+v", got.Header)
	}
	if got.Header.HopByHop != 101 || got.Header.EndToEnd != 202 {
		t.Fatalf("unexpected IDs: hbh=%d ete=%d", got.Header.HopByHop, got.Header.EndToEnd)
	}
	if got.GetString(AVPOriginHost) != "dra-1.arkhe" {
		t.Errorf("origin host: got %q", got.GetString(AVPOriginHost))
	}
	if got.GetString(AVPOriginRealm) != "arkhe" {
		t.Errorf("origin realm: got %q", got.GetString(AVPOriginRealm))
	}
}

func TestAVPUint32BinaryAndASCII(t *testing.T) {
	binAVP := NewAVPUint32(AVPResultCode, 2001)
	if binAVP.Uint32() != 2001 {
		t.Errorf("binary Uint32: got %d, want 2001", binAVP.Uint32())
	}
	asciiAVP := NewAVP(AVPResultCode, "2001")
	if asciiAVP.Uint32() != 2001 {
		t.Errorf("ascii Uint32: got %d, want 2001", asciiAVP.Uint32())
	}
	errAVP := NewAVPUint32(AVPResultCode, 5010)
	if errAVP.Uint32() != 5010 {
		t.Errorf("5010 Uint32: got %d, want 5010", errAVP.Uint32())
	}
}

func TestFrameParserSplitChunksAndParseIMSI(t *testing.T) {
	ulr := NewUpdateLocationRequest("001010000000001", "dra.arkhe", "arkhe", "arkhe", 7, 8)
	frame, err := ulr.Encode()
	if err != nil {
		t.Fatalf("Encode ULR: %v", err)
	}

	imsi, err := ParseIMSI(frame)
	if err != nil {
		t.Fatalf("ParseIMSI: %v", err)
	}
	if imsi != "001010000000001" {
		t.Errorf("ParseIMSI: got %q", imsi)
	}

	p := NewFrameParser()
	msgs, err := p.Feed(frame[:10])
	if err != nil || len(msgs) != 0 {
		t.Fatalf("Feed partial: msgs=%d err=%v", len(msgs), err)
	}
	msgs, err = p.Feed(frame[10:])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("Feed remainder: msgs=%d err=%v", len(msgs), err)
	}
	if msgs[0].GetString(AVPUserIdentity) != "001010000000001" {
		t.Errorf("IMSI mismatch: %q", msgs[0].GetString(AVPUserIdentity))
	}

	p2 := NewFrameParser()
	msgs, err = p2.Read(bytes.NewReader(frame))
	if err != nil || len(msgs) != 1 {
		t.Fatalf("Read: msgs=%d err=%v", len(msgs), err)
	}
}
