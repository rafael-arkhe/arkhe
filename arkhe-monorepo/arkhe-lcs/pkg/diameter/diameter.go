// Package diameter implements RFC 6733 Diameter wire framing, AVP encoding,
// and helper constructors for S6a/SLg control-plane messages.
package diameter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const (
	// ProtocolVersion is the Diameter protocol version (RFC 6733 Section 3).
	ProtocolVersion uint8 = 1

	headerLen      = 20
	avpHeaderLen   = 8
	maxMessageSize = 4 << 20 // 4 MiB safety cap against malformed frames
)

// Diameter command flags (RFC 6733 Section 3).
const (
	FlagRequest   uint8 = 0x80
	FlagProxiable uint8 = 0x40
	FlagError     uint8 = 0x20
	FlagRetrans   uint8 = 0x10
)

// AVP flags (RFC 6733 Section 4.1).
const (
	AVPFlagVendor    uint8 = 0x80
	AVPFlagMandatory uint8 = 0x40
	AVPFlagProtected uint8 = 0x20
)

// Standard Diameter and 3GPP command codes.
const (
	CmdCapabilitiesExchange uint32 = 257     // CER / CEA (RFC 6733)
	CmdDeviceWatchdog       uint32 = 280     // DWR / DWA (RFC 6733)
	CmdUpdateLocation       uint32 = 316     // ULR / ULA (3GPP TS 29.272)
	CmdAuthenticationInfo   uint32 = 318     // AIR / AIA (3GPP TS 29.272)
	CmdProvideLocation      uint32 = 8388620 // PLR / PLA (3GPP TS 29.172)
)

// Diameter application IDs.
const (
	AppBase uint32 = 0
	AppS6a  uint32 = 16777251 // 3GPP S6a/S6d
	AppSLg  uint32 = 16777255 // 3GPP SLg
)

// Standard Diameter AVP codes.
const (
	AVPUserIdentity     uint32 = 1   // User-Name (carries IMSI in S6a/SLg)
	AVPOriginHost       uint32 = 264 // Origin-Host
	AVPResultCode       uint32 = 268 // Result-Code
	AVPDestinationRealm uint32 = 283 // Destination-Realm
	AVPOriginRealm      uint32 = 296 // Origin-Realm
)

// Header is the 20-byte Diameter message header.
type Header struct {
	Version       uint8
	Length        uint32
	Flags         uint8
	CommandCode   uint32
	ApplicationID uint32
	HopByHop      uint32
	EndToEnd      uint32
}

// IsRequest reports whether the R (Request) flag is set.
func (h Header) IsRequest() bool {
	return h.Flags&FlagRequest != 0
}

// AVP represents a Diameter Attribute-Value Pair.
type AVP struct {
	Code     uint32
	Flags    uint8
	VendorID uint32
	Data     []byte
}

// NewAVP constructs a string-valued AVP.
func NewAVP(code uint32, value string) AVP {
	return AVP{
		Code:  code,
		Flags: AVPFlagMandatory,
		Data:  []byte(value),
	}
}

// NewUint32AVP constructs a 4-byte big-endian Unsigned32 AVP.
func NewUint32AVP(code uint32, value uint32) AVP {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], value)
	return AVP{
		Code:  code,
		Flags: AVPFlagMandatory,
		Data:  buf[:],
	}
}

// String returns the AVP payload interpreted as a UTF-8 string.
func (a *AVP) String() string {
	if a == nil {
		return ""
	}
	return string(a.Data)
}

// Uint32 returns the AVP payload decoded as a uint32. It supports both
// standard 4-byte big-endian Unsigned32 encodings and ASCII decimal strings.
func (a *AVP) Uint32() uint32 {
	if a == nil || len(a.Data) == 0 {
		return 0
	}
	if isASCIIDigits(a.Data) {
		if v, err := strconv.ParseUint(string(a.Data), 10, 32); err == nil {
			return uint32(v)
		}
	}
	if len(a.Data) >= 4 {
		return binary.BigEndian.Uint32(a.Data[:4])
	}
	return 0
}

func isASCIIDigits(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Message is a decoded Diameter frame consisting of a header and AVPs.
type Message struct {
	Header Header
	AVPs   []AVP
}

// Get returns a pointer to the first AVP matching code, or nil if absent.
func (m *Message) Get(code uint32) *AVP {
	if m == nil {
		return nil
	}
	for i := range m.AVPs {
		if m.AVPs[i].Code == code {
			return &m.AVPs[i]
		}
	}
	return nil
}

// GetString returns the string value of the first AVP matching code, or "".
func (m *Message) GetString(code uint32) string {
	if a := m.Get(code); a != nil {
		return a.String()
	}
	return ""
}

// Encode serializes the Diameter message into RFC 6733 wire format.
func (m *Message) Encode() ([]byte, error) {
	if m == nil {
		return nil, errors.New("diameter: nil message")
	}

	var body []byte
	for _, avp := range m.AVPs {
		hdrSize := avpHeaderLen
		flags := avp.Flags
		if avp.VendorID != 0 {
			flags |= AVPFlagVendor
		}
		if flags&AVPFlagVendor != 0 {
			hdrSize += 4
		}
		avpLen := hdrSize + len(avp.Data)
		if avpLen > 0xffffff {
			return nil, fmt.Errorf("diameter: AVP %d too large (%d bytes)", avp.Code, avpLen)
		}
		padded := (avpLen + 3) &^ 3
		start := len(body)
		body = append(body, make([]byte, padded)...)
		binary.BigEndian.PutUint32(body[start:start+4], avp.Code)
		body[start+4] = flags
		body[start+5] = byte(avpLen >> 16)
		body[start+6] = byte(avpLen >> 8)
		body[start+7] = byte(avpLen)
		dataOff := start + avpHeaderLen
		if flags&AVPFlagVendor != 0 {
			binary.BigEndian.PutUint32(body[dataOff:dataOff+4], avp.VendorID)
			dataOff += 4
		}
		copy(body[dataOff:], avp.Data)
	}

	totalLen := headerLen + len(body)
	if totalLen > maxMessageSize {
		return nil, fmt.Errorf("diameter: message too large (%d bytes)", totalLen)
	}

	ver := m.Header.Version
	if ver == 0 {
		ver = ProtocolVersion
	}

	frame := make([]byte, totalLen)
	frame[0] = ver
	frame[1] = byte(totalLen >> 16)
	frame[2] = byte(totalLen >> 8)
	frame[3] = byte(totalLen)
	frame[4] = m.Header.Flags
	frame[5] = byte(m.Header.CommandCode >> 16)
	frame[6] = byte(m.Header.CommandCode >> 8)
	frame[7] = byte(m.Header.CommandCode)
	binary.BigEndian.PutUint32(frame[8:12], m.Header.ApplicationID)
	binary.BigEndian.PutUint32(frame[12:16], m.Header.HopByHop)
	binary.BigEndian.PutUint32(frame[16:20], m.Header.EndToEnd)
	copy(frame[headerLen:], body)
	return frame, nil
}

// Decode parses a single complete Diameter frame.
func Decode(frame []byte) (*Message, error) {
	if len(frame) < headerLen {
		return nil, fmt.Errorf("diameter: short frame (%d bytes)", len(frame))
	}
	msgLen := int(frame[1])<<16 | int(frame[2])<<8 | int(frame[3])
	if msgLen < headerLen || msgLen > len(frame) {
		return nil, fmt.Errorf("diameter: invalid message length %d (have %d)", msgLen, len(frame))
	}
	hdr := Header{
		Version:       frame[0],
		Length:        uint32(msgLen),
		Flags:         frame[4],
		CommandCode:   uint32(frame[5])<<16 | uint32(frame[6])<<8 | uint32(frame[7]),
		ApplicationID: binary.BigEndian.Uint32(frame[8:12]),
		HopByHop:      binary.BigEndian.Uint32(frame[12:16]),
		EndToEnd:      binary.BigEndian.Uint32(frame[16:20]),
	}

	var avps []AVP
	off := headerLen
	for off < msgLen {
		if msgLen-off < avpHeaderLen {
			return nil, fmt.Errorf("diameter: truncated AVP header at offset %d", off)
		}
		code := binary.BigEndian.Uint32(frame[off : off+4])
		flags := frame[off+4]
		avpLen := int(frame[off+5])<<16 | int(frame[off+6])<<8 | int(frame[off+7])
		hdrSize := avpHeaderLen
		var vendorID uint32
		if flags&AVPFlagVendor != 0 {
			hdrSize += 4
		}
		if avpLen < hdrSize || off+avpLen > msgLen {
			return nil, fmt.Errorf("diameter: invalid AVP length %d at offset %d", avpLen, off)
		}
		dataOff := off + avpHeaderLen
		if flags&AVPFlagVendor != 0 {
			vendorID = binary.BigEndian.Uint32(frame[dataOff : dataOff+4])
			dataOff += 4
		}
		dataLen := avpLen - hdrSize
		data := make([]byte, dataLen)
		copy(data, frame[dataOff:dataOff+dataLen])
		avps = append(avps, AVP{
			Code:     code,
			Flags:    flags,
			VendorID: vendorID,
			Data:     data,
		})
		padded := (avpLen + 3) &^ 3
		off += padded
	}

	return &Message{Header: hdr, AVPs: avps}, nil
}

// FrameParser accumulates streamed TCP bytes and extracts complete Diameter messages.
type FrameParser struct {
	buf []byte
}

// NewFrameParser returns an initialized streaming Diameter frame parser.
func NewFrameParser() *FrameParser {
	return &FrameParser{}
}

// Feed appends raw bytes to the internal buffer and returns all complete
// Diameter messages parsed so far.
func (p *FrameParser) Feed(data []byte) ([]*Message, error) {
	p.buf = append(p.buf, data...)
	var msgs []*Message
	for len(p.buf) >= headerLen {
		msgLen := int(p.buf[1])<<16 | int(p.buf[2])<<8 | int(p.buf[3])
		if msgLen < headerLen || msgLen > maxMessageSize {
			p.buf = nil
			return msgs, fmt.Errorf("diameter: invalid frame length %d", msgLen)
		}
		if len(p.buf) < msgLen {
			break
		}
		msg, err := Decode(p.buf[:msgLen])
		if err != nil {
			p.buf = nil
			return msgs, err
		}
		msgs = append(msgs, msg)
		remaining := len(p.buf) - msgLen
		if remaining > 0 {
			copy(p.buf, p.buf[msgLen:])
		}
		p.buf = p.buf[:remaining]
	}
	return msgs, nil
}

// Read reads from r until at least one complete Diameter message is decoded
// or an error occurs.
func (p *FrameParser) Read(r io.Reader) ([]*Message, error) {
	tmp := make([]byte, 4096)
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			msgs, perr := p.Feed(tmp[:n])
			if perr != nil {
				return msgs, perr
			}
			if len(msgs) > 0 {
				return msgs, nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

// NewCER builds a Capabilities-Exchange-Request message.
func NewCER(originHost, originRealm string, hbh, ete uint32) *Message {
	return &Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest,
			CommandCode:   CmdCapabilitiesExchange,
			ApplicationID: AppBase,
			HopByHop:      hbh,
			EndToEnd:      ete,
		},
		AVPs: []AVP{
			NewAVP(AVPOriginHost, originHost),
			NewAVP(AVPOriginRealm, originRealm),
		},
	}
}

// NewCEA builds a Capabilities-Exchange-Answer in response to a CER.
func NewCEA(req *Message, resultCode uint32, originHost, originRealm string) *Message {
	return &Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         0,
			CommandCode:   CmdCapabilitiesExchange,
			ApplicationID: req.Header.ApplicationID,
			HopByHop:      req.Header.HopByHop,
			EndToEnd:      req.Header.EndToEnd,
		},
		AVPs: []AVP{
			NewUint32AVP(AVPResultCode, resultCode),
			NewAVP(AVPOriginHost, originHost),
			NewAVP(AVPOriginRealm, originRealm),
		},
	}
}

// NewDWA builds a Device-Watchdog-Answer in response to a DWR.
func NewDWA(req *Message) *Message {
	return &Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         0,
			CommandCode:   CmdDeviceWatchdog,
			ApplicationID: req.Header.ApplicationID,
			HopByHop:      req.Header.HopByHop,
			EndToEnd:      req.Header.EndToEnd,
		},
		AVPs: []AVP{
			NewUint32AVP(AVPResultCode, 2001),
		},
	}
}

// NewUpdateLocationRequest builds an S6a Update-Location-Request (ULR).
func NewUpdateLocationRequest(imsi, originHost, originRealm, destRealm string, hbh, ete uint32) *Message {
	return &Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest | FlagProxiable,
			CommandCode:   CmdUpdateLocation,
			ApplicationID: AppS6a,
			HopByHop:      hbh,
			EndToEnd:      ete,
		},
		AVPs: []AVP{
			NewAVP(AVPUserIdentity, imsi),
			NewAVP(AVPOriginHost, originHost),
			NewAVP(AVPOriginRealm, originRealm),
			NewAVP(AVPDestinationRealm, destRealm),
		},
	}
}

// ParseIMSI extracts the User-Name (IMSI/SUCI) AVP from a Diameter frame.
func ParseIMSI(payload []byte) (string, error) {
	msg, err := Decode(payload)
	if err != nil {
		return "", err
	}
	imsi := msg.GetString(AVPUserIdentity)
	if imsi == "" {
		return "", errors.New("diameter: missing user identity AVP")
	}
	return imsi, nil
}
