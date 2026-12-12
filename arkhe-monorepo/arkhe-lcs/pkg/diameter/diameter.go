// Package diameter implements a lightweight RFC 6733 Diameter binary codec and
// streaming frame parser used by the ARKHE-LCS DRA, udm-bridge, and S6a/SLg
// handlers.
package diameter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// Diameter header flags (RFC 6733 Section 3).
const (
	FlagRequest   uint8 = 0x80
	FlagProxiable uint8 = 0x40
	FlagError     uint8 = 0x20
)

// Diameter command codes.
const (
	CmdCapabilitiesExchange uint32 = 257
	CmdDeviceWatchdog       uint32 = 280
	CmdUpdateLocation       uint32 = 316
	CmdAuthenticationInfo   uint32 = 318
	CmdProvideLocation      uint32 = 8388620
)

// Diameter application IDs.
const (
	AppCommon uint32 = 0
	AppS6a    uint32 = 16777251
	AppSLg    uint32 = 16777255
)

// Standard Diameter AVP codes.
const (
	AVPUserIdentity     uint32 = 1
	AVPOriginHost       uint32 = 264
	AVPResultCode       uint32 = 268
	AVPDestinationRealm uint32 = 283
	AVPOriginRealm      uint32 = 296
)

const (
	headerLen  = 20
	avpHeadLen = 8
	maxMsgLen  = 1 << 20 // 1 MiB safety cap per frame
)

// Header is the 20-byte RFC 6733 Diameter message header.
type Header struct {
	Version       uint8
	Flags         uint8
	CommandCode   uint32
	ApplicationID uint32
	HopByHop      uint32
	EndToEnd      uint32
}

// IsRequest reports whether the Request (R) bit is set.
func (h Header) IsRequest() bool {
	return h.Flags&FlagRequest != 0
}

// AVP represents a single Diameter Attribute-Value Pair.
type AVP struct {
	Code  uint32
	Flags uint8
	Data  []byte
}

// NewAVP creates a UTF8String/OctetString AVP.
func NewAVP(code uint32, val string) AVP {
	return AVP{
		Code: code,
		Data: []byte(val),
	}
}

// NewAVPUint32 creates a 4-byte big-endian Unsigned32 AVP.
func NewAVPUint32(code uint32, val uint32) AVP {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], val)
	return AVP{
		Code: code,
		Data: b[:],
	}
}

// String returns the AVP payload as a string.
func (a *AVP) String() string {
	if a == nil {
		return ""
	}
	return string(a.Data)
}

// Uint32 decodes the AVP payload as a uint32, supporting both ASCII decimal
// strings (used by diagnostic AVPs) and RFC 6733 4-byte big-endian Unsigned32.
func (a *AVP) Uint32() uint32 {
	if a == nil || len(a.Data) == 0 {
		return 0
	}
	if isASCIIDigits(a.Data) {
		v, err := strconv.ParseUint(string(a.Data), 10, 32)
		if err == nil {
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

// Message is a Diameter message consisting of a header and zero or more AVPs.
type Message struct {
	Header Header
	AVPs   []AVP
}

// Get returns the first AVP matching code, or nil if absent.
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
	ver := m.Header.Version
	if ver == 0 {
		ver = 1
	}

	totalLen := headerLen
	for _, a := range m.AVPs {
		avpLen := avpHeadLen + len(a.Data)
		pad := (4 - (avpLen % 4)) % 4
		totalLen += avpLen + pad
	}
	if totalLen > maxMsgLen || totalLen > 0xffffff {
		return nil, fmt.Errorf("diameter: message too large (%d bytes)", totalLen)
	}

	buf := make([]byte, totalLen)
	buf[0] = ver
	buf[1] = byte(totalLen >> 16)
	buf[2] = byte(totalLen >> 8)
	buf[3] = byte(totalLen)
	buf[4] = m.Header.Flags
	buf[5] = byte(m.Header.CommandCode >> 16)
	buf[6] = byte(m.Header.CommandCode >> 8)
	buf[7] = byte(m.Header.CommandCode)
	binary.BigEndian.PutUint32(buf[8:12], m.Header.ApplicationID)
	binary.BigEndian.PutUint32(buf[12:16], m.Header.HopByHop)
	binary.BigEndian.PutUint32(buf[16:20], m.Header.EndToEnd)

	off := headerLen
	for _, a := range m.AVPs {
		avpLen := avpHeadLen + len(a.Data)
		binary.BigEndian.PutUint32(buf[off:off+4], a.Code)
		buf[off+4] = a.Flags
		buf[off+5] = byte(avpLen >> 16)
		buf[off+6] = byte(avpLen >> 8)
		buf[off+7] = byte(avpLen)
		copy(buf[off+8:off+avpLen], a.Data)
		pad := (4 - (avpLen % 4)) % 4
		off += avpLen + pad
	}
	return buf, nil
}

// Decode parses a single complete Diameter frame.
func Decode(frame []byte) (*Message, error) {
	if len(frame) < headerLen {
		return nil, errors.New("diameter: frame shorter than header")
	}
	ver := frame[0]
	if ver != 1 {
		return nil, fmt.Errorf("diameter: unsupported version %d", ver)
	}
	msgLen := int(frame[1])<<16 | int(frame[2])<<8 | int(frame[3])
	if msgLen < headerLen || msgLen > len(frame) {
		return nil, fmt.Errorf("diameter: invalid message length %d (frame %d)", msgLen, len(frame))
	}
	msg := &Message{
		Header: Header{
			Version:       ver,
			Flags:         frame[4],
			CommandCode:   uint32(frame[5])<<16 | uint32(frame[6])<<8 | uint32(frame[7]),
			ApplicationID: binary.BigEndian.Uint32(frame[8:12]),
			HopByHop:      binary.BigEndian.Uint32(frame[12:16]),
			EndToEnd:      binary.BigEndian.Uint32(frame[16:20]),
		},
	}

	off := headerLen
	for off < msgLen {
		if msgLen-off < avpHeadLen {
			return nil, errors.New("diameter: truncated AVP header")
		}
		code := binary.BigEndian.Uint32(frame[off : off+4])
		flags := frame[off+4]
		avpLen := int(frame[off+5])<<16 | int(frame[off+6])<<8 | int(frame[off+7])
		hdrSize := avpHeadLen
		if flags&0x80 != 0 { // Vendor-Specific (V) bit
			hdrSize = 12
		}
		if avpLen < hdrSize || off+avpLen > msgLen {
			return nil, fmt.Errorf("diameter: invalid AVP length %d", avpLen)
		}
		data := make([]byte, avpLen-hdrSize)
		copy(data, frame[off+hdrSize:off+avpLen])
		msg.AVPs = append(msg.AVPs, AVP{
			Code:  code,
			Flags: flags,
			Data:  data,
		})
		pad := (4 - (avpLen % 4)) % 4
		off += avpLen + pad
	}
	return msg, nil
}

// FrameParser reassembles Diameter messages from a byte stream.
type FrameParser struct {
	buf []byte
}

// NewFrameParser returns a new streaming Diameter frame parser.
func NewFrameParser() *FrameParser {
	return &FrameParser{}
}

// Feed appends raw bytes to the parser buffer and returns any complete messages.
func (p *FrameParser) Feed(data []byte) ([]*Message, error) {
	if len(data) > 0 {
		p.buf = append(p.buf, data...)
	}
	var msgs []*Message
	for len(p.buf) >= headerLen {
		if p.buf[0] != 1 {
			return msgs, fmt.Errorf("diameter: invalid version %d", p.buf[0])
		}
		msgLen := int(p.buf[1])<<16 | int(p.buf[2])<<8 | int(p.buf[3])
		if msgLen < headerLen || msgLen > maxMsgLen {
			return msgs, fmt.Errorf("diameter: invalid frame length %d", msgLen)
		}
		if len(p.buf) < msgLen {
			break
		}
		m, err := Decode(p.buf[:msgLen])
		if err != nil {
			return msgs, err
		}
		msgs = append(msgs, m)
		p.buf = p.buf[msgLen:]
	}
	if len(p.buf) == 0 {
		p.buf = nil
	}
	return msgs, nil
}

// Read reads from r until at least one complete Diameter message is parsed or
// an error occurs.
func (p *FrameParser) Read(r io.Reader) ([]*Message, error) {
	tmp := make([]byte, 8192)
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
			Version:       1,
			Flags:         FlagRequest,
			CommandCode:   CmdCapabilitiesExchange,
			ApplicationID: AppCommon,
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
func NewCEA(cer *Message, resultCode uint32, originHost, originRealm string) *Message {
	var hbh, ete uint32
	if cer != nil {
		hbh = cer.Header.HopByHop
		ete = cer.Header.EndToEnd
	}
	return &Message{
		Header: Header{
			Version:       1,
			Flags:         0,
			CommandCode:   CmdCapabilitiesExchange,
			ApplicationID: AppCommon,
			HopByHop:      hbh,
			EndToEnd:      ete,
		},
		AVPs: []AVP{
			NewAVPUint32(AVPResultCode, resultCode),
			NewAVP(AVPOriginHost, originHost),
			NewAVP(AVPOriginRealm, originRealm),
		},
	}
}

// NewDWA builds a Device-Watchdog-Answer in response to a DWR.
func NewDWA(dwr *Message) *Message {
	var hbh, ete uint32
	if dwr != nil {
		hbh = dwr.Header.HopByHop
		ete = dwr.Header.EndToEnd
	}
	return &Message{
		Header: Header{
			Version:       1,
			Flags:         0,
			CommandCode:   CmdDeviceWatchdog,
			ApplicationID: AppCommon,
			HopByHop:      hbh,
			EndToEnd:      ete,
		},
		AVPs: []AVP{
			NewAVPUint32(AVPResultCode, 2001),
		},
	}
}

// NewUpdateLocationRequest builds an S6a Update-Location-Request (ULR).
func NewUpdateLocationRequest(imsi, originHost, originRealm, destRealm string, hbh, ete uint32) *Message {
	return &Message{
		Header: Header{
			Version:       1,
			Flags:         FlagRequest | FlagProxiable,
			CommandCode:   CmdUpdateLocation,
			ApplicationID: AppS6a,
			HopByHop:      hbh,
			EndToEnd:      ete,
		},
		AVPs: []AVP{
			NewAVP(AVPOriginHost, originHost),
			NewAVP(AVPOriginRealm, originRealm),
			NewAVP(AVPDestinationRealm, destRealm),
			NewAVP(AVPUserIdentity, imsi),
		},
	}
}

// ParseIMSI extracts the subscriber identity (IMSI/SUCI) from a raw Diameter
// frame's User-Name AVP.
func ParseIMSI(payload []byte) (string, error) {
	msg, err := Decode(payload)
	if err != nil {
		return "", err
	}
	id := msg.GetString(AVPUserIdentity)
	if id == "" {
		return "", errors.New("diameter: missing User-Name AVP")
	}
	return id, nil
}
