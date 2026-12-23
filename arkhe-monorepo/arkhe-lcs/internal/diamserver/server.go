// Package diamserver implements the Diameter server side of the ARKHE-LCS
// control plane: it accepts CER/CEA, DWR/DWA, and dispatches S6a (ULR/ULA,
// AIR/AIA) and SLg (PLR/PLA) commands to the udm.Client and ring pipeline.
package diamserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"arkhe-lcs/internal/ring"
	"arkhe-lcs/internal/udm"
	"arkhe-lcs/pkg/diameter"
	"arkhe-lcs/pkg/throttle"
)

const (
	diamResultNoCommonSecurity uint32 = 5010
	defaultUDMTimeout                 = 5 * time.Second
)

// Handler resolves subscriber data through a udm.Client.
type Handler struct {
	Client       udm.Client
	Ring         *ring.Buffer
	Capacity     float64
	Origin       string
	Realm        string
	AllowedPeers map[string]struct{}
	RequireMTLS  bool
	// UDMTimeout bounds outbound UDM calls from handleULR/handleAIR.
	// Values <= 0 fall back to defaultUDMTimeout.
	UDMTimeout time.Duration

	mu     sync.Mutex
	tps    map[net.Addr]*meter
	served atomic.Int64
}

// meter tracks per-connection request rate. Instances are registered on demand
// in Handler.tps, evicted when Serve exits, and synchronized via mu.
type meter struct {
	mu   sync.Mutex
	t    time.Time
	cnt  int
	rate float64
}

// NewHandler returns a configured Diameter handler that fails closed by
// requiring mTLS and an explicit peer allowlist unless configured otherwise.
func NewHandler(client udm.Client, rb *ring.Buffer, capacity float64, origin, realm string) *Handler {
	return &Handler{
		Client:       client,
		Ring:         rb,
		Capacity:     capacity,
		Origin:       origin,
		Realm:        realm,
		AllowedPeers: make(map[string]struct{}),
		RequireMTLS:  true,
		UDMTimeout:   defaultUDMTimeout,
		tps:          make(map[net.Addr]*meter),
	}
}

func (h *Handler) udmTimeout() time.Duration {
	if h.UDMTimeout > 0 {
		return h.UDMTimeout
	}
	return defaultUDMTimeout
}

func (h *Handler) udmContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), h.udmTimeout())
}

// SetPeerAuth configures the explicit Diameter peer allowlist and whether
// mutual TLS is required on peer connections.
func (h *Handler) SetPeerAuth(allowedPeers []string, requireMTLS bool) {
	allow := make(map[string]struct{}, len(allowedPeers))
	for _, p := range allowedPeers {
		p = strings.TrimSpace(p)
		if p != "" {
			allow[p] = struct{}{}
		}
	}
	h.AllowedPeers = allow
	h.RequireMTLS = requireMTLS
}

// Served returns the number of handled commands.
func (h *Handler) Served() int64 { return h.served.Load() }

// Serve accepts a single Diameter peer connection and answers commands.
func (h *Handler) Serve(conn net.Conn) {
	peerAddr := conn.RemoteAddr()
	defer h.removeMeter(peerAddr)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))

	// CER/CEA handshake.
	if err := h.handshake(conn); err != nil {
		return
	}

	parser := diameter.NewFrameParser()
	for {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
		msgs, err := parser.Read(conn)
		if err != nil {
			if err == io.EOF {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		for _, m := range msgs {
			h.dispatch(conn, m)
		}
	}
}

func (h *Handler) handshake(conn net.Conn) error {
	var peerCert *x509.Certificate
	if h.RequireMTLS {
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			return errUnauthorizedPeer
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			return err
		}
		state := tlsConn.ConnectionState()
		if !state.HandshakeComplete || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return errUnauthorizedPeer
		}
		peerCert = state.PeerCertificates[0]
	}

	parser := diameter.NewFrameParser()
	for {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		msgs, err := parser.Read(conn)
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.CommandCode == diameter.CmdCapabilitiesExchange && m.Header.IsRequest() {
				originHost := m.GetString(diameter.AVPOriginHost)
				if !h.authorizePeer(originHost, peerCert) {
					cea := diameter.NewCEA(m, diamResultNoCommonSecurity, h.Origin, h.Realm)
					if b, encErr := cea.Encode(); encErr == nil {
						_, _ = conn.Write(b)
					}
					return errUnauthorizedPeer
				}
				cea := diameter.NewCEA(m, 2001, h.Origin, h.Realm)
				b, err := cea.Encode()
				if err != nil {
					return err
				}
				_, err = conn.Write(b)
				return err
			}
		}
	}
}

func (h *Handler) authorizePeer(originHost string, peerCert *x509.Certificate) bool {
	if !h.RequireMTLS && len(h.AllowedPeers) == 0 {
		return true
	}
	if originHost == "" {
		return false
	}
	if _, ok := h.AllowedPeers[originHost]; !ok {
		return false
	}
	if h.RequireMTLS {
		if peerCert == nil || !certMatchesIdentity(peerCert, originHost) {
			return false
		}
	}
	return true
}

func certMatchesIdentity(cert *x509.Certificate, identity string) bool {
	if cert == nil || identity == "" {
		return false
	}
	if cert.Subject.CommonName == identity {
		return true
	}
	for _, dns := range cert.DNSNames {
		if strings.EqualFold(dns, identity) {
			return true
		}
	}
	return false
}

func (h *Handler) dispatch(conn net.Conn, m *diameter.Message) {
	h.served.Add(1)
	h.recordHit(conn.RemoteAddr())

	switch {
	case m.Header.CommandCode == diameter.CmdDeviceWatchdog && m.Header.IsRequest():
		h.write(conn, diameter.NewDWA(m))
	case m.Header.CommandCode == diameter.CmdUpdateLocation && m.Header.IsRequest():
		h.handleULR(conn, m)
	case m.Header.CommandCode == diameter.CmdAuthenticationInfo && m.Header.IsRequest():
		h.handleAIR(conn, m)
	case m.Header.CommandCode == diameter.CmdProvideLocation && m.Header.IsRequest():
		h.handlePLR(conn, m)
	default:
		log.Printf("diamserver: unhandled cmd %d", m.Header.CommandCode)
	}
}

func (h *Handler) handleULR(conn net.Conn, m *diameter.Message) {
	imsi := m.GetString(diameter.AVPUserIdentity)
	if imsi == "" {
		log.Printf("diamserver: ULR without IMSI")
		return
	}
	_ = h.Ring.Push(struct{ Command, IMSI string }{Command: "ULR", IMSI: imsi})

	ctx, cancel := h.udmContext()
	defer cancel()
	sd, err := h.Client.GetSubscriberData(ctx, imsi)
	rc := uint32(5001) // DIAMETER_ERROR_USER_UNKNOWN
	msisdn := ""
	if err == nil {
		rc = 2001
		msisdn = sd.MSISDN
	}
	ula := &diameter.Message{
		Header: diameter.Header{
			Flags:         diameter.FlagProxiable,
			CommandCode:   diameter.CmdUpdateLocation,
			ApplicationID: diameter.AppS6a,
			HopByHop:      m.Header.HopByHop,
			EndToEnd:      m.Header.EndToEnd,
		},
		AVPs: []diameter.AVP{
			diameter.NewAVP(diameter.AVPResultCode, itoa(rc)),
			diameter.NewAVP(diameter.AVPOriginHost, h.Origin),
			diameter.NewAVP(diameter.AVPOriginRealm, h.Realm),
			diameter.NewAVP(1401, msisdn), // MSISDN
		},
	}
	h.write(conn, ula)
}

func (h *Handler) handleAIR(conn net.Conn, m *diameter.Message) {
	imsi := m.GetString(diameter.AVPUserIdentity)
	if imsi == "" {
		return
	}
	snName := m.GetString(1465) // Serving-Network
	_ = h.Ring.Push(struct{ Command, IMSI string }{Command: "AIR", IMSI: imsi})

	ctx, cancel := h.udmContext()
	defer cancel()
	vecs, err := h.Client.AuthenticationInformation(ctx, imsi, snName, 1)
	rc := uint32(5001)
	var autn, xres, randv string
	if err == nil && len(vecs) > 0 {
		rc = 2001
		autn, xres, randv = vecs[0].Autn, vecs[0].Xres, vecs[0].Rand
	}
	// Note: full AIR/AIA carries structured E-UTRAN-Vector payloads; here we
	// expose the vector fields as diagnostic AVPs to keep the codec simple.
	aia := &diameter.Message{
		Header: diameter.Header{
			Flags:         diameter.FlagProxiable,
			CommandCode:   diameter.CmdAuthenticationInfo,
			ApplicationID: diameter.AppS6a,
			HopByHop:      m.Header.HopByHop,
			EndToEnd:      m.Header.EndToEnd,
		},
		AVPs: []diameter.AVP{
			diameter.NewAVP(diameter.AVPResultCode, itoa(rc)),
			diameter.NewAVP(diameter.AVPOriginHost, h.Origin),
			diameter.NewAVP(diameter.AVPOriginRealm, h.Realm),
			diameter.NewAVP(1413, autn),  // Authentication-Info (diag)
			diameter.NewAVP(1411, xres),  // E-UTRAN-Vector (diag)
			diameter.NewAVP(1471, randv), // RES-Sync (diag)
		},
	}
	h.write(conn, aia)
}

func (h *Handler) handlePLR(conn net.Conn, m *diameter.Message) {
	msisdn := m.GetString(1401) // MSISDN
	_ = h.Ring.Push(struct{ Command, MSISDN string }{Command: "PLR", MSISDN: msisdn})
	pla := &diameter.Message{
		Header: diameter.Header{
			Flags:         diameter.FlagProxiable,
			CommandCode:   diameter.CmdProvideLocation,
			ApplicationID: diameter.AppSLg,
			HopByHop:      m.Header.HopByHop,
			EndToEnd:      m.Header.EndToEnd,
		},
		AVPs: []diameter.AVP{
			diameter.NewAVP(diameter.AVPResultCode, itoa(2001)),
			diameter.NewAVP(diameter.AVPOriginHost, h.Origin),
			diameter.NewAVP(diameter.AVPOriginRealm, h.Realm),
		},
	}
	h.write(conn, pla)
}

func (h *Handler) write(conn net.Conn, m *diameter.Message) {
	b, err := m.Encode()
	if err != nil {
		log.Printf("diamserver: encode: %v", err)
		return
	}
	_, _ = conn.Write(b)
}

func (h *Handler) recordHit(addr net.Addr) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tps == nil {
		h.tps = make(map[net.Addr]*meter)
	}
	m, ok := h.tps[addr]
	if !ok {
		m = &meter{t: time.Now()}
		h.tps[addr] = m
	}
	m.inc()
}

func (h *Handler) removeMeter(addr net.Addr) {
	if addr == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.tps, addr)
}

func (m *meter) inc() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	el := now.Sub(m.t)
	m.cnt++
	if el >= time.Second {
		m.rate = float64(m.cnt) / el.Seconds()
		m.cnt, m.t = 0, now
	}
}

func (m *meter) currentRate() float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rate
}

// ThrottleFactor returns the current pipeline throttle factor.
func (h *Handler) ThrottleFactor() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	var total float64
	for _, m := range h.tps {
		total += m.currentRate()
	}
	return throttle.Factor(total, h.Capacity)
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

var (
	errStopped          = errors.New("diamserver: stopped")
	errUnauthorizedPeer = errors.New("diamserver: unauthorized peer")
)
