package udm

// diam.go implements the Diameter S6a transport to a legacy HSS/UDM. It speaks
// CER/CEA, DWR/DWA and ULR/ULA against a remote Diameter peer over TCP.

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"arkhe-lcs/pkg/diameter"
)

const (
	defaultDiameterTimeout     = 10 * time.Second
	defaultDiameterDialTimeout = 5 * time.Second
)

type pendingResponse struct {
	msg *diameter.Message
	err error
}

// DiameterOption configures a DiameterClient.
type DiameterOption func(*DiameterClient)

// WithDiameterTimeout sets the fallback per-request timeout applied when a
// caller context does not carry a deadline.
func WithDiameterTimeout(d time.Duration) DiameterOption {
	return func(c *DiameterClient) { c.timeout = d }
}

// DiameterClient connects to a Diameter peer (HSS/UDM or a DRA fronting one).
// Requests are safe for concurrent use: writes are serialized via writeMu and
// responses are correlated by HopByHop ID through the pending dispatch map.
type DiameterClient struct {
	addr        string
	originHost  string
	originRealm string
	timeout     time.Duration

	mu       sync.Mutex
	writeMu  sync.Mutex
	conn     net.Conn
	hbh      uint32
	ete      uint32
	ready    bool
	pending  map[uint32]chan pendingResponse
	readDone chan struct{}
}

// NewDiameter returns a Diameter transport for the given peer address.
func NewDiameter(addr, originHost, originRealm string, opts ...DiameterOption) *DiameterClient {
	c := &DiameterClient{
		addr:        addr,
		originHost:  originHost,
		originRealm: originRealm,
		timeout:     defaultDiameterTimeout,
		hbh:         uint32(time.Now().UnixNano()),
		ete:         uint32(time.Now().UnixNano()),
		pending:     make(map[uint32]chan pendingResponse),
	}
	for _, o := range opts {
		if o != nil {
			o(c)
		}
	}
	return c
}

func (c *DiameterClient) effectiveTimeout() time.Duration {
	if c.timeout > 0 {
		return c.timeout
	}
	return defaultDiameterTimeout
}

func (c *DiameterClient) withRequestDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.effectiveTimeout())
}

// Name reports "udm-diameter".
func (c *DiameterClient) Name() string { return "udm-diameter" }

// nextIDsLocked returns the next Hop-by-Hop / End-to-End ID pair. Caller must hold c.mu.
func (c *DiameterClient) nextIDsLocked() (uint32, uint32) {
	c.hbh++
	c.ete++
	return c.hbh, c.ete
}

func (c *DiameterClient) nextIDs() (uint32, uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nextIDsLocked()
}

func (c *DiameterClient) removePending(hbh uint32) {
	c.mu.Lock()
	delete(c.pending, hbh)
	c.mu.Unlock()
}

func (c *DiameterClient) writeFrame(ctx context.Context, conn net.Conn, frame []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(c.effectiveTimeout())
	}
	if err := conn.SetWriteDeadline(dl); err != nil {
		return err
	}
	_, err := conn.Write(frame)
	return err
}

// ensureReady performs the CER/CEA handshake on first use and launches the
// dedicated reader loop for HopByHop-multiplexed responses.
func (c *DiameterClient) ensureReady(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready && c.conn != nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	dialer := net.Dialer{Timeout: defaultDiameterDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return fmt.Errorf("%w: dial %s: %w", ErrUnavailable, c.addr, err)
	}

	handshakeDone := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-handshakeDone:
		}
	}()
	stopWatcher := func() {
		close(handshakeDone)
		<-watcherDone
	}

	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(c.effectiveTimeout())
	}
	if err := conn.SetDeadline(dl); err != nil {
		stopWatcher()
		_ = conn.Close()
		return err
	}

	// CER
	hbh, ete := c.nextIDsLocked()
	cer := diameter.NewCER(c.originHost, c.originRealm, hbh, ete)
	cer.Header.Flags = diameter.FlagRequest | diameter.FlagProxiable
	frame, err := cer.Encode()
	if err != nil {
		stopWatcher()
		_ = conn.Close()
		return err
	}
	if err := c.writeFrame(ctx, conn, frame); err != nil {
		stopWatcher()
		_ = conn.Close()
		return fmt.Errorf("%w: write CER: %w", ErrUnavailable, err)
	}
	parser := diameter.NewFrameParser()
	for {
		if err := conn.SetReadDeadline(dl); err != nil {
			stopWatcher()
			_ = conn.Close()
			return err
		}
		msgs, err := parser.Read(conn)
		if err != nil && err != io.EOF {
			stopWatcher()
			_ = conn.Close()
			if ctx.Err() != nil {
				return fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
			}
			return fmt.Errorf("%w: read CEA: %w", ErrUnavailable, err)
		}
		for _, m := range msgs {
			if m.Header.CommandCode == diameter.CmdCapabilitiesExchange && !m.Header.IsRequest() {
				rc := m.Get(diameter.AVPResultCode)
				if rc == nil || rc.Uint32() != 2001 {
					stopWatcher()
					_ = conn.Close()
					return fmt.Errorf("udm: CER rejected, result-code %v", rc)
				}
				stopWatcher()
				_ = conn.SetDeadline(time.Time{})
				c.conn = conn
				c.ready = true
				if c.pending == nil {
					c.pending = make(map[uint32]chan pendingResponse)
				}
				done := make(chan struct{})
				c.readDone = done
				go c.readLoop(conn, parser, done)
				return nil
			}
		}
		if err != nil {
			stopWatcher()
			_ = conn.Close()
			return fmt.Errorf("%w: no CEA before EOF", ErrUnavailable)
		}
	}
}

func (c *DiameterClient) readLoop(conn net.Conn, parser *diameter.FrameParser, done chan struct{}) {
	defer close(done)
	for {
		msgs, err := parser.Read(conn)
		for _, m := range msgs {
			if m.Header.CommandCode == diameter.CmdDeviceWatchdog && m.Header.IsRequest() {
				if dwa, encErr := diameter.NewDWA(m).Encode(); encErr == nil {
					_ = c.writeFrame(context.Background(), conn, dwa)
				}
				continue
			}
			c.mu.Lock()
			ch, ok := c.pending[m.Header.HopByHop]
			if ok {
				delete(c.pending, m.Header.HopByHop)
			}
			c.mu.Unlock()
			if ok {
				ch <- pendingResponse{msg: m}
			}
		}
		if err != nil {
			failErr := fmt.Errorf("%w: closed before ULA: %w", ErrUnavailable, err)
			c.mu.Lock()
			if c.conn == conn {
				c.conn = nil
				c.ready = false
				c.readDone = nil
				for hbh, ch := range c.pending {
					delete(c.pending, hbh)
					ch <- pendingResponse{err: failErr}
				}
			}
			c.mu.Unlock()
			_ = conn.Close()
			return
		}
	}
}

// GetSubscriberData issues an S6a ULR and correlates the ULA by HopByHop ID.
func (c *DiameterClient) GetSubscriberData(ctx context.Context, imsi string) (SubscriberData, error) {
	reqCtx, cancel := c.withRequestDeadline(ctx)
	defer cancel()
	if err := reqCtx.Err(); err != nil {
		return SubscriberData{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err := c.ensureReady(reqCtx); err != nil {
		return SubscriberData{}, err
	}

	ch := make(chan pendingResponse, 1)
	c.mu.Lock()
	if !c.ready || c.conn == nil {
		c.mu.Unlock()
		return SubscriberData{}, fmt.Errorf("%w: connection not ready", ErrUnavailable)
	}
	conn := c.conn
	hbh, ete := c.nextIDsLocked()
	if c.pending == nil {
		c.pending = make(map[uint32]chan pendingResponse)
	}
	c.pending[hbh] = ch
	c.mu.Unlock()
	defer c.removePending(hbh)

	ulr := diameter.NewUpdateLocationRequest(imsi, c.originHost, c.originRealm, c.originRealm, hbh, ete)
	frame, err := ulr.Encode()
	if err != nil {
		return SubscriberData{}, err
	}
	if err := c.writeFrame(reqCtx, conn, frame); err != nil {
		return SubscriberData{}, fmt.Errorf("%w: write: %w", ErrUnavailable, err)
	}

	select {
	case resp := <-ch:
		if resp.err != nil {
			return SubscriberData{}, resp.err
		}
		m := resp.msg
		if m == nil {
			return SubscriberData{}, fmt.Errorf("%w: empty response", ErrUnavailable)
		}
		if m.Header.CommandCode != diameter.CmdUpdateLocation {
			return SubscriberData{}, fmt.Errorf("%w: unexpected command code %d", ErrUnavailable, m.Header.CommandCode)
		}
		rc := m.Get(diameter.AVPResultCode)
		if rc != nil && rc.Uint32() == 2001 {
			msisdn := ""
			if a := m.Get(1401); a != nil {
				msisdn = a.String()
			}
			return SubscriberData{IMSI: imsi, MSISDN: msisdn, Source: "udm-diameter"}, nil
		}
		return SubscriberData{}, ErrSubscriberNotFound
	case <-reqCtx.Done():
		return SubscriberData{}, fmt.Errorf("%w: %w", ErrUnavailable, reqCtx.Err())
	}
}

// AuthenticationInformation is not implemented on the Diameter transport; callers
// use the HTTP/2 transport for 5G AKA vectors.
func (c *DiameterClient) AuthenticationInformation(ctx context.Context, imsi, snName string, numVectors int) ([]AuthVector, error) {
	return nil, fmt.Errorf("udm: 5G AKA vectors require HTTP/2 SBI transport")
}

// Close closes the underlying connection and unblocks any pending requests.
func (c *DiameterClient) Close() error {
	c.mu.Lock()
	conn := c.conn
	done := c.readDone
	c.conn = nil
	c.ready = false
	c.readDone = nil
	closeErr := fmt.Errorf("%w: client closed", ErrUnavailable)
	for hbh, ch := range c.pending {
		delete(c.pending, hbh)
		ch <- pendingResponse{err: closeErr}
	}
	c.mu.Unlock()

	var err error
	if conn != nil {
		err = conn.Close()
	}
	if done != nil {
		<-done
	}
	return err
}
