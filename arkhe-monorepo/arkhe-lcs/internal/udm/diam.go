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

const defaultDiameterTimeout = 10 * time.Second

// DiameterClient conecta-se a um peer Diameter (HSS/UDM ou DRA). As operações
// de escrita e leitura em GetSubscriberData são serializadas sob ioMu e
// respeitam o deadline derivado de ctx (ou defaultDiameterTimeout quando ctx
// não possui deadline).
type DiameterClient struct {
	addr        string
	originHost  string
	originRealm string

	ioMu  sync.Mutex
	mu    sync.Mutex
	conn  net.Conn
	hbh   uint32
	ete   uint32
	ready bool
}

// ioDeadline retorna o deadline de I/O derivado de ctx ou, na ausência de
// deadline no contexto, o limite padrão defaultDiameterTimeout.
func (c *DiameterClient) ioDeadline(ctx context.Context) time.Time {
	if ctx != nil {
		if d, ok := ctx.Deadline(); ok {
			return d
		}
	}
	return time.Now().Add(defaultDiameterTimeout)
}

// NewDiameter returns a Diameter transport for the given peer address.
func NewDiameter(addr, originHost, originRealm string) *DiameterClient {
	return &DiameterClient{
		addr:        addr,
		originHost:  originHost,
		originRealm: originRealm,
		hbh:         uint32(time.Now().UnixNano()),
		ete:         uint32(time.Now().UnixNano()),
	}
}

// Name reports "udm-diameter".
func (c *DiameterClient) Name() string { return "udm-diameter" }

// nextIDsLocked gera o próximo par Hop-by-Hop / End-to-End. O chamador deve
// manter c.mu bloqueado.
func (c *DiameterClient) nextIDsLocked() (uint32, uint32) {
	c.hbh++
	c.ete++
	return c.hbh, c.ete
}

// ensureReady performs the CER/CEA handshake on first use.
func (c *DiameterClient) ensureReady(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return fmt.Errorf("%w: dial %s: %w", ErrUnavailable, c.addr, err)
	}
	c.conn = conn
	failConn := func(err error) error {
		_ = conn.Close()
		c.conn = nil
		return err
	}
	deadline := c.ioDeadline(ctx)
	if err := conn.SetDeadline(deadline); err != nil {
		return failConn(fmt.Errorf("%w: deadline: %v", ErrUnavailable, err))
	}
	// CER
	hbh, ete := c.nextIDsLocked()
	cer := diameter.NewCER(c.originHost, c.originRealm, hbh, ete)
	cer.Header.Flags = diameter.FlagRequest | diameter.FlagProxiable
	frame, err := cer.Encode()
	if err != nil {
		return failConn(err)
	}
	if _, err := conn.Write(frame); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return failConn(fmt.Errorf("%w: %w", ErrUnavailable, ctxErr))
		}
		return failConn(err)
	}
	parser := diameter.NewFrameParser()
	for {
		msgs, err := parser.Read(conn)
		if err != nil && err != io.EOF {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return failConn(fmt.Errorf("%w: %w", ErrUnavailable, ctxErr))
			}
			return failConn(err)
		}
		for _, m := range msgs {
			if m.Header.CommandCode == diameter.CmdCapabilitiesExchange && !m.Header.IsRequest() {
				rc := m.Get(diameter.AVPResultCode)
				if rc == nil || rc.Uint32() != 2001 {
					return failConn(fmt.Errorf("udm: CER rejected, result-code %v", rc))
				}
				c.ready = true
				return nil
			}
		}
		if err != nil {
			return failConn(fmt.Errorf("%w: no CEA before EOF", ErrUnavailable))
		}
	}
}

// GetSubscriberData issues an S6a ULR and parses the ULA.
func (c *DiameterClient) GetSubscriberData(ctx context.Context, imsi string) (SubscriberData, error) {
	if err := ctx.Err(); err != nil {
		return SubscriberData{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}

	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	if err := ctx.Err(); err != nil {
		return SubscriberData{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err := c.ensureReady(ctx); err != nil {
		return SubscriberData{}, err
	}

	c.mu.Lock()
	conn := c.conn
	if conn == nil {
		c.mu.Unlock()
		return SubscriberData{}, fmt.Errorf("%w: connection closed", ErrUnavailable)
	}
	hbh, ete := c.nextIDsLocked()
	c.mu.Unlock()

	ulr := diameter.NewUpdateLocationRequest(imsi, c.originHost, c.originRealm, c.originRealm, hbh, ete)
	frame, err := ulr.Encode()
	if err != nil {
		return SubscriberData{}, err
	}

	deadline := c.ioDeadline(ctx)
	if err := conn.SetDeadline(deadline); err != nil {
		return SubscriberData{}, fmt.Errorf("%w: deadline: %v", ErrUnavailable, err)
	}

	if ctx.Done() != nil {
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				_ = conn.SetDeadline(time.Now())
			case <-done:
			}
		}()
		defer func() {
			close(done)
			wg.Wait()
		}()
	}

	if _, err := conn.Write(frame); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return SubscriberData{}, fmt.Errorf("%w: %w", ErrUnavailable, ctxErr)
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
				return SubscriberData{}, fmt.Errorf("%w: %w", ErrUnavailable, context.DeadlineExceeded)
			}
		}
		return SubscriberData{}, fmt.Errorf("%w: write: %v", ErrUnavailable, err)
	}

	parser := diameter.NewFrameParser()
	for {
		msgs, err := parser.Read(conn)
		if err != nil && err != io.EOF {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return SubscriberData{}, fmt.Errorf("%w: %w", ErrUnavailable, ctxErr)
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
					return SubscriberData{}, fmt.Errorf("%w: %w", ErrUnavailable, context.DeadlineExceeded)
				}
				return SubscriberData{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
			}
			return SubscriberData{}, err
		}
		for _, m := range msgs {
			if m.Header.CommandCode == diameter.CmdUpdateLocation && m.Header.HopByHop == hbh {
				rc := m.Get(diameter.AVPResultCode)
				if rc != nil && rc.Uint32() == 2001 {
					msisdn := ""
					if a := m.Get(1401); a != nil {
						msisdn = a.String()
					}
					return SubscriberData{IMSI: imsi, MSISDN: msisdn, Source: "udm-diameter"}, nil
				}
				return SubscriberData{}, ErrSubscriberNotFound
			}
		}
		if err == io.EOF {
			return SubscriberData{}, fmt.Errorf("%w: closed before ULA", ErrUnavailable)
		}
	}
}

// AuthenticationInformation is not implemented on the Diameter transport; callers
// use the HTTP/2 transport for 5G AKA vectors.
func (c *DiameterClient) AuthenticationInformation(ctx context.Context, imsi, snName string, numVectors int) ([]AuthVector, error) {
	return nil, fmt.Errorf("udm: 5G AKA vectors require HTTP/2 SBI transport")
}

// Close closes the underlying connection.
func (c *DiameterClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	c.ready = false
	return err
}
