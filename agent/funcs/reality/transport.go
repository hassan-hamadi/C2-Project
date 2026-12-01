package reality

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// TransportConfig holds the parameters needed to establish a REALITY+VLESS
// tunnel and bridge it into Go's HTTP transport layer.
type TransportConfig struct {
	// VPS is the address of the Xray REALITY server (for example, "203.0.113.10:443").
	VPS string

	// Reality holds the REALITY handshake credentials.
	Reality *Config

	// VLESS credentials
	UUID     []byte // 16-byte VLESS client UUID
	DestIP   string // VLESS destination IP (typically "127.0.0.1")
	DestPort uint16 // VLESS destination port (typically 5000)
}

// decoyLookupTimeout bounds the best-effort DNS resolution of the decoy
// domain. The lookup exists to produce browser-like DNS telemetry ahead of
// the TLS connection, so it must never delay the connection for long or
// block it on failure.
var decoyLookupTimeout = 5 * time.Second

// resolveDecoyAddresses resolves a hostname with the system resolver.
// Injectable for tests.
var resolveDecoyAddresses = func(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

// dialEdgeConnection dials the Xray REALITY listener. Injectable for tests.
var dialEdgeConnection = func(ctx context.Context, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
}

// lookupDecoy resolves the decoy domain so DNS telemetry matches the TLS
// SNI the way a real browser behaves. The answers are intentionally not
// used for dialing: the edge address is the operator's listener, not the
// decoy's IP. The lookup is best effort; a missing name or a failed
// resolution is ignored so an isolated network without DNS cannot break
// check-ins, and the real C2 hostname never appears in DNS.
func lookupDecoy(ctx context.Context, serverName string) {
	if serverName == "" {
		return
	}
	lookupCtx, cancel := context.WithTimeout(ctx, decoyLookupTimeout)
	defer cancel()
	_, _ = resolveDecoyAddresses(lookupCtx, serverName)
}

// vlessConn wraps a REALITY UConn and lazily strips the VLESS response header
// on the first Read. Xray buffers the VLESS response header until it has
// downlink data. If we tried to read it in DialContext, the HTTP request that
// produces the downlink has not been sent yet, which would deadlock. The wrapper
// consumes the 2-byte header (version + addons length) plus any addon bytes
// on the first Read call, which happens after the HTTP request is written.
type vlessConn struct {
	net.Conn
	once    sync.Once
	initErr error
}

// Read consumes the VLESS response header on the first call, then passes
// through to the underlying connection for all subsequent reads.
func (v *vlessConn) Read(b []byte) (int, error) {
	v.once.Do(func() {
		// VLESS response: [version(1)] [addons_len(1)] [addons(N)]
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(v.Conn, hdr); err != nil {
			v.initErr = fmt.Errorf("vless response header: %w", err)
			return
		}
		if hdr[0] != 0 {
			v.initErr = fmt.Errorf("vless response version: got %d, want 0", hdr[0])
			return
		}
		if hdr[1] > 0 {
			addons := make([]byte, hdr[1])
			if _, err := io.ReadFull(v.Conn, addons); err != nil {
				v.initErr = fmt.Errorf("vless response addons: %w", err)
				return
			}
		}
	})
	if v.initErr != nil {
		return 0, v.initErr
	}
	return v.Conn.Read(b)
}

// NewHTTPTransport creates a stdlib http.Transport whose DialContext establishes
// a REALITY+VLESS tunnel to the C2 server. Every HTTP request the agent makes
// through this transport is tunnelled through a uTLS ClientHello preset for the
// configured decoy domain.
//
// Connection pooling works naturally: http.Transport caches connections by host,
// and HTTP/1.1 keep-alive operates over the VLESS stream (VLESS adds no framing
// after the initial request/response headers).
func NewHTTPTransport(cfg *TransportConfig) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Resolve the decoy domain before dialing so DNS telemetry
			// matches the TLS SNI the way a browser behaves. Best effort:
			// the answers are not dialed, and failures never block the
			// edge connection.
			if cfg.Reality != nil {
				lookupDecoy(ctx, cfg.Reality.ServerName)
			}

			tcpConn, err := dialEdgeConnection(ctx, cfg.VPS)
			if err != nil {
				return nil, fmt.Errorf("reality transport: tcp dial %s: %w", cfg.VPS, err)
			}

			uConn, err := Dial(tcpConn, cfg.Reality, ctx)
			if err != nil {
				tcpConn.Close()
				return nil, fmt.Errorf("reality transport: handshake: %w", err)
			}

			frame, err := VLESSRequest(cfg.UUID, cfg.DestIP, cfg.DestPort)
			if err != nil {
				uConn.Close()
				return nil, fmt.Errorf("reality transport: vless frame: %w", err)
			}
			if _, err := uConn.Write(frame); err != nil {
				uConn.Close()
				return nil, fmt.Errorf("reality transport: vless write: %w", err)
			}

			// The first Read consumes Xray's response header after the request is sent.
			return &vlessConn{Conn: uConn}, nil
		},

		// A small pool avoids reconnecting during bursts of concurrent tasks.
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
	}
}
