package reality

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestNewHTTPTransportIdleTimeout(t *testing.T) {
	transport := NewHTTPTransport(&TransportConfig{})
	defer transport.CloseIdleConnections()
	if transport.IdleConnTimeout != 90*time.Second {
		t.Fatalf("IdleConnTimeout = %v; want 90 seconds", transport.IdleConnTimeout)
	}
}

// A REALITY dial must resolve the decoy domain before connecting to the
// edge, so DNS telemetry precedes the TLS flow the way browser traffic
// does. The resolved answers are never dialed; the edge address is.
func TestNewHTTPTransportResolvesDecoyBeforeEdgeDial(t *testing.T) {
	previousResolve := resolveDecoyAddresses
	previousDial := dialEdgeConnection
	t.Cleanup(func() {
		resolveDecoyAddresses = previousResolve
		dialEdgeConnection = previousDial
	})

	var order []string
	resolveDecoyAddresses = func(ctx context.Context, host string) ([]string, error) {
		order = append(order, "lookup:"+host)
		return []string{"198.51.100.10"}, nil
	}
	dialEdgeConnection = func(ctx context.Context, addr string) (net.Conn, error) {
		order = append(order, "dial:"+addr)
		// The other end closes immediately, so the handshake fails fast.
		// This test only observes the lookup/dial ordering.
		client, server := net.Pipe()
		server.Close()
		return client, nil
	}

	transport := NewHTTPTransport(&TransportConfig{
		VPS:     "203.0.113.7:443",
		Reality: &Config{ServerName: "decoy.example"},
	})
	defer transport.CloseIdleConnections()

	_, _ = transport.DialContext(context.Background(), "tcp", "127.0.0.1:5000")

	if len(order) != 2 ||
		order[0] != "lookup:decoy.example" ||
		order[1] != "dial:203.0.113.7:443" {
		t.Fatalf("unexpected lookup/dial sequence: %v", order)
	}
}

// The decoy lookup is best effort: resolver errors, an empty decoy name,
// and an already-expired context must all be tolerated without panicking
// or blocking.
func TestLookupDecoyToleratesFailures(t *testing.T) {
	previousResolve := resolveDecoyAddresses
	t.Cleanup(func() { resolveDecoyAddresses = previousResolve })

	calls := 0
	resolveDecoyAddresses = func(ctx context.Context, host string) ([]string, error) {
		calls++
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}

	// Resolver errors are ignored.
	lookupDecoy(context.Background(), "decoy.example")

	// An empty decoy name skips the resolver entirely.
	lookupDecoy(context.Background(), "")
	if calls != 1 {
		t.Fatalf("empty name reached the resolver %d times", calls-1)
	}

	// An expired context still returns promptly.
	expired, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	lookupDecoy(expired, "decoy.example")
	if calls != 2 {
		t.Fatalf("unexpected resolver call count: %d", calls)
	}
}

// The lookup must carry its own short deadline so a slow resolver cannot
// consume the whole request budget before the connection is dialed.
func TestLookupDecoyBoundsResolverDeadline(t *testing.T) {
	previousResolve := resolveDecoyAddresses
	t.Cleanup(func() { resolveDecoyAddresses = previousResolve })

	var seen context.Context
	resolveDecoyAddresses = func(ctx context.Context, host string) ([]string, error) {
		seen = ctx
		return nil, nil
	}

	before := time.Now()
	lookupDecoy(context.Background(), "decoy.example")

	deadline, ok := seen.Deadline()
	if !ok {
		t.Fatal("decoy lookup carried no deadline")
	}
	budget := deadline.Sub(before)
	if budget <= 0 || budget > decoyLookupTimeout+2*time.Second {
		t.Fatalf("decoy lookup deadline %v out of bounds (want at most %v)",
			budget, decoyLookupTimeout)
	}

	// A parent deadline earlier than the cap must win.
	parent, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	lookupDecoy(parent, "decoy.example")
	parentDeadline, _ := parent.Deadline()
	seenDeadline, ok := seen.Deadline()
	if !ok {
		t.Fatal("decoy lookup lost the parent deadline")
	}
	if seenDeadline.After(parentDeadline) {
		t.Fatalf("lookup deadline %v outlives parent deadline %v", seenDeadline, parentDeadline)
	}
}

func TestNewHTTPTransportReusesIdleConnection(t *testing.T) {
	transport := NewHTTPTransport(&TransportConfig{})
	defer transport.CloseIdleConnections()
	dials := 0
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		dials++
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			for i := 0; i < 2; i++ {
				request, err := http.ReadRequest(reader)
				if err != nil {
					return
				}
				request.Body.Close()
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}
		}()
		return client, nil
	}
	client := &http.Client{Transport: transport}
	for i := 0; i < 2; i++ {
		response, err := client.Get("http://fixture.invalid/checkin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
	}
	if dials != 1 {
		t.Fatalf("got %d dials for two requests; want one reused connection", dials)
	}
}

func TestVlessConn_ReadZeroAddons(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	vconn := &vlessConn{Conn: client}

	payload := []byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest")

	go func() {
		// VLESS response header: version=0, addons_len=0
		server.Write([]byte{0x00, 0x00})
		server.Write(payload)
	}()

	buf := make([]byte, 1024)
	n, err := vconn.Read(buf)
	if err != nil {
		t.Fatalf("unexpected read error: %v", err)
	}

	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("expected payload %q, got %q", payload, buf[:n])
	}

	// Subsequent reads pass directly to underlying connection
	go func() {
		server.Write([]byte("more-data"))
	}()

	n2, err := vconn.Read(buf)
	if err != nil {
		t.Fatalf("unexpected second read error: %v", err)
	}
	if string(buf[:n2]) != "more-data" {
		t.Fatalf("expected 'more-data', got %q", buf[:n2])
	}
}

func TestVlessConn_ReadWithAddons(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	vconn := &vlessConn{Conn: client}
	payload := []byte("data-after-addons")

	go func() {
		// VLESS response: version=0, addons_len=4, 4 addon bytes
		server.Write([]byte{0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF})
		server.Write(payload)
	}()

	buf := make([]byte, 1024)
	n, err := vconn.Read(buf)
	if err != nil {
		t.Fatalf("unexpected read error: %v", err)
	}

	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("expected %q, got %q", payload, buf[:n])
	}
}

func TestVlessConn_TruncatedHeader(t *testing.T) {
	client, server := net.Pipe()

	vconn := &vlessConn{Conn: client}

	go func() {
		server.Write([]byte{0x00}) // only 1 byte instead of 2
		server.Close()
	}()

	buf := make([]byte, 1024)
	_, err := vconn.Read(buf)
	if err == nil {
		t.Fatal("expected error on truncated header, got nil")
	}
}

func TestVlessConn_RejectsUnsupportedVersion(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	vconn := &vlessConn{Conn: client}
	go func() {
		_, _ = server.Write([]byte{0x01, 0x00})
	}()

	buf := make([]byte, 1)
	if _, err := vconn.Read(buf); err == nil || err.Error() != "vless response version: got 1, want 0" {
		t.Fatalf("Read() error = %v, want unsupported version error", err)
	}
}

func TestVlessConn_TruncatedAddons(t *testing.T) {
	client, server := net.Pipe()

	vconn := &vlessConn{Conn: client}

	go func() {
		// claims 5 addon bytes but only sends 2 before closing
		server.Write([]byte{0x00, 0x05, 0x01, 0x02})
		server.Close()
	}()

	buf := make([]byte, 1024)
	_, err := vconn.Read(buf)
	if err == nil {
		t.Fatal("expected error on truncated addons, got nil")
	}
}

func TestVlessConn_HTTPRoundTrip(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	vconn := &vlessConn{Conn: client}

	go func() {
		// In real operation, Xray receives the HTTP request, forwards to backend,
		// and writes the VLESS response header when downlink data is available.
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}

		body, _ := io.ReadAll(req.Body)
		req.Body.Close()

		// Write VLESS response header
		server.Write([]byte{0x00, 0x00})

		// Write HTTP response
		content := append([]byte("echo:"), body...)
		resp := &http.Response{
			StatusCode:    200,
			ProtoMajor:    1,
			ProtoMinor:    1,
			ContentLength: int64(len(content)),
			Header:        make(http.Header),
			Body:          io.NopCloser(bytes.NewBuffer(content)),
		}
		resp.Write(server)
	}()

	tr := &http.Transport{
		Dial: func(network, addr string) (net.Conn, error) {
			return vconn, nil
		},
	}
	httpClient := &http.Client{Transport: tr}

	resp, err := httpClient.Post("http://mock-c2/api/test", "text/plain", bytes.NewBufferString("hello-world"))
	if err != nil {
		t.Fatalf("HTTP request failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}

	expected := "echo:hello-world"
	if string(respBody) != expected {
		t.Fatalf("expected response %q, got %q", expected, string(respBody))
	}
}
