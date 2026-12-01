package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"endpoint-telemetry/funcs"
)

// stalledServer returns a test server whose handlers block until release is
// closed, plus a cleanup that unblocks them before the server shuts down.
func stalledServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, release <-chan struct{})) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, release)
	}))
	t.Cleanup(func() {
		close(release)
		server.Close()
	})
	return server
}

// A stalled server must not hold an envelope post past its per-request
// deadline. This reproduces the failure mode observed while debugging the
// Xray loopback blackhole: a connection that accepts the request but never
// answers used to freeze the agent until the peer closed it.
func TestTransmitSecureTelemetryTimesOutOnStalledServer(t *testing.T) {
	previous := funcs.TelemetryRequestTimeout
	funcs.TelemetryRequestTimeout = 50 * time.Millisecond
	t.Cleanup(func() { funcs.TelemetryRequestTimeout = previous })

	server := stalledServer(t, func(w http.ResponseWriter, r *http.Request, release <-chan struct{}) {
		<-release
		_, _ = w.Write([]byte(`{"data": ""}`))
	})

	start := time.Now()
	_, err := transmitSecureTelemetry(server.URL, map[string]string{"probe": "timeout"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("stalled response was reported as success")
	}
	if elapsed >= time.Second {
		t.Fatalf("request outlived its deadline: %v", elapsed)
	}
}

// The deadline covers reading the response body, not just receiving the
// response header. A server that answers and then stalls mid-body must
// fail within the same bound.
func TestTransmitSecureTelemetryTimesOutOnStalledResponseBody(t *testing.T) {
	previous := funcs.TelemetryRequestTimeout
	funcs.TelemetryRequestTimeout = 50 * time.Millisecond
	t.Cleanup(func() { funcs.TelemetryRequestTimeout = previous })

	server := stalledServer(t, func(w http.ResponseWriter, r *http.Request, release <-chan struct{}) {
		w.Header().Set("Content-Length", "4096")
		_, _ = w.Write([]byte(`{"data": "`))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-release
	})

	start := time.Now()
	_, err := transmitSecureTelemetry(server.URL, map[string]string{"probe": "timeout"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("stalled response body was reported as success")
	}
	if elapsed >= time.Second {
		t.Fatalf("body read outlived its deadline: %v", elapsed)
	}
}
