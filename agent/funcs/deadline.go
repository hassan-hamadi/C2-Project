package funcs

import (
	"time"
)

// Per-request deadlines for the agent's outbound HTTP exchanges.
//
// They are applied per request through http.NewRequestWithContext rather
// than through a blanket http.Client.Timeout so each request class can
// carry its own bound: a uniform client timeout would kill large `get`
// uploads mid-flight on slow links, while small envelope posts need to
// fail fast when a connection stalls or is silently blackholed.
//
// Both values are package variables so tests can shorten them instead of
// sleeping for real minutes.

// TelemetryRequestTimeout bounds small envelope posts: agent check-ins and
// task result submissions. These payloads are tiny and normally complete in
// well under a second, so a stalled exchange fails fast and the existing
// retry paths (jittered check-in loop, durable result outbox) take over.
var TelemetryRequestTimeout = 30 * time.Second

// TransferRequestTimeout bounds file transfers: `get` uploads and
// `download` fetches. It is deliberately much larger so slow links can
// finish large transfers. The deadline covers dialing, the REALITY
// handshake in REALITY builds, the exchange itself, and reading the
// response body.
var TransferRequestTimeout = 15 * time.Minute
