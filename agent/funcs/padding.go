package funcs

import (
	crand "crypto/rand"
	"encoding/base64"
	"math/rand"
)

// Randomized padding for envelope posts. Idle check-ins would otherwise
// repeat near-identical packet and byte counts every cycle, which beacon
// scoring treats as a strong signal. The padding travels inside the
// AES-256-GCM plaintext as a "pad" field, so the wire envelope, nonce
// replay handling, and result acknowledgements are unchanged; endpoints
// ignore the field because both sides read only the keys they know.

var (
	// PadLengthMin and PadLengthMax bound the random padding length in
	// decoded bytes. They are package variables so tests can narrow the
	// range.
	PadLengthMin = 16
	PadLengthMax = 512
)

// RandomPadding returns base64-encoded padding of a random length within
// [PadLengthMin, PadLengthMax]. The byte values carry no meaning; only
// the length matters on the wire.
func RandomPadding() string {
	span := PadLengthMax - PadLengthMin
	n := PadLengthMin
	if span > 0 {
		n += rand.Intn(span + 1)
	}
	buf := make([]byte, n)
	if _, err := crand.Read(buf); err != nil {
		// crypto/rand failure is exceptional; fill deterministically so
		// envelope assembly still succeeds with the chosen length.
		for i := range buf {
			buf[i] = byte(i)
		}
	}
	return base64.StdEncoding.EncodeToString(buf)
}
