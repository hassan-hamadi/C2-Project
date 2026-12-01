package funcs

import (
	"encoding/base64"
	"sort"
	"testing"
	"time"
)

// LogNormalGap tests

// Every draw must land inside the supported bounds: no lower than a
// quarter of the median, no higher than the tail cap.
func TestLogNormalGap_InBounds(t *testing.T) {
	min := 8 * time.Second
	max := 15 * time.Second
	const samples = 100_000

	for i := 0; i < samples; i++ {
		d := LogNormalGap(min, max)
		if d < min/4 || d > 3*max {
			t.Fatalf("sample %d out of bounds: got %v, want [%v, %v)", i, d, min/4, 3*max)
		}
	}
}

// A degenerate range must return min without panicking.
func TestLogNormalGap_DegenerateRange(t *testing.T) {
	cases := []struct {
		name     string
		min, max time.Duration
	}{
		{"equal", 10 * time.Second, 10 * time.Second},
		{"inverted", 15 * time.Second, 8 * time.Second},
		{"zero min", 0, 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if d := LogNormalGap(tc.min, tc.max); d != tc.min {
				t.Errorf("degenerate range: got %v, want %v (min)", d, tc.min)
			}
		})
	}
}

// The distribution must actually be long-tailed around the configured
// quantiles: the empirical median lands near min, the empirical P90 lands
// near max, and a meaningful share of draws exceeds max. Tight uniform
// jitter would fail the last assertion.
func TestLogNormalGap_Quantiles(t *testing.T) {
	min := 8 * time.Second
	max := 15 * time.Second
	const samples = 100_000

	drawn := make([]time.Duration, samples)
	for i := range drawn {
		drawn[i] = LogNormalGap(min, max)
	}

	// Sort for quantile inspection.
	sortDurations(drawn)

	median := drawn[samples/2]
	p90 := drawn[samples*9/10]
	aboveMax := 0
	for _, d := range drawn {
		if d > max {
			aboveMax++
		}
	}

	if median < min/2 || median > min*2 {
		t.Errorf("median %v not near configured median %v", median, min)
	}
	if p90 < max/2 || p90 > max*2 {
		t.Errorf("P90 %v not near configured P90 %v", p90, max)
	}
	ratio := float64(aboveMax) / float64(samples)
	if ratio < 0.03 || ratio > 0.20 {
		t.Errorf("%.1f%% of gaps exceeded max; want roughly 10%%", ratio*100)
	}
}

func sortDurations(d []time.Duration) {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
}

// IdleBackoffFactor tests

func TestIdleBackoffFactor(t *testing.T) {
	if f := IdleBackoffFactor(0); f != 1 {
		t.Errorf("idle 0: got %v, want 1", f)
	}
	if f := IdleBackoffFactor(-3); f != 1 {
		t.Errorf("negative idle: got %v, want 1", f)
	}
	if f := IdleBackoffFactor(1); f != 1.5 {
		t.Errorf("idle 1: got %v, want 1.5", f)
	}
	if f := IdleBackoffFactor(2); f != 2.25 {
		t.Errorf("idle 2: got %v, want 2.25", f)
	}
	// The factor saturates instead of growing without bound.
	for _, idle := range []int{4, 10, 100, 1000} {
		if f := IdleBackoffFactor(idle); f != 5 {
			t.Errorf("idle %d: got %v, want capped 5", idle, f)
		}
	}
}

// NextSyncDelay tests

// The combined delay (gap times the idle factor) must never exceed the
// total cap, and a degenerate range returns min.
func TestNextSyncDelay_RespectsTotalCap(t *testing.T) {
	min := 8 * time.Second
	max := 15 * time.Second
	cap := 10 * max

	for idle := 0; idle <= 50; idle++ {
		for i := 0; i < 200; i++ {
			d := NextSyncDelay(min, max, idle)
			if d > cap {
				t.Fatalf("idle %d: delay %v exceeds cap %v", idle, d, cap)
			}
		}
	}

	if d := NextSyncDelay(10*time.Second, 10*time.Second, 5); d != 10*time.Second {
		t.Errorf("degenerate range: got %v, want min", d)
	}
}

// Idle delays must be longer on average than active ones: the backoff
// factor must actually reach the final delay.
func TestNextSyncDelay_IdleGrows(t *testing.T) {
	min := 8 * time.Second
	max := 15 * time.Second

	active := 0
	for i := 0; i < 2000; i++ {
		active += int(NextSyncDelay(min, max, 0))
	}
	idle := 0
	for i := 0; i < 2000; i++ {
		idle += int(NextSyncDelay(min, max, 10))
	}
	if idle <= active {
		t.Fatalf("idle mean %d not above active mean %d", idle/2000, active/2000)
	}
}

// DelayNextSync tests

// Makes sure DelayNextSync actually sleeps within the capped bound. Uses
// milliseconds so the test finishes fast.
func TestDelayNextSync_Timing(t *testing.T) {
	min := 10 * time.Millisecond
	max := 50 * time.Millisecond

	start := time.Now()
	DelayNextSync(min, max, 0)
	elapsed := time.Since(start)

	// Give generous slack for OS scheduling variance and the log-normal
	// tail: the draw may reach the 3x tail cap.
	if elapsed < min/4 {
		t.Errorf("slept too short: %v", elapsed)
	}
	if elapsed > 3*max+100*time.Millisecond {
		t.Errorf("slept too long: %v", elapsed)
	}
}

// Makes sure passing degenerate bounds doesn't cause a panic.
func TestDelayNextSync_DegenerateDoesNotPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("DelayNextSync panicked on degenerate range: %v", r)
		}
	}()
	DelayNextSync(5*time.Millisecond, 5*time.Millisecond, 2)
}

// RandomPadding tests

// Padding must decode to a length within the configured bounds on every
// draw, including when tests narrow the range.
func TestRandomPadding_LengthBounds(t *testing.T) {
	prevMin, prevMax := PadLengthMin, PadLengthMax
	t.Cleanup(func() { PadLengthMin, PadLengthMax = prevMin, prevMax })

	for _, bounds := range [][2]int{{16, 512}, {16, 16}, {40, 41}} {
		PadLengthMin, PadLengthMax = bounds[0], bounds[1]
		for i := 0; i < 500; i++ {
			pad := RandomPadding()
			raw, err := base64.StdEncoding.DecodeString(pad)
			if err != nil {
				t.Fatalf("bounds %v: pad is not valid base64: %v", bounds, err)
			}
			if len(raw) < PadLengthMin || len(raw) > PadLengthMax {
				t.Fatalf("bounds %v: decoded length %d out of range", bounds, len(raw))
			}
		}
	}
}

// Padding must vary so idle check-ins do not repeat identical byte counts.
func TestRandomPadding_Varies(t *testing.T) {
	seen := make(map[string]bool)
	const samples = 100
	for i := 0; i < samples; i++ {
		seen[RandomPadding()] = true
	}
	if len(seen) < samples-1 {
		t.Fatalf("only %d distinct pads out of %d draws", len(seen), samples)
	}
}

// Padding must round-trip through the envelope seal so a padded check-in
// decrypts cleanly.
func TestRandomPadding_SurvivesEnvelopeSeal(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	payload := []byte(`{"agent_id":"fixture","pad":"` + RandomPadding() + `"}`)

	sealed, err := SealTelemetry(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := UnsealTelemetry(key, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened) != string(payload) {
		t.Fatalf("padding changed the plaintext: %q", opened)
	}
}
