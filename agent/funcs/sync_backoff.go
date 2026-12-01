package funcs

import (
	"math"
	"math/rand"
	"time"
)

// Check-in gaps follow a long-tailed log-normal distribution instead of a
// bounded uniform draw. Uniform [min, max] jitter leaves a hard bounding
// box that statistical beacon scoring extracts given enough observation
// time; a skewed distribution with an occasional long tail matches how
// session-based application traffic actually spaces requests.
//
// Mapping from the build-time jitter fields:
//   - SyncDelayMin is the distribution's median.
//   - SyncDelayMax is its 90th percentile, so roughly one gap in ten
//     runs longer than the configured maximum.
//   - The remaining tail is bounded by logTailCapMultiple so rare gaps
//     stay operationally responsive.
//
// When no tasks are dispatched for consecutive cycles, IdleBackoffFactor
// scales the gap up (the way real background-sync clients back off when
// idle) and the combined delay is clamped by idleBackoffTotalCapMultiple.

const (
	// zP90 is the standard normal quantile of the 90th percentile.
	zP90 = 1.2815515655446004

	// logTailCapMultiple bounds a single log-normal gap as a multiple of
	// the configured maximum.
	logTailCapMultiple = 3.0

	// logFloorDivisor bounds how far below the median a rare short gap
	// may fall.
	logFloorDivisor = 4.0

	// idleBackoffGrowth multiplies the gap for each consecutive idle cycle.
	idleBackoffGrowth = 1.5

	// idleBackoffCapMultiple caps the idle growth factor.
	idleBackoffCapMultiple = 5.0

	// idleBackoffTotalCapMultiple caps the final delay (gap times the
	// idle factor) as a multiple of the configured maximum.
	idleBackoffTotalCapMultiple = 10.0
)

// LogNormalGap returns one check-in gap draw. min is the median of the
// distribution and max is its 90th percentile. A degenerate range returns
// min unchanged.
func LogNormalGap(min, max time.Duration) time.Duration {
	if min <= 0 || max <= min {
		return min
	}
	sigma := math.Log(float64(max)/float64(min)) / zP90
	gap := float64(min) * math.Exp(sigma*rand.NormFloat64())

	tail := logTailCapMultiple * float64(max)
	if gap > tail {
		gap = tail
	}
	floor := float64(min) / logFloorDivisor
	if gap < floor {
		gap = floor
	}
	return time.Duration(gap)
}

// IdleBackoffFactor returns the multiplier applied after idleCycles
// consecutive cycles dispatched no tasks. It saturates at
// idleBackoffCapMultiple; activity resets the count to zero.
func IdleBackoffFactor(idleCycles int) float64 {
	if idleCycles <= 0 {
		return 1
	}
	factor := math.Pow(idleBackoffGrowth, float64(idleCycles))
	if factor > idleBackoffCapMultiple {
		factor = idleBackoffCapMultiple
	}
	return factor
}

// NextSyncDelay returns the next check-in delay: one log-normal gap scaled
// by the idle backoff factor, clamped to idleBackoffTotalCapMultiple times
// max so a long-idle agent stays reachable.
func NextSyncDelay(min, max time.Duration, idleCycles int) time.Duration {
	if min <= 0 || max <= min {
		return min
	}
	delay := time.Duration(float64(LogNormalGap(min, max)) * IdleBackoffFactor(idleCycles))
	ceiling := time.Duration(idleBackoffTotalCapMultiple * float64(max))
	if delay > ceiling {
		delay = ceiling
	}
	return delay
}

// DelayNextSync waits for the next check-in interval.
func DelayNextSync(min, max time.Duration, idleCycles int) {
	time.Sleep(NextSyncDelay(min, max, idleCycles))
}
