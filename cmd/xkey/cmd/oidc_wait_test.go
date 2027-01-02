package cmd

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// waitMargin is what a wait leaves to the deadline of the test binary, so
	// that the test reports its own failure and its cleanups run.
	waitMargin = time.Minute
	// waitWithoutDeadline is the limit of a wait when the binary has none.
	waitWithoutDeadline = 5 * time.Minute
	// waitPace is the pause between two looks at a condition.
	waitPace = 10 * time.Millisecond
)

// errWaitLimit is the error of a wait that reached its limit.
var errWaitLimit = errors.New("it did not happen within the limit of the wait")

// endedEarlyError is the error of a wait during which the code under test
// ended. It wraps the error of that code, nil when it had none.
type endedEarlyError struct{ err error }

func (e *endedEarlyError) Error() string {
	if e.err == nil {
		return "the code under test ended first, without an error"
	}
	return "the code under test ended first: " + e.err.Error()
}

func (e *endedEarlyError) Unwrap() error { return e.err }

// waitLimit returns how long a wait may take that starts with left to the
// deadline of the test binary. Inside the margin, as with a short -timeout,
// it is half of what is left.
func waitLimit(left time.Duration) time.Duration {
	if left > waitMargin {
		return left - waitMargin
	}
	return left / 2
}

// waitUntil waits for something that must happen: until ready reports true. It
// returns an endedEarlyError when the code under test, which sends its result
// to done, ends first, and errWaitLimit when the deadline of the test binary is
// near. done is nil when there is no such code. After an error a last call of
// ready may still run, so the caller leaves alone what ready writes.
func waitUntil(t *testing.T, done <-chan error, ready func() bool) error {
	t.Helper()
	limit := waitWithoutDeadline
	if deadline, ok := t.Deadline(); ok {
		limit = waitLimit(time.Until(deadline))
	}
	return waitUntilLimit(limit, done, ready)
}

// requireUntil is waitUntil for a test that cannot go on without the event,
// which what names.
func requireUntil(t *testing.T, done <-chan error, what string, ready func() bool) {
	t.Helper()
	if err := waitUntil(t, done, ready); err != nil {
		t.Fatalf("waiting for %s: %v", what, err)
	}
}

// requireReceive waits for a value from events, or for its close, and returns
// the value. what names the event.
func requireReceive[T any](t *testing.T, events <-chan T, what string) T {
	t.Helper()
	var value T
	requireUntil(t, nil, what, func() bool {
		select {
		case value = <-events:
			return true
		default:
			return false
		}
	})
	return value
}

// waitUntilLimit is waitUntil with its limit given. It calls ready on another
// goroutine, one call at a time, so that a call that hangs does not hang the
// wait.
func waitUntilLimit(limit time.Duration, done <-chan error, ready func() bool) error {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	results := make(chan bool, 1)
	look := func() { results <- ready() }
	go look()

	var pause <-chan time.Time
	for {
		select {
		case happened := <-results:
			if happened {
				return nil
			}
			pause = time.After(waitPace)
		case <-pause:
			go look()
		case err := <-done:
			return &endedEarlyError{err: err}
		case <-timer.C:
			// On a busy machine the answer can be there as well.
			select {
			case happened := <-results:
				if happened {
					return nil
				}
			case err := <-done:
				return &endedEarlyError{err: err}
			default:
			}
			return fmt.Errorf("%w (%s)", errWaitLimit, limit)
		}
	}
}

func TestWaitUntilLimit_ReturnsAtTheEvent(t *testing.T) {
	looks := 0
	err := waitUntilLimit(waitWithoutDeadline, make(chan error), func() bool {
		looks++
		return looks == 3
	})
	require.NoError(t, err)
	assert.Equal(t, 3, looks, "no look after the event")
}

func TestWaitUntilLimit_ReturnsTheErrorOfCodeThatEndsFirst(t *testing.T) {
	errCode := errors.New("made-up failure of the login")
	never := func() bool { return false }

	done := make(chan error, 1)
	done <- errCode
	err := waitUntilLimit(waitWithoutDeadline, done, never)
	require.ErrorIs(t, err, errCode)
	require.NotErrorIs(t, err, errWaitLimit)
	assert.Contains(t, err.Error(), "the code under test ended first: made-up failure of the login")

	done <- nil
	err = waitUntilLimit(waitWithoutDeadline, done, never)
	var ended *endedEarlyError
	require.ErrorAs(t, err, &ended)
	assert.NoError(t, ended.err)
	assert.Contains(t, err.Error(), "ended first, without an error")
}

func TestWaitUntilLimit_FailsClearlyAtItsLimit(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	for name, ready := range map[string]func() bool{
		"never happens": func() bool { return false },
		"look hangs":    func() bool { <-hang; return false },
	} {
		t.Run(name, func(t *testing.T) {
			err := waitUntilLimit(30*time.Millisecond, make(chan error), ready)
			require.ErrorIs(t, err, errWaitLimit)
			assert.EqualError(t, err, "it did not happen within the limit of the wait (30ms)")
		})
	}
}

func TestWaitLimit_LeavesTheMargin(t *testing.T) {
	assert.Equal(t, 49*time.Minute, waitLimit(50*time.Minute))
	assert.Equal(t, time.Second, waitLimit(waitMargin+time.Second))
	assert.Equal(t, 15*time.Second, waitLimit(30*time.Second), "a short -timeout still gets a wait")
}

func TestRequireReceive_ReturnsTheValueOrTheClose(t *testing.T) {
	events := make(chan string, 1)
	events <- "opened"
	assert.Equal(t, "opened", requireReceive(t, events, "a value"))
	close(events)
	assert.Empty(t, requireReceive(t, events, "the close"))
}
