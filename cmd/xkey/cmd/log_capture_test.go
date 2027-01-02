// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package cmd

import (
	"io"
	"log/slog"
	"testing"
)

// captureDefaultLog temporarily replaces slog's default logger with one
// that writes to the returned buffer, and restores the previous default
// when the test ends. It has no build tag because both ble-tagged tests
// (device_pair_flow_test.go) and untagged tests (oath_barrier_test.go,
// oidc_barrier_test.go) call it. The returned log has a lock, because a
// goroutine another test left behind can still write to the default logger.
func captureDefaultLog(t *testing.T) *eventLog {
	t.Helper()
	return captureDefaultLogAs(t, func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) })
}

// captureDefaultLogAs is captureDefaultLog with the handler, and so the format
// and the level, that newHandler returns.
func captureDefaultLogAs(t *testing.T, newHandler func(w io.Writer) slog.Handler) *eventLog {
	t.Helper()
	logs := newEventLog(nil)
	previous := slog.Default()
	slog.SetDefault(slog.New(newHandler(logs)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return logs
}
