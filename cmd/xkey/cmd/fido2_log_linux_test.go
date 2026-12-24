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
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
)

// TestInitLogging_ACutRecordStaysAlone logs through the logger of the command
// line to a pipe that is full: the write of a confirmation stops in the middle
// and its refusal fails. Once the pipe has room again, the log holds the cut
// line alone, then the refusal and the next record.
func TestInitLogging_ACutRecordStaysAlone(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = r.Close() }()
	stderr, logger, file := os.Stderr, slog.Default(), logFile
	t.Cleanup(func() {
		os.Stderr, logFile = stderr, file
		slog.SetDefault(logger)
	})
	os.Stderr, logFile = w, ""
	withLoadedConfig(t, &xkeyconfig.Config{})
	require.NoError(t, initLogging())
	auditLog := audit.NewSlogLogger(slog.Default())
	touch := func(op audit.OperationType, request, rpName string) error {
		return auditLog.LogUserPresenceEvent(op, "fido2", true,
			map[string]any{audit.DetailRequestID: request, "rp_name": rpName})
	}

	// The record is larger than any pipe, so the write takes a part of it and
	// then waits for the deadline.
	require.NoError(t, w.SetWriteDeadline(time.Now().Add(200*time.Millisecond)))
	require.ErrorIs(t, touch(audit.OpUserPresenceConfirmed, "a", strings.Repeat("x", 4<<20)), os.ErrDeadlineExceeded)
	require.ErrorIs(t, touch(audit.OpUserPresenceCancelled, "a", ""), os.ErrDeadlineExceeded)

	require.NoError(t, w.SetWriteDeadline(time.Time{}))
	log := make(chan string, 1)
	go func() {
		raw, _ := io.ReadAll(r)
		log <- string(raw)
	}()
	require.NoError(t, touch(audit.OpUserPresenceRequested, "b", ""))
	require.NoError(t, w.Close())

	lines := strings.Split(strings.TrimSuffix(<-log, "\n"), "\n")
	require.Len(t, lines, 3)
	require.False(t, json.Valid([]byte(lines[0])), "the first line is not the cut one")
	for i, want := range []audit.OperationType{audit.OpUserPresenceCancelled, audit.OpUserPresenceRequested} {
		var record map[string]any
		require.NoError(t, json.Unmarshal([]byte(lines[i+1]), &record))
		require.Equal(t, string(want), record["operation"])
	}
}
