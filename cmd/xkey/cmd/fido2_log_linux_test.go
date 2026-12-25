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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
)

// TestInitLogging_ALogFileCutByAnEarlierProcess: the log file ends in half an
// object. The first record of this process stands on a line of its own.
func TestInitLogging_ALogFileCutByAnEarlierProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xkey.log")
	require.NoError(t, os.WriteFile(path, []byte(`{"operation":"user_pre`), 0600))
	logger, file := slog.Default(), logFile
	t.Cleanup(func() {
		logFile = file
		slog.SetDefault(logger)
	})
	logFile = path
	withLoadedConfig(t, &xkeyconfig.Config{})
	require.NoError(t, initLogging())
	require.NoError(t, audit.NewSlogLogger(slog.Default()).LogUserPresenceEvent(
		audit.OpUserPresenceRequested, "fido2", true, nil))

	log, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(log), "\n"), "\n")
	require.Len(t, lines, 2, "%s", log)
	require.Equal(t, `{"operation":"user_pre`, lines[0])
	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &record))
	require.Equal(t, string(audit.OpUserPresenceRequested), record["operation"])
}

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
	// then waits. The deadline passes only after the first byte is in the pipe:
	// a write that starts after its deadline would leave no cut line.
	confirmed := make(chan error, 1)
	go func() { confirmed <- touch(audit.OpUserPresenceConfirmed, "a", strings.Repeat("x", 4<<20)) }()
	require.NoError(t, r.SetReadDeadline(time.Now().Add(time.Minute)))
	first := make([]byte, 1)
	_, err = io.ReadFull(r, first)
	require.NoError(t, err)
	require.NoError(t, w.SetWriteDeadline(time.Now()))
	require.ErrorIs(t, <-confirmed, os.ErrDeadlineExceeded)
	require.ErrorIs(t, touch(audit.OpUserPresenceCancelled, "a", ""), os.ErrDeadlineExceeded)

	require.NoError(t, w.SetWriteDeadline(time.Time{}))
	log := make(chan string, 1)
	go func() {
		raw, _ := io.ReadAll(r)
		log <- string(first) + string(raw)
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
