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
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// unreadableStorage is a storage whose entries cannot be read.
type unreadableStorage struct {
	xkms.StorageBackend
	err error
}

func (s unreadableStorage) Get(context.Context, string) ([]byte, error) {
	return nil, s.err
}

// TestBarrierStatus_CorruptRootKey requires a root key record that is not
// valid JSON to be an error of the reader, and to be shown by the command.
func TestBarrierStatus_CorruptRootKey(t *testing.T) {
	dir := isolateBarrier(t)
	writeBarrierRootKey(t, dir, []byte("{not json"))

	info, _, err := readBarrierStatusFromDisk()
	var barrierErr *BarrierError
	require.ErrorAs(t, err, &barrierErr)
	assert.Equal(t, "decode_root_key", barrierErr.Operation)
	assert.True(t, info.Initialized)
	assert.Empty(t, info.Strategy)

	out, err := runBarrierCmd(t, runBarrierStatus)
	require.NoError(t, err)
	assert.Contains(t, out, "Root key error:   "+barrierErr.Error())

	setBarrierFlagForTest(t, &barrierStatusJSON, true)
	out, err = runBarrierCmd(t, runBarrierStatus)
	require.NoError(t, err)
	var got barrierStatusInfo
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.True(t, got.Initialized)
	assert.Equal(t, barrierErr.Error(), got.RootKeyError)
}

// TestBarrierStatus_UnreadableRootKey requires a failed read of the record to
// be an error too.
func TestBarrierStatus_UnreadableRootKey(t *testing.T) {
	dir := isolateBarrier(t)
	writeBarrierRootKey(t, dir, []byte("{}"))

	readErr := errors.New("input/output error")
	previous := openBarrierStorage
	openBarrierStorage = func(dataDir string) (xkms.StorageBackend, error) {
		backend, err := previous(dataDir)
		return unreadableStorage{StorageBackend: backend, err: readErr}, err
	}
	t.Cleanup(func() { openBarrierStorage = previous })

	info, _, err := readBarrierStatusFromDisk()
	require.ErrorIs(t, err, readErr)
	assert.True(t, info.Initialized)
}

// TestBarrierStatus_HealthyRootKeyHasNoError requires a readable record to
// report no error.
func TestBarrierStatus_HealthyRootKeyHasNoError(t *testing.T) {
	dir := isolateBarrier(t)
	blob, err := json.Marshal(xkms.SealedRootKey{Strategy: xkms.StrategyPassphrase})
	require.NoError(t, err)
	writeBarrierRootKey(t, dir, blob)

	_, _, err = readBarrierStatusFromDisk()
	require.NoError(t, err)
	out, err := runBarrierCmd(t, runBarrierStatus)
	require.NoError(t, err)
	assert.NotContains(t, out, "Root key error")
}

// TestBarrierStatus_FailedRootKeyCheck requires a check for the root key that
// fails to be an error of the command, never a barrier that was not initialized.
func TestBarrierStatus_FailedRootKeyCheck(t *testing.T) {
	for name, asJSON := range map[string]bool{"text": false, "json": true} {
		t.Run(name, func(t *testing.T) {
			isolateBarrier(t)
			setBarrierFlagForTest(t, &barrierStatusJSON, asJSON)
			cause := failRootKeyCheck(t)

			out, err := runBarrierCmd(t, runBarrierStatus)
			requireFailedRootKeyCheck(t, out, err, cause)
			assert.Empty(t, out)
		})
	}
}
