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
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// countingStorage counts the calls of Close and returns closeErr from each.
type countingStorage struct {
	xkms.StorageBackend
	closes   int
	closeErr error
}

func (s *countingStorage) Close() error {
	s.closes++
	return errors.Join(s.closeErr, s.StorageBackend.Close())
}

// countBarrierStorage makes openBarrierStorage return one counting storage,
// held in memory.
func countBarrierStorage(t *testing.T) *countingStorage {
	t.Helper()
	storage := &countingStorage{StorageBackend: xkms.NewStorageMemory()}
	setBarrierFlagForTest(t, &openBarrierStorage, func(string) (xkms.StorageBackend, error) {
		return storage, nil
	})
	return storage
}

func TestCreateBarrier_ClosesBackendOnError(t *testing.T) {
	tests := []struct {
		name      string
		strategy  string
		operation string
	}{
		{name: "strategy not resolved", strategy: "quantum", operation: "validate_strategy"},
		{name: "strategy unavailable", strategy: "vault", operation: "assemble_strategy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := isolateBarrier(t)
			withoutCloudKMSBuilder(t, xkms.StrategyVault)
			setBarrierFlagForTest(t, &loadedConfig, nil)
			storage := countBarrierStorage(t)
			storage.closeErr = errors.New("close failed")
			barrierStrategy = tt.strategy

			barrier, closer, err := createBarrier(dir)
			var barrierErr *BarrierError
			require.ErrorAs(t, err, &barrierErr)
			assert.Equal(t, tt.operation, barrierErr.Operation)
			require.ErrorIs(t, err, storage.closeErr)
			assert.Nil(t, barrier)
			assert.Nil(t, closer)
			assert.Equal(t, 1, storage.closes)
		})
	}
}

func TestCreateBarrier_BarrierOwnsTheBackend(t *testing.T) {
	dir := isolateBarrier(t)
	storage := countBarrierStorage(t)

	barrier, closer, err := createBarrier(dir)
	require.NoError(t, err)
	assert.Nil(t, closer)
	assert.Zero(t, storage.closes, "a built barrier keeps its storage open")

	require.NoError(t, barrier.Close())
	assert.Equal(t, 1, storage.closes)
}

// failingCloser counts the calls of Close and returns err from each.
type failingCloser struct {
	closes int
	err    error
}

func (c *failingCloser) Close() error {
	c.closes++
	return c.err
}

// TestCreateBarrier_RefusedStrategyIsReleased requires a strategy that was
// assembled, but that the barrier refuses, to be closed together with the
// storage.
func TestCreateBarrier_RefusedStrategyIsReleased(t *testing.T) {
	dir := isolateBarrier(t)
	setBarrierFlagForTest(t, &loadedConfig, &config.Config{})
	storage := countBarrierStorage(t)
	storage.closeErr = errors.New("storage close failed")
	strategyCloser := &failingCloser{err: errors.New("strategy close failed")}
	withCloudKMSBuilder(t, xkms.StrategyVault, func(context.Context, string) (xkms.SealingStrategy, io.Closer, error) {
		return relabelledStrategy{SealingStrategy: xkms.NewSoftwareSealStrategy(), id: xkms.StrategyVault}, strategyCloser, nil
	})
	barrierStrategy = "vault"
	refusal := errors.New("strategy refused")
	setBarrierFlagForTest(t, &newBarrier, func(_ *slog.Logger, _ xkms.StorageBackend, _ xkms.BarrierConfig, strategies ...xkms.SealingStrategy) (*xkms.Barrier, error) {
		require.Len(t, strategies, 1)
		assert.Equal(t, xkms.StrategyVault, strategies[0].ID())
		return nil, refusal
	})

	barrier, closer, err := createBarrier(dir)
	var barrierErr *BarrierError
	require.ErrorAs(t, err, &barrierErr)
	assert.Equal(t, "create_barrier", barrierErr.Operation)
	require.ErrorIs(t, err, refusal)
	require.ErrorIs(t, err, strategyCloser.err)
	require.ErrorIs(t, err, storage.closeErr)
	assert.Nil(t, barrier)
	assert.Nil(t, closer)
	assert.Equal(t, 1, strategyCloser.closes)
	assert.Equal(t, 1, storage.closes)
}
