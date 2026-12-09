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

package services

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/stretchr/testify/require"
)

func shutdownTestEnrollRequest() ACMEEnrollRequest {
	return ACMEEnrollRequest{
		Challenge:  sdkacme.ACMEChallengeTypeEnroll01,
		IPAddress:  "192.0.2.10",
		CommonName: "device-1",
	}
}

// TestACMEService_ShutdownDrainsEnrollment: shutting down during an
// enrollment cancels it, and Shutdown returns only once the enrollment has
// returned and released the TPM, so the TPM closes after it.
func TestACMEService_ShutdownDrainsEnrollment(t *testing.T) {
	fx := newACMEFixture(t)
	fx.fake.blockEnroll = true
	var mu sync.Mutex
	var events []string
	record := func(e string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}
	acquired := make(chan struct{})
	fx.svc.SetTPMSource(func() (sdkacme.ACMETPMModule, func(), error) {
		close(acquired)
		return stubACMETPM{}, func() {
			// The enrollment takes a moment to unwind after the cancel.
			time.Sleep(50 * time.Millisecond)
			record("tpm released")
		}, nil
	})

	done := make(chan error, 1)
	go func() {
		_, err := fx.svc.EnrollDevice(fx.conn, shutdownTestEnrollRequest())
		done <- err
	}()
	select {
	case <-acquired:
	case <-time.After(10 * time.Second):
		t.Fatal("enrollment never took the TPM")
	}

	require.NoError(t, ShutdownACMEService(fx.svc, 5*time.Second))
	record("tpm closed")

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not cancel the enrollment")
	}
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"tpm released", "tpm closed"}, events)
}

// TestACMEService_ShutdownBetweenTPMAndClient lands the shutdown after the
// enrollment took the TPM and before its client is built: the enrollment
// was already running, so it reports the cancel, not a refused start.
func TestACMEService_ShutdownBetweenTPMAndClient(t *testing.T) {
	fx := newACMEFixture(t)
	fx.fake.blockEnroll = true
	var mu sync.Mutex
	var events []string
	record := func(e string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}
	shutdownErr := make(chan error, 1)
	fx.svc.SetTPMSource(func() (sdkacme.ACMETPMModule, func(), error) {
		go func() {
			err := ShutdownACMEService(fx.svc, 5*time.Second)
			record("shutdown returned")
			shutdownErr <- err
		}()
		deadline := time.Now().Add(10 * time.Second)
		for {
			fx.svc.opMu.Lock()
			shut := fx.svc.shut
			fx.svc.opMu.Unlock()
			if shut {
				break
			}
			if time.Now().After(deadline) {
				return nil, nil, errors.New("the service was never marked shut")
			}
			runtime.Gosched()
		}
		return stubACMETPM{}, func() { record("tpm released") }, nil
	})

	done := make(chan error, 1)
	go func() {
		_, err := fx.svc.EnrollDevice(fx.conn, shutdownTestEnrollRequest())
		done <- err
	}()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, ErrACMEShutDown)
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not cancel the enrollment")
	}
	select {
	case err := <-shutdownErr:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown never returned")
	}
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"tpm released", "shutdown returned"}, events)
}

// TestACMEService_ShutdownRefusesNewOperations: after shutdown no operation
// starts, and none takes the TPM.
func TestACMEService_ShutdownRefusesNewOperations(t *testing.T) {
	fx := newACMEFixture(t)
	taken := 0
	fx.svc.SetTPMSource(func() (sdkacme.ACMETPMModule, func(), error) {
		taken++
		return stubACMETPM{}, func() {}, nil
	})
	require.NoError(t, ShutdownACMEService(fx.svc, time.Second))

	_, err := fx.svc.EnrollDevice(fx.conn, shutdownTestEnrollRequest())
	require.ErrorIs(t, err, ErrACMEShutDown)
	_, err = fx.svc.RegisterAccount(fx.conn, "")
	require.ErrorIs(t, err, ErrACMEShutDown)
	require.Zero(t, taken, "an operation took the TPM after shutdown")
	require.Zero(t, fx.builds, "a client was built after shutdown")
}

// TestACMEService_ShutdownTimeoutIsCapped: an operation that ignores the
// cancel holds shutdown no longer than its timeout.
func TestACMEService_ShutdownTimeoutIsCapped(t *testing.T) {
	fx := newACMEFixture(t)
	acquired := make(chan struct{})
	unblock := make(chan struct{})
	fx.svc.SetTPMSource(func() (sdkacme.ACMETPMModule, func(), error) {
		close(acquired)
		<-unblock
		return stubACMETPM{}, func() {}, nil
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = fx.svc.EnrollDevice(fx.conn, shutdownTestEnrollRequest())
	}()
	<-acquired

	start := time.Now()
	err := ShutdownACMEService(fx.svc, 100*time.Millisecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 5*time.Second)

	close(unblock)
	<-done
}

// TestACMEService_ShutdownNotBound: Wails binds every exported method of a
// bound struct, and the app binds ACMEService, so the shutdown hook must not
// be an exported method and the generated bindings must not offer it to the
// frontend.
func TestACMEService_ShutdownNotBound(t *testing.T) {
	_, found := reflect.TypeOf(&ACMEService{}).MethodByName("Shutdown")
	require.False(t, found, "ACMEService exports Shutdown, which Wails binds to JavaScript")

	bindings, err := os.ReadFile(filepath.Join("..", "..", "..", "frontend", "wailsjs", "go", "services", "ACMEService.d.ts"))
	require.NoError(t, err)
	require.NotContains(t, string(bindings), "function Shutdown", "the generated bindings let the frontend shut the ACME service down")
}
