// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package pairing

import (
	"bytes"
	"crypto/x509"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/require"
)

var errR38oWrite = errors.New("r38o: the store refuses the write")

// r38oSlots are the two certificate slots of one TPM store. They outlive the
// TPM handle, as the files of a store outlive the process.
type r38oSlots struct {
	mu          sync.Mutex
	iak, idevid *x509.Certificate
}

func (s *r38oSlots) names() [2]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names [2]string
	if s.iak != nil {
		names[0] = s.iak.Subject.CommonName
	}
	if s.idevid != nil {
		names[1] = s.idevid.Subject.CommonName
	}
	return names
}

// r38oTPM is a TPM handle over r38oSlots. Only the certificate methods work.
type r38oTPM struct {
	xkms.TrustedPlatformModule
	slots *r38oSlots

	// beforeIAK and beforeIDevID run before a certificate is written. An
	// error fails the write, a panic is the end of the process.
	beforeIAK, beforeIDevID func(cert *x509.Certificate) error
}

func (m *r38oTPM) Close() error { return nil }

func (m *r38oTPM) ProvisionIAKCert(_ []byte, cert *x509.Certificate) error {
	if m.beforeIAK != nil {
		if err := m.beforeIAK(cert); err != nil {
			return err
		}
	}
	m.slots.mu.Lock()
	defer m.slots.mu.Unlock()
	m.slots.iak = cert
	return nil
}

func (m *r38oTPM) ProvisionIDevIDCert(_ []byte, cert *x509.Certificate) error {
	if m.beforeIDevID != nil {
		if err := m.beforeIDevID(cert); err != nil {
			return err
		}
	}
	m.slots.mu.Lock()
	defer m.slots.mu.Unlock()
	m.slots.idevid = cert
	return nil
}

func (m *r38oTPM) IAKCertificate() (*x509.Certificate, error) {
	m.slots.mu.Lock()
	defer m.slots.mu.Unlock()
	if m.slots.iak == nil {
		return nil, xkms.ErrTPMIAKCertNotFound
	}
	return m.slots.iak, nil
}

func (m *r38oTPM) IDevIDCertificate() (*x509.Certificate, error) {
	m.slots.mu.Lock()
	defer m.slots.mu.Unlock()
	if m.slots.idevid == nil {
		return nil, xkms.ErrTPMIDevIDCertNotFound
	}
	return m.slots.idevid, nil
}

func (m *r38oTPM) DeleteIAKCertificate([]byte) error {
	m.slots.mu.Lock()
	defer m.slots.mu.Unlock()
	m.slots.iak = nil
	return nil
}

func (m *r38oTPM) DeleteIDevIDCertificate([]byte) error {
	m.slots.mu.Lock()
	defer m.slots.mu.Unlock()
	m.slots.idevid = nil
	return nil
}

// r38oHost is a host with a TPM store: every open is one start of xkey.
type r38oHost struct {
	device, storeDir string
	log              bytes.Buffer
}

func newR38oHost(t *testing.T) *r38oHost {
	t.Helper()
	dir := t.TempDir()
	host := &r38oHost{device: filepath.Join(dir, "tpm-device"), storeDir: filepath.Join(dir, "tpm")}
	require.NoError(t, os.WriteFile(host.device, nil, 0o600))
	return host
}

func (h *r38oHost) open(t *testing.T, tpm *r38oTPM) *Bridge {
	t.Helper()
	SetNewEnrollerTPM(t, func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error) { return tpm, nil })
	enroller, err := OpenTPMEnroller(&TPMEnrollerConfig{
		Device:   h.device,
		StoreDir: h.storeDir,
		Logger:   slog.New(slog.NewTextHandler(&h.log, nil)),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = enroller.Close() })
	return newTestBridgeWithTPM(t, enroller)
}

// cutOff enrolls the pair "new" and ends between its two writes.
func (h *r38oHost) cutOff(t *testing.T, slots *r38oSlots) {
	t.Helper()
	b := h.open(t, &r38oTPM{slots: slots, beforeIDevID: func(*x509.Certificate) error {
		panic("the process ends here")
	}})
	require.Panics(t, func() {
		_ = r38oStore(t, b, selfSignedTestCert(t, "new"), selfSignedTestCert(t, "new"))
	})
	require.Equal(t, "new", slots.names()[0], "the first write of the cut-off pair is stored")
}

func r38oRefuse(name string) func(*x509.Certificate) error {
	return func(cert *x509.Certificate) error {
		if cert.Subject.CommonName == name {
			return errR38oWrite
		}
		return nil
	}
}

func TestEnrollment_FailedSecondWriteKeepsThePreviousPair(t *testing.T) {
	host := newR38oHost(t)
	slots := &r38oSlots{iak: selfSignedTestCert(t, "old"), idevid: selfSignedTestCert(t, "old")}

	b := host.open(t, &r38oTPM{slots: slots, beforeIDevID: r38oRefuse("new")})
	require.Error(t, r38oStore(t, b, selfSignedTestCert(t, "new"), selfSignedTestCert(t, "new")))
	require.Equal(t, [2]string{"old", "old"}, slots.names())
}

func TestEnrollment_FailedRollbackIsRepairedAtTheNextStart(t *testing.T) {
	host := newR38oHost(t)
	slots := &r38oSlots{iak: selfSignedTestCert(t, "old"), idevid: selfSignedTestCert(t, "old")}

	b := host.open(t, &r38oTPM{slots: slots, beforeIAK: r38oRefuse("old"), beforeIDevID: r38oRefuse("new")})
	require.Error(t, r38oStore(t, b, selfSignedTestCert(t, "new"), selfSignedTestCert(t, "new")))
	require.Equal(t, [2]string{"new", "old"}, slots.names(), "neither the second write nor the rollback took")

	b = host.open(t, &r38oTPM{slots: slots, beforeIDevID: r38oRefuse("next")})
	require.Error(t, r38oStore(t, b, selfSignedTestCert(t, "next"), selfSignedTestCert(t, "next")))
	require.Equal(t, [2]string{"old", "old"}, slots.names())
}

func TestEnrollment_CutOffWriteIsRepairedAtTheNextStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		old  string
	}{
		{name: "over a stored pair", old: "old"},
		{name: "at the first enrollment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newR38oHost(t)
			slots := &r38oSlots{}
			if tc.old != "" {
				slots.iak, slots.idevid = selfSignedTestCert(t, tc.old), selfSignedTestCert(t, tc.old)
			}
			host.cutOff(t, slots)

			// The next enrollment fails too, so what it leaves is the pair
			// that it found after the repair.
			b := host.open(t, &r38oTPM{slots: slots, beforeIDevID: r38oRefuse("next")})
			require.Error(t, r38oStore(t, b, selfSignedTestCert(t, "next"), selfSignedTestCert(t, "next")))
			require.Equal(t, [2]string{tc.old, tc.old}, slots.names())
			require.Contains(t, host.log.String(), "cut off")

			b = host.open(t, &r38oTPM{slots: slots})
			require.NoError(t, r38oStore(t, b, selfSignedTestCert(t, "last"), selfSignedTestCert(t, "last")))
			require.Equal(t, [2]string{"last", "last"}, slots.names())
		})
	}
}

func TestEnrollment_FailedRepairIsReportedAndTriedAgain(t *testing.T) {
	host := newR38oHost(t)
	slots := &r38oSlots{iak: selfSignedTestCert(t, "old"), idevid: selfSignedTestCert(t, "old")}
	host.cutOff(t, slots)

	b := host.open(t, &r38oTPM{slots: slots, beforeIAK: r38oRefuse("old")})
	require.Error(t, r38oStore(t, b, selfSignedTestCert(t, "next"), selfSignedTestCert(t, "next")))
	require.Equal(t, [2]string{"new", "old"}, slots.names(), "nothing is written over a pair that could not be repaired")

	b = host.open(t, &r38oTPM{slots: slots, beforeIDevID: r38oRefuse("next")})
	require.Error(t, r38oStore(t, b, selfSignedTestCert(t, "next"), selfSignedTestCert(t, "next")))
	require.Equal(t, [2]string{"old", "old"}, slots.names())
}

func TestEnrollment_HalfAPairWithoutARecordIsReported(t *testing.T) {
	host := newR38oHost(t)
	slots := &r38oSlots{iak: selfSignedTestCert(t, "old")}

	b := host.open(t, &r38oTPM{slots: slots})
	require.NoError(t, r38oStore(t, b, selfSignedTestCert(t, "new"), selfSignedTestCert(t, "new")))
	require.Equal(t, [2]string{"new", "new"}, slots.names())
	require.Contains(t, host.log.String(), "only one of the two enrollment certificates is stored")
}

func TestEnrollment_UnreadableRecordIsReportedAndRemoved(t *testing.T) {
	host := newR38oHost(t)
	slots := &r38oSlots{iak: selfSignedTestCert(t, "old"), idevid: selfSignedTestCert(t, "old")}
	record := filepath.Join(host.storeDir+"-enrollment", "pending.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(record), 0o700))
	require.NoError(t, os.WriteFile(record, []byte("{"), 0o600))

	b := host.open(t, &r38oTPM{slots: slots})
	require.NoError(t, r38oStore(t, b, selfSignedTestCert(t, "new"), selfSignedTestCert(t, "new")))
	require.Equal(t, [2]string{"new", "new"}, slots.names())
	require.Contains(t, host.log.String(), "the enrollment journal is unreadable")
	require.NoFileExists(t, record)
}

func TestEnrollment_WithoutAJournalNothingIsWritten(t *testing.T) {
	host := newR38oHost(t)
	slots := &r38oSlots{iak: selfSignedTestCert(t, "old"), idevid: selfSignedTestCert(t, "old")}
	require.NoError(t, os.WriteFile(host.storeDir+"-enrollment", nil, 0o600))

	b := host.open(t, &r38oTPM{slots: slots})
	require.Error(t, r38oStore(t, b, selfSignedTestCert(t, "new"), selfSignedTestCert(t, "new")))
	require.Equal(t, [2]string{"old", "old"}, slots.names())
}

// Two phones enroll at once, each over a bridge of its own. The first one
// stops between its two writes until the second has finished, or for long
// enough to show that the second one waits.
func TestEnrollment_TwoAtOnceDoNotMixTheirPairs(t *testing.T) {
	host := newR38oHost(t)
	slots := &r38oSlots{}
	between, secondDone := make(chan struct{}), make(chan struct{})

	first := host.open(t, &r38oTPM{slots: slots, beforeIDevID: func(*x509.Certificate) error {
		close(between)
		select {
		case <-secondDone:
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	}})
	second := host.open(t, &r38oTPM{slots: slots})
	firstPair := [2]*x509.Certificate{selfSignedTestCert(t, "first"), selfSignedTestCert(t, "first")}
	secondPair := [2]*x509.Certificate{selfSignedTestCert(t, "second"), selfSignedTestCert(t, "second")}

	errs := make(chan error, 2)
	go func() { errs <- r38oStore(t, first, firstPair[0], firstPair[1]) }()
	<-between
	go func() {
		defer close(secondDone)
		errs <- r38oStore(t, second, secondPair[0], secondPair[1])
	}()
	require.NoError(t, <-errs)
	require.NoError(t, <-errs)

	names := slots.names()
	require.Equal(t, names[0], names[1], "the stored certificates are of one enrollment")
}
