// Copyright (c) 2026 Jeremy Hahn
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
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// newFileTrustServicer opens a trust store in a temp dir and wraps it in the
// servicer the local trust commands use.
func newFileTrustServicer(t *testing.T) *fileTrustRootServicer {
	t.Helper()
	previous := viper.GetString("trust.store_path")
	viper.Set("trust.store_path", t.TempDir())
	t.Cleanup(func() { viper.Set("trust.store_path", previous) })

	store, err := openTrustStore()
	require.NoError(t, err)
	return &fileTrustRootServicer{store: store}
}

// trustServicerCert makes a fresh self-signed certificate and returns its PEM
// and fingerprint.
func trustServicerCert(t *testing.T) (string, string) {
	t.Helper()
	pemData := generateTestCertPEM(t)
	block, _ := pem.Decode(pemData)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return string(pemData), truststore.Fingerprint(cert)
}

func TestFileTrustRootServicer_ImportListGetQuarantineRemove(t *testing.T) {
	s := newFileTrustServicer(t)
	ctx := context.Background()

	userPEM, userFP := trustServicerCert(t)
	generalPEM, generalFP := trustServicerCert(t)

	imported, err := s.TrustRootImport(ctx, &transport.TrustRootImportRequest{
		PEM: userPEM, Purpose: string(truststore.PurposeUserCA), Source: "unit test",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, imported.Added)

	imported, err = s.TrustRootImport(ctx, &transport.TrustRootImportRequest{PEM: generalPEM})
	require.NoError(t, err)
	assert.Equal(t, 1, imported.Added)

	again, err := s.TrustRootImport(ctx, &transport.TrustRootImportRequest{PEM: generalPEM})
	require.NoError(t, err)
	assert.Equal(t, 0, again.Added)
	assert.Equal(t, 1, again.Skipped)

	all, err := s.TrustRootList(ctx, &transport.TrustRootListRequest{})
	require.NoError(t, err)
	require.Len(t, all.Roots, 2)
	assert.Less(t, all.Roots[0].Fingerprint, all.Roots[1].Fingerprint, "equal subjects sort by fingerprint")
	for _, root := range all.Roots {
		assert.Empty(t, root.PEM, "list never carries PEM")
	}

	users, err := s.TrustRootList(ctx, &transport.TrustRootListRequest{Purpose: string(truststore.PurposeUserCA)})
	require.NoError(t, err)
	require.Len(t, users.Roots, 1)
	assert.Equal(t, userFP, users.Roots[0].Fingerprint)
	assert.Equal(t, string(truststore.PurposeUserCA), users.Roots[0].Purpose)
	assert.Equal(t, "unit test", users.Roots[0].Source)
	assert.NotEmpty(t, users.Roots[0].AddedAt)

	got, err := s.TrustRootGet(ctx, &transport.TrustRootRequest{Fingerprint: generalFP})
	require.NoError(t, err)
	assert.Equal(t, generalFP, got.Fingerprint)
	assert.Equal(t, "ECDSA", got.Algorithm)
	assert.Equal(t, generalPEM, got.PEM)

	quarantined, err := s.TrustRootQuarantine(ctx, &transport.TrustRootRequest{Fingerprint: userFP})
	require.NoError(t, err)
	assert.Equal(t, string(truststore.PurposeSynced), quarantined.Purpose)
	assert.Empty(t, quarantined.PEM)

	synced, err := s.TrustRootList(ctx, &transport.TrustRootListRequest{Purpose: string(truststore.PurposeSynced)})
	require.NoError(t, err)
	require.Len(t, synced.Roots, 1)
	assert.Equal(t, userFP, synced.Roots[0].Fingerprint)

	require.NoError(t, s.TrustRootRemove(ctx, &transport.TrustRootRequest{Fingerprint: userFP}))
	left, err := s.TrustRootList(ctx, nil)
	require.NoError(t, err)
	require.Len(t, left.Roots, 1)
	assert.Equal(t, generalFP, left.Roots[0].Fingerprint)
}

func TestFileTrustRootServicer_RejectsBadRequests(t *testing.T) {
	s := newFileTrustServicer(t)
	ctx := context.Background()
	certPEM, _ := trustServicerCert(t)

	_, err := s.TrustRootImport(ctx, nil)
	require.ErrorIs(t, err, ErrTrustNoCertificates)

	_, err = s.TrustRootImport(ctx, &transport.TrustRootImportRequest{PEM: certPEM, Purpose: "not-a-purpose"})
	require.Error(t, err)

	_, err = s.TrustRootList(ctx, &transport.TrustRootListRequest{Purpose: "not-a-purpose"})
	require.Error(t, err)

	empty, err := s.TrustRootList(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, empty.Roots, "a rejected import stores nothing")

	_, err = s.TrustRootGet(ctx, nil)
	require.ErrorIs(t, err, ErrTrustFingerprintRequired)
	_, err = s.TrustRootQuarantine(ctx, &transport.TrustRootRequest{})
	require.ErrorIs(t, err, ErrTrustFingerprintRequired)
	require.ErrorIs(t, s.TrustRootRemove(ctx, &transport.TrustRootRequest{}), ErrTrustFingerprintRequired)

	unknown := &transport.TrustRootRequest{Fingerprint: "00ff"}
	_, err = s.TrustRootGet(ctx, unknown)
	require.ErrorIs(t, err, truststore.ErrCertificateNotFound)
	_, err = s.TrustRootQuarantine(ctx, unknown)
	require.ErrorIs(t, err, truststore.ErrCertificateNotFound)
	require.ErrorIs(t, s.TrustRootRemove(ctx, unknown), truststore.ErrCertificateNotFound)
}
