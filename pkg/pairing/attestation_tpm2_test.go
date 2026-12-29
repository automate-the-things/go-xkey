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
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// fakeAttestTPM answers the four TrustedPlatformModule calls the TPM2
// attestation path makes; any other call panics on the nil embedded
// interface, so a new dependency of that path shows up as a test failure.
type fakeAttestTPM struct {
	xkms.TrustedPlatformModule

	quote     xkms.Quote
	quoteErr  error
	quotePCRs []uint
	iak       *x509.Certificate
	iakErr    error
	ek        *x509.Certificate
	ekErr     error
	props     *xkms.PropertiesFixed
	propsErr  error
}

func (f *fakeAttestTPM) Quote(pcrs []uint, nonce []byte) (xkms.Quote, error) {
	f.quotePCRs = pcrs
	if f.quoteErr != nil {
		return xkms.Quote{}, f.quoteErr
	}
	q := f.quote
	q.Nonce = nonce
	return q, nil
}

func (f *fakeAttestTPM) IAKCertificate() (*x509.Certificate, error) { return f.iak, f.iakErr }

func (f *fakeAttestTPM) EKCertificate() (*x509.Certificate, error) { return f.ek, f.ekErr }

func (f *fakeAttestTPM) FixedProperties() (*xkms.PropertiesFixed, error) {
	return f.props, f.propsErr
}

func tpm2Nonce() []byte {
	nonce := make([]byte, attestationNonceSize)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	return nonce
}

func encodedBanks(t *testing.T, banks []xkms.PCRBank) []byte {
	t.Helper()
	b, err := xkms.EncodePCRs(banks)
	require.NoError(t, err)
	return b
}

func TestLaptopAttestor_TPM2Attestation_FullResult(t *testing.T) {
	sha1Bank := xkms.PCRBank{Algorithm: "SHA1", PCRs: []xkms.PCR{{ID: 0, Value: []byte{0xaa}}}}
	sha256Bank := xkms.PCRBank{Algorithm: "SHA256", PCRs: []xkms.PCR{
		{ID: 0, Value: []byte{0x01, 0x02}},
		{ID: 7, Value: []byte{0x07, 0x08}},
	}}
	tpm := &fakeAttestTPM{
		quote: xkms.Quote{
			Quoted:    []byte("quoted"),
			Signature: []byte("signature"),
			PCRs:      encodedBanks(t, []xkms.PCRBank{sha1Bank, sha256Bank}),
		},
		iak:   &x509.Certificate{Raw: []byte("iak-der")},
		ek:    &x509.Certificate{Raw: []byte("ek-der")},
		props: &xkms.PropertiesFixed{FwMajor: 7, FwMinor: 85},
	}
	attestor, err := NewLaptopAttestor(&LaptopAttestorConfig{Mode: AttestationModeTPM2, TPM: tpm})
	require.NoError(t, err)
	assert.True(t, attestor.IsTPM2Available())

	nonce := tpm2Nonce()
	result, err := attestor.GenerateAttestation(nonce)
	require.NoError(t, err)

	assert.Equal(t, defaultAttestationPCRs, tpm.quotePCRs)
	assert.Equal(t, "tpm2", result.Format)
	assert.Equal(t, "hardware", result.SecurityLevel)
	assert.Equal(t, nonce, result.Nonce)
	assert.Equal(t, [][]byte{[]byte("iak-der"), []byte("ek-der")}, result.CertificateChain)
	wantPCRs := map[int][]byte{0: {0x01, 0x02}, 7: {0x07, 0x08}}
	assert.Equal(t, wantPCRs, result.PlatformPCRs, "the SHA256 bank wins over an earlier bank")
	assert.Equal(t, []byte("quoted"), result.QuoteData)
	assert.Equal(t, []byte("signature"), result.QuoteSignature)
	assert.Equal(t, "7.85", result.FirmwareVersion)
	assert.Equal(t, computeBootHash(wantPCRs), result.BootHashHex)
	assert.False(t, result.BootStateVerified, "xkey has no reference values to verify a boot state")

	wire, err := json.Marshal(result)
	require.NoError(t, err)
	assert.NotContains(t, string(wire), "bootStateVerified")
}

func TestLaptopAttestor_SoftwareModeWithTPMGivesNoEvidence(t *testing.T) {
	tpm := &fakeAttestTPM{}
	attestor, err := NewLaptopAttestor(&LaptopAttestorConfig{Mode: AttestationModeSoftware, TPM: tpm})
	require.NoError(t, err)

	result, err := attestor.GenerateAttestation(tpm2Nonce())
	require.ErrorIs(t, err, ErrAttestationNoEvidence)
	assert.Nil(t, result)
	assert.Nil(t, tpm.quotePCRs, "software mode does not quote")
}

func TestBuildTPMAttestation_WithoutIAKCertificateSource(t *testing.T) {
	// TPMEnroller does not carry IAKCertificate; the builder must work
	// without it and still add the EK certificate.
	tpm := &enrollerOnlyAttestTPM{ek: &x509.Certificate{Raw: []byte("ek-der")}}
	result, err := buildTPMAttestation(tpm, defaultAttestationPCRs, tpm2Nonce(), slog.Default())
	require.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("ek-der")}, result.CertificateChain)
	assert.Equal(t, "tpm2", result.Format)
}

func TestBuildTPMAttestation_QuoteFailsKeepsCause(t *testing.T) {
	quoteErr := errors.New("quote refused")
	_, err := buildTPMAttestation(&fakeAttestTPM{quoteErr: quoteErr}, defaultAttestationPCRs, tpm2Nonce(), slog.Default())
	require.ErrorIs(t, err, ErrAttestationGenerationFailed)
	require.ErrorIs(t, err, quoteErr)
}

// enrollerOnlyAttestTPM has the attestationTPM methods and no IAKCertificate.
type enrollerOnlyAttestTPM struct {
	ek *x509.Certificate
}

func (f *enrollerOnlyAttestTPM) Quote(_ []uint, nonce []byte) (xkms.Quote, error) {
	return xkms.Quote{Quoted: []byte("q"), Nonce: nonce}, nil
}

func (f *enrollerOnlyAttestTPM) EKCertificate() (*x509.Certificate, error) { return f.ek, nil }

func (f *enrollerOnlyAttestTPM) FixedProperties() (*xkms.PropertiesFixed, error) { return nil, nil }

func TestLaptopAttestor_TPM2Attestation_FirstBankWithoutSHA256(t *testing.T) {
	sha384Bank := xkms.PCRBank{Algorithm: "SHA384", PCRs: []xkms.PCR{{ID: 1, Value: []byte{0x11}}}}
	sha1Bank := xkms.PCRBank{Algorithm: "SHA1", PCRs: []xkms.PCR{{ID: 2, Value: []byte{0x22}}}}
	tpm := &fakeAttestTPM{
		quote: xkms.Quote{PCRs: encodedBanks(t, []xkms.PCRBank{sha384Bank, sha1Bank})},
	}
	attestor, err := NewLaptopAttestor(&LaptopAttestorConfig{
		Mode: AttestationModeAuto, TPM: tpm, PCRs: []uint{1, 2},
	})
	require.NoError(t, err)

	result, err := attestor.GenerateAttestation(tpm2Nonce())
	require.NoError(t, err)

	assert.Equal(t, []uint{1, 2}, tpm.quotePCRs)
	assert.Equal(t, map[int][]byte{1: {0x11}}, result.PlatformPCRs, "only the first bank is used")
	assert.Nil(t, result.CertificateChain, "nil certificates are not added")
	assert.Empty(t, result.FirmwareVersion, "nil fixed properties leave the version empty")
	assert.Equal(t, "tpm2", result.Format)
}

func TestLaptopAttestor_TPM2Attestation_OptionalPartsFail(t *testing.T) {
	tpm := &fakeAttestTPM{
		quote:    xkms.Quote{Quoted: []byte("q"), PCRs: []byte("not a gob stream")},
		iakErr:   errors.New("no IAK"),
		ekErr:    errors.New("no EK"),
		props:    &xkms.PropertiesFixed{FwMajor: 1},
		propsErr: errors.New("no properties"),
	}
	attestor, err := NewLaptopAttestor(&LaptopAttestorConfig{Mode: AttestationModeTPM2, TPM: tpm})
	require.NoError(t, err)

	result, err := attestor.GenerateAttestation(tpm2Nonce())
	require.NoError(t, err, "certificates, PCR values and properties are optional")

	assert.Nil(t, result.CertificateChain)
	assert.Empty(t, result.PlatformPCRs)
	assert.Empty(t, result.BootHashHex)
	assert.Empty(t, result.FirmwareVersion)
	assert.Equal(t, []byte("q"), result.QuoteData)
}

func TestLaptopAttestor_TPM2Attestation_QuoteFails(t *testing.T) {
	quoteErr := errors.New("quote refused")
	tpm := &fakeAttestTPM{quoteErr: quoteErr}
	attestor, err := NewLaptopAttestor(&LaptopAttestorConfig{Mode: AttestationModeTPM2, TPM: tpm})
	require.NoError(t, err)

	result, err := attestor.GenerateAttestation(tpm2Nonce())
	require.ErrorIs(t, err, ErrAttestationGenerationFailed)
	assert.NotErrorIs(t, err, quoteErr, "the TPM's error text is logged, not returned")
	assert.Nil(t, result)
}
