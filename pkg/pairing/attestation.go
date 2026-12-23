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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// AttestationMode specifies the attestation method.
type AttestationMode string

const (
	// AttestationModeAuto answers with a TPM2 quote when a TPM is available,
	// and with an error that says why when it is not.
	AttestationModeAuto AttestationMode = "auto"
	// AttestationModeTPM2 requires TPM2 attestation.
	AttestationModeTPM2 AttestationMode = "tpm2"
	// AttestationModeSoftware does not use the TPM. A host without a TPM has
	// no evidence to attest with, so this mode answers ErrAttestationNoEvidence.
	AttestationModeSoftware AttestationMode = "software"
)

// Attestation nonce size constant.
const attestationNonceSize = 32

// Default PCRs to include in TPM2 quote.
var defaultAttestationPCRs = []uint{0, 1, 7}

// Attestation errors.
var (
	// ErrTPM2NotAvailable indicates TPM2 is not available on this system.
	ErrTPM2NotAvailable = errors.New("pairing: TPM2 not available")

	// ErrTPM2Required indicates TPM2 attestation was required but not available.
	ErrTPM2Required = errors.New("pairing: TPM2 attestation required but not available")

	// ErrInvalidAttestationNonce indicates the attestation nonce is invalid.
	ErrInvalidAttestationNonce = errors.New("pairing: invalid attestation nonce")

	// ErrAttestationGenerationFailed indicates attestation generation failed.
	ErrAttestationGenerationFailed = errors.New("pairing: attestation generation failed")

	// ErrAttestationNoEvidence indicates this host has no TPM evidence to
	// attest with, so it gives no device attestation.
	ErrAttestationNoEvidence = errors.New("pairing: no device attestation evidence on this host")
)

// LaptopAttestor generates attestation for the laptop/desktop.
type LaptopAttestor interface {
	// GenerateAttestation creates an attestation response with the given nonce.
	GenerateAttestation(nonce []byte) (*pairingproto.RemoteAttestDeviceResult, error)
	// Mode returns the current attestation mode.
	Mode() AttestationMode
	// IsTPM2Available returns true if TPM2 is available.
	IsTPM2Available() bool
}

// LaptopAttestorConfig configures the laptop attestor.
type LaptopAttestorConfig struct {
	Mode   AttestationMode
	TPM    xkms.TrustedPlatformModule // nil if TPM2 not available
	// TPMOpenErr is why TPM is nil, when the TPM was tried and did not open
	// (for example pairingproto.ErrTPMNotConfigured or ErrTPMUnavailable).
	// The auto mode answers with it, so the phone learns why there is no quote.
	TPMOpenErr error
	Logger     *slog.Logger
	// PCRs to include in TPM2 quote (default: 0, 1, 7)
	PCRs []uint
}

// laptopAttestor implements LaptopAttestor.
type laptopAttestor struct {
	cfg *LaptopAttestorConfig
	log *slog.Logger
}

// NewLaptopAttestor creates a new laptop attestor.
func NewLaptopAttestor(cfg *LaptopAttestorConfig) (LaptopAttestor, error) {
	if cfg == nil {
		cfg = &LaptopAttestorConfig{
			Mode: AttestationModeAuto,
		}
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	if len(cfg.PCRs) == 0 {
		cfg.PCRs = defaultAttestationPCRs
	}

	return &laptopAttestor{
		cfg: cfg,
		log: logger.With("component", "laptop_attestor"),
	}, nil
}

// Mode returns the configured attestation mode.
func (a *laptopAttestor) Mode() AttestationMode {
	return a.cfg.Mode
}

// IsTPM2Available returns true if TPM2 is available and configured.
func (a *laptopAttestor) IsTPM2Available() bool {
	return a.cfg.TPM != nil
}

// GenerateAttestation creates an attestation response with the given nonce.
func (a *laptopAttestor) GenerateAttestation(nonce []byte) (*pairingproto.RemoteAttestDeviceResult, error) {
	if len(nonce) != attestationNonceSize {
		return nil, ErrInvalidAttestationNonce
	}

	if a.IsTPM2Available() && a.cfg.Mode != AttestationModeSoftware {
		return a.generateTPM2Attestation(nonce)
	}

	// No usable TPM: there is no evidence, so there is no attestation.
	switch a.cfg.Mode {
	case AttestationModeTPM2:
		return nil, ErrTPM2Required
	case AttestationModeSoftware:
		return nil, ErrAttestationNoEvidence
	default:
		if a.cfg.TPMOpenErr != nil {
			return nil, a.cfg.TPMOpenErr
		}
		return nil, ErrAttestationNoEvidence
	}
}

// generateTPM2Attestation generates attestation using TPM2.
func (a *laptopAttestor) generateTPM2Attestation(nonce []byte) (*pairingproto.RemoteAttestDeviceResult, error) {
	result, err := buildTPMAttestation(a.cfg.TPM, a.cfg.PCRs, nonce, a.log)
	if err != nil {
		// buildTPMAttestation has logged the cause; the answer carries only
		// the sentinel.
		return nil, ErrAttestationGenerationFailed
	}
	return result, nil
}

// attestationTPM is the part of a TPM the attestation answer needs. Both
// xkms.TrustedPlatformModule and TPMEnroller satisfy it.
type attestationTPM interface {
	Quote(pcrs []uint, nonce []byte) (xkms.Quote, error)
	EKCertificate() (*x509.Certificate, error)
	FixedProperties() (*xkms.PropertiesFixed, error)
}

// iakCertificateSource is implemented by a TPM that holds an IAK certificate.
// TPMEnroller does not require it, so it is checked for, not demanded.
type iakCertificateSource interface {
	IAKCertificate() (*x509.Certificate, error)
}

// buildTPMAttestation answers remote.attestDevice with a TPM2 quote over pcrs,
// bound to nonce. A failed quote is an error wrapping
// ErrAttestationGenerationFailed and the cause; it never falls back to an
// answer without evidence.
//
// BootStateVerified is never set: xkey has no reference PCR values, so it
// cannot verify a boot state. The answer carries the evidence (the quote, its
// signature, the PCR values, the IAK and EK certificates and the TPM's fixed
// properties) and the phone judges it.
func buildTPMAttestation(tpm attestationTPM, pcrs []uint, nonce []byte, log *slog.Logger) (*pairingproto.RemoteAttestDeviceResult, error) {
	log.Info("generating TPM2 attestation", slog.Int("nonce_len", len(nonce)))

	quote, err := tpm.Quote(pcrs, nonce)
	if err != nil {
		log.Error("TPM2 quote failed", slog.String("error", err.Error()))
		return nil, fmt.Errorf("%w: %w", ErrAttestationGenerationFailed, err)
	}

	var certChain [][]byte
	if iak, ok := tpm.(iakCertificateSource); ok {
		if iakCert, err := iak.IAKCertificate(); err == nil && iakCert != nil {
			certChain = append(certChain, iakCert.Raw)
		}
	}
	if ekCert, err := tpm.EKCertificate(); err == nil && ekCert != nil {
		certChain = append(certChain, ekCert.Raw)
	}

	pcrMap := quotePCRMap(quote.PCRs, log)

	firmwareVersion := ""
	if props, err := tpm.FixedProperties(); err == nil && props != nil {
		firmwareVersion = fmt.Sprintf("%d.%d", props.FwMajor, props.FwMinor)
	}

	result := &pairingproto.RemoteAttestDeviceResult{
		Format:           "tpm2",
		SecurityLevel:    "hardware",
		Nonce:            nonce,
		CertificateChain: certChain,
		PlatformPCRs:     pcrMap,
		QuoteData:        quote.Quoted,
		QuoteSignature:   quote.Signature,
		FirmwareVersion:  firmwareVersion,
		BootHashHex:      computeBootHash(pcrMap),
	}

	log.Info("TPM2 attestation generated",
		slog.Int("cert_count", len(certChain)),
		slog.Int("pcr_count", len(pcrMap)),
		slog.String("firmware_version", firmwareVersion),
	)
	return result, nil
}

// quotePCRMap decodes the PCR values a quote carries, preferring the SHA-256
// bank and otherwise taking the first bank. PCR values are optional in the
// answer, so a decode failure leaves the map empty.
func quotePCRMap(encoded []byte, log *slog.Logger) map[int][]byte {
	pcrBanks, err := xkms.DecodePCRs(encoded)
	if err != nil {
		log.Warn("failed to decode PCRs from quote", slog.String("error", err.Error()))
	}

	pcrMap := make(map[int][]byte)
	for _, bank := range pcrBanks {
		if bank.Algorithm == "SHA256" {
			for _, pcr := range bank.PCRs {
				pcrMap[int(pcr.ID)] = pcr.Value
			}
			break
		}
	}
	if len(pcrMap) == 0 && len(pcrBanks) > 0 {
		for _, pcr := range pcrBanks[0].PCRs {
			pcrMap[int(pcr.ID)] = pcr.Value
		}
	}
	return pcrMap
}

// computeBootHash computes a combined hash of PCR values.
func computeBootHash(pcrs map[int][]byte) string {
	if len(pcrs) == 0 {
		return ""
	}

	h := sha256.New()
	// Hash PCRs in order (0-23)
	for i := 0; i <= 23; i++ {
		if val, ok := pcrs[i]; ok {
			h.Write(val)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ParseAttestationMode parses a string into an AttestationMode.
func ParseAttestationMode(s string) AttestationMode {
	switch s {
	case "tpm2":
		return AttestationModeTPM2
	case "software":
		return AttestationModeSoftware
	case "auto", "":
		return AttestationModeAuto
	default:
		return AttestationModeAuto
	}
}
