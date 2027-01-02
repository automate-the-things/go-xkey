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

// Package tpmparams builds every TPM configuration xkey opens a TPM with: the
// "xkey tpm" commands', ACME enrollment's, the GUI's, and that of a host TPM a
// phone can reach through the bridge (the enrollment TPM pkg/pairing opens,
// and the attestation TPM "xkey device listen" and "xkey device relay" open).
//
// It is internal so the SDK's parameter type does not become part of any
// public package's API.
package tpmparams

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"slices"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"gopkg.in/yaml.v3"
)

// Profile names the key blocks a configuration starts from.
type Profile int

const (
	// ProfileSDK is xkms.DefaultTPMConfig.
	ProfileSDK Profile = iota
	// ProfileCLI is the layout the "xkey tpm" commands provision a TPM with.
	ProfileCLI
)

const (
	// eccEKHandle is the persistent handle of an EK that is an ECC P-256 key,
	// on a TPM without an RSA one.
	eccEKHandle = 0x81010002
	// eccEKCertHandle is the NV index of the ECC P-256 EK certificate.
	eccEKCertHandle = 0x01C0000A
)

// Inputs is what a caller knows about the TPM it opens. A zero field keeps
// what the profile, or Base, sets.
type Inputs struct {
	Profile Profile
	// Base, when set, is the configuration to start from in place of Profile.
	Base *xkms.TPMConfig

	Device          string
	Hash            string
	PlatformPCRBank string
	PlatformPCRs    xkms.TPMPCRSet
	GoldenPCRs      []uint
	// HierarchyAuth is the Endorsement hierarchy password.
	HierarchyAuth *xkms.SecretValue
	// EKCertHandle is the NV index of the EK certificate.
	EKCertHandle uint32
	// IDevIDIdentityFromSDK takes the IDevID's model and serial from
	// xkms.DefaultTPMConfig.
	IDevIDIdentityFromSDK bool

	// ConfigPath is the config file whose "tpm" section is merged over all of
	// the above. A missing file, or an empty path, merges nothing.
	ConfigPath string
	// Logger gets what is worth reporting about the file; nil reports nothing.
	Logger *slog.Logger

	// DetectedEKHandle is the handle a probe found the TPM's EK at, or 0. It
	// wins over the file.
	DetectedEKHandle uint32
}

// Build returns the TPM configuration for in. Its key blocks and lists are its
// own, so a caller may change them without reaching xkms.DefaultTPMConfig or
// Base; only the sealed passwords, which have no copy, are shared.
//
// It fails only when the file at ConfigPath cannot be read or parsed. A refused
// platform-pcrs is such a failure: the default set never replaces it.
func Build(in Inputs) (*xkms.TPMConfig, error) {
	config := configure(in)
	if in.ConfigPath != "" {
		merged, err := mergeFile(config, in.ConfigPath, in.Logger)
		if err != nil {
			return nil, err
		}
		config = merged
	}
	if in.DetectedEKHandle != 0 && config.EK != nil {
		config.EK.Handle = in.DetectedEKHandle
		if in.DetectedEKHandle == eccEKHandle {
			config.EK.KeyAlgorithm = "ECDSA"
			config.EK.RSAConfig = nil
			config.EK.ECCConfig = &xkms.ECCConfig{Curve: "P-256"}
			config.EK.CertHandle = eccEKCertHandle
		}
	}
	return &config, nil
}

// configure returns the starting configuration with the inputs applied that
// need no file and no TPM.
func configure(in Inputs) xkms.TPMConfig {
	config := start(in)
	if in.Device != "" {
		config.Device = in.Device
	}
	if in.Hash != "" {
		config.Hash = in.Hash
	}
	if in.PlatformPCRBank != "" {
		config.PlatformPCRBank = in.PlatformPCRBank
	}
	if in.PlatformPCRs != nil {
		config.PlatformPCRs = slices.Clone(in.PlatformPCRs)
	}
	if len(in.GoldenPCRs) > 0 {
		config.GoldenPCRs = slices.Clone(in.GoldenPCRs)
	}
	if config.EK != nil {
		if in.HierarchyAuth != nil {
			config.EK.HierarchyAuth = in.HierarchyAuth
		}
		if in.EKCertHandle != 0 {
			config.EK.CertHandle = in.EKCertHandle
		}
	}
	if def := xkms.DefaultTPMConfig.IDevID; in.IDevIDIdentityFromSDK && def != nil && config.IDevID != nil {
		config.IDevID.Model, config.IDevID.Serial = def.Model, def.Serial
	}
	return config
}

// start returns a copy of Base, or the profile's configuration.
func start(in Inputs) xkms.TPMConfig {
	if in.Base != nil {
		return clone(*in.Base)
	}
	if in.Profile == ProfileCLI {
		return cliConfig()
	}
	config := clone(xkms.DefaultTPMConfig)
	// The SDK's default selects the in-memory simulator; xkey opens a device.
	config.UseSimulator = false
	return config
}

// cliConfig is the configuration the "xkey tpm" commands provision with.
func cliConfig() xkms.TPMConfig {
	config := xkms.TPMConfig{
		Hash: "SHA-256",
		EK: &xkms.EKConfig{
			Handle:       0x81010001,
			KeyAlgorithm: "RSA",
		},
		SSRK: &xkms.SRKConfig{
			Handle:       0x81000001,
			KeyAlgorithm: "RSA",
		},
		IAK: &xkms.IAKConfig{
			Handle:             0x81010002,
			Hash:               "SHA-256",
			KeyAlgorithm:       "RSA",
			SignatureAlgorithm: "SHA256-RSA-PSS",
		},
		IDevID: &xkms.IDevIDConfig{
			Handle:             0x81020000,
			CertHandle:         0x01C90000,
			Hash:               "SHA-256",
			KeyAlgorithm:       "RSA",
			SignatureAlgorithm: "SHA256-RSA-PSS",
			Model:              "xkey",
			Serial:             "001",
		},
		// LAK (go-xkms#715): a Restricted, Sign-only child of the Platform
		// SRK, certified by the IAK via TPM2_Certify. Its certificate is
		// stored in TPM NVRAM, like IDevID's, rather than the certificate
		// store -- xkey does not wire a CertificateStorer into TPMParams.
		LAK: &xkms.LAKConfig{
			Handle:             0x81010003,
			CertHandle:         0x01C00003,
			Hash:               "SHA-256",
			KeyAlgorithm:       "RSA",
			SignatureAlgorithm: "SHA256-RSA-PSS",
		},
	}
	config.PlatformPCRs = xkms.DefaultPlatformPCRs()
	config.PlatformPCRBank = xkms.PCRBankSHA256
	return config
}

// clone returns config with key blocks, algorithm parameters and lists of its
// own.
func clone(config xkms.TPMConfig) xkms.TPMConfig {
	config.PlatformPCRs = slices.Clone(config.PlatformPCRs)
	config.GoldenPCRs = slices.Clone(config.GoldenPCRs)
	config.FileIntegrity = slices.Clone(config.FileIntegrity)

	config.PlatformSRK = clonePtr(config.PlatformSRK)
	if config.EK = clonePtr(config.EK); config.EK != nil {
		config.EK.RSAConfig, config.EK.ECCConfig = clonePtr(config.EK.RSAConfig), clonePtr(config.EK.ECCConfig)
	}
	if config.SSRK = clonePtr(config.SSRK); config.SSRK != nil {
		config.SSRK.RSAConfig, config.SSRK.ECCConfig = clonePtr(config.SSRK.RSAConfig), clonePtr(config.SSRK.ECCConfig)
	}
	if config.IAK = clonePtr(config.IAK); config.IAK != nil {
		config.IAK.RSAConfig, config.IAK.ECCConfig = clonePtr(config.IAK.RSAConfig), clonePtr(config.IAK.ECCConfig)
	}
	if config.IDevID = clonePtr(config.IDevID); config.IDevID != nil {
		config.IDevID.RSAConfig, config.IDevID.ECCConfig = clonePtr(config.IDevID.RSAConfig), clonePtr(config.IDevID.ECCConfig)
	}
	if config.LAK = clonePtr(config.LAK); config.LAK != nil {
		config.LAK.RSAConfig, config.LAK.ECCConfig = clonePtr(config.LAK.RSAConfig), clonePtr(config.LAK.ECCConfig)
	}
	return config
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// mergeFile merges the "tpm" section of the config file at path over config; a
// missing file yields config. A file that exists and cannot be reached or read,
// or a symbolic link whose target is missing, is an error, so the defaults
// never stand in for the operator's settings.
func mergeFile(config xkms.TPMConfig, path string, logger *slog.Logger) (xkms.TPMConfig, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- operator-selected config file
	if errors.Is(err, fs.ErrNotExist) {
		// A symbolic link whose target is missing gives the same error, but
		// the operator did name a file: only an absent entry is no file.
		if _, statErr := os.Lstat(path); errors.Is(statErr, fs.ErrNotExist) {
			logger.Debug("no config file found, using TPM defaults", "path", path)
			return config, nil
		}
	}
	if err != nil {
		return config, err
	}

	// Parse the full config file to extract the "tpm" section. Decoding
	// refuses an invalid tpm.platform-pcrs (tpm2.PCRSet.Validate), and a
	// refused set must never be replaced by the default.
	var file struct {
		TPM xkms.TPMConfig `yaml:"tpm"`
	}
	if err := yaml.Unmarshal(data, &file); err != nil {
		return config, err
	}

	var raw struct {
		TPM map[string]interface{} `yaml:"tpm"`
	}
	if yaml.Unmarshal(data, &raw) == nil {
		if _, has := raw.TPM["simulator"]; has {
			logger.Warn("config key tpm.simulator is ignored: xKey never selects the TPM simulator", "key", "tpm.simulator", "path", path)
		}
	}

	merged := Merge(config, file.TPM)
	logger.Info("loaded TPM config from file", "path", path)
	return merged, nil
}

// Merge merges a config file's TPM settings over defaults: the EK field by
// field, the SSRK, Platform SRK, IAK and IDevID as whole blocks. The file's
// LAK block and its simulator setting are not used. The result shares the key
// blocks it takes from either side, and defaults is never written to.
func Merge(defaults, file xkms.TPMConfig) xkms.TPMConfig {
	cfg := defaults

	if file.Device != "" {
		cfg.Device = file.Device
	}
	if file.Hash != "" {
		cfg.Hash = file.Hash
	}
	cfg.UseEntropy = file.UseEntropy

	if file.PlatformPCRBank != "" {
		cfg.PlatformPCRBank = file.PlatformPCRBank
	}
	if file.PlatformPCRs != nil {
		cfg.PlatformPCRs = file.PlatformPCRs
	}
	if len(file.GoldenPCRs) > 0 {
		cfg.GoldenPCRs = file.GoldenPCRs
	}

	// Merge the EK field by field, so a partial YAML entry doesn't zero out
	// critical defaults like CertHandle.
	if file.EK != nil {
		if cfg.EK == nil {
			cfg.EK = file.EK
		} else {
			// Copy before writing: the caller's defaults hold the same pointer.
			ek := *cfg.EK
			cfg.EK = &ek
			if file.EK.Handle != 0 {
				cfg.EK.Handle = file.EK.Handle
			}
			if file.EK.CertHandle != 0 {
				cfg.EK.CertHandle = file.EK.CertHandle
			}
			if file.EK.KeyAlgorithm != "" {
				cfg.EK.KeyAlgorithm = file.EK.KeyAlgorithm
			}
			if file.EK.HierarchyAuth != nil && file.EK.HierarchyAuth.Raw != "" {
				cfg.EK.HierarchyAuth = file.EK.HierarchyAuth
			}
			if file.EK.RSAConfig != nil {
				cfg.EK.RSAConfig = file.EK.RSAConfig
			}
			if file.EK.ECCConfig != nil {
				cfg.EK.ECCConfig = file.EK.ECCConfig
			}
			cfg.EK.Debug = file.EK.Debug
		}
	}
	if file.SSRK != nil {
		cfg.SSRK = file.SSRK
	}
	if file.PlatformSRK != nil {
		cfg.PlatformSRK = file.PlatformSRK
	}
	if file.IAK != nil {
		cfg.IAK = file.IAK
	}
	if file.IDevID != nil {
		cfg.IDevID = file.IDevID
	}

	return cfg
}

// Host returns the parameters a host TPM at device is opened with.
//
// Everything except the device, the hash and, when pcrBank is not empty,
// the platform PCR bank comes from the pkg/tpm2 defaults, so the TPM agrees
// with the rest of xkey on the EK handle, the IAK and IDevID profiles and
// the platform PCR bank. A bare Config would zero PlatformPCRBank and every
// EK read would fail computing the platform policy digest, before the EK
// certificate's NV index is ever looked up.
//
// No certificate store is injected here: OpenStored adds the host's
// persistent one. The EK certificate is read from the TPM's NV RAM first, as
// the manufacturer provisioned it, and a TPM with none in NV RAM or the store
// is refused with ErrEKCertificateMissing.
func Host(device, hash, pcrBank string, logger *slog.Logger) *xkms.TPMParams {
	// The part of Build that reads no file, and so cannot fail.
	config := configure(Inputs{Profile: ProfileSDK, PlatformPCRBank: pcrBank})
	// Set as given: an empty device or hash is go-xkms's to resolve.
	config.Device, config.Hash = device, hash
	return &xkms.TPMParams{
		Config: &config,
		Logger: logger,
	}
}

// ErrStoreOpen marks an OpenStored failure to open the persistent TPM store
// itself, before the TPM was opened at all. A caller that can use the TPM
// without the store (attestation) tells it apart from a TPM that would not
// open.
var ErrStoreOpen = errors.New("tpmparams: open the persistent TPM store")

// OpenStored opens the TPM params describes with open, over the host's
// persistent TPM store under storeDir (<dataDir>/tpm, the store the GUI and
// "xkey acme enroll" open the same TPM over): its key backend and the
// certificate store built on it. A certificate whose profile names no NV
// handle, as the IAK and IDevID certificates of the pkg/tpm2 defaults do, can
// only be kept there, so a TPM opened without it cannot store the
// certificates TCG device enrollment issues.
//
// An empty storeDir opens the TPM without a store. Otherwise the returned
// TPM's Close also closes the store; when open fails and returns no TPM, the
// store is closed here.
func OpenStored(
	params *xkms.TPMParams,
	storeDir string,
	open func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error),
) (xkms.TrustedPlatformModule, error) {
	if storeDir == "" {
		return open(params)
	}
	logger := params.Logger
	if logger == nil {
		logger = slog.Default()
	}
	factory, err := xkms.NewTPMStorageFactory(logger, storeDir)
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrStoreOpen, storeDir, err)
	}
	keys := factory.KeyBackend()
	params.Backend = keys
	params.CertStore = xkms.NewTPMBlobCertStore(logger, keys)
	tpm, err := open(params)
	if tpm == nil {
		return nil, errors.Join(err, factory.Close())
	}
	return &storedTPM{TrustedPlatformModule: tpm, store: factory}, err
}

// storedTPM is a TPM that owns the persistent store it was opened over.
type storedTPM struct {
	xkms.TrustedPlatformModule
	store io.Closer
}

// Close closes the TPM, then its store.
func (t *storedTPM) Close() error {
	return errors.Join(t.TrustedPlatformModule.Close(), t.store.Close())
}
