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
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	guiapp "github.com/automate-the-things/go-xkey/pkg/gui"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/spf13/cobra"
)

// acmeEnrollChallenges are the device challenges `xkey acme enroll` accepts.
var acmeEnrollChallenges = map[string]bool{
	sdkacme.ACMEChallengeTypeEnroll01:       true,
	sdkacme.ACMEChallengeTypeEndorse01:      true,
	sdkacme.ACMEChallengeTypeDeviceAttest01: true,
}

// openACMETPMModuleFunc opens the local TPM as the ACME enrollment TPM
// module; the returned func releases it. Tests replace it with a stub.
var openACMETPMModuleFunc = openACMETPMModule

func openACMETPMModule(logger *slog.Logger, dataDir, device string, useSimulator bool) (sdkacme.ACMETPMModule, func() error, error) {
	dir, err := resolveDataDir(dataDir)
	if err != nil {
		return nil, nil, err
	}
	device = resolveTPMDevice(device)
	if _, overTCP := strings.CutPrefix(device, tcpTPMDevicePrefix); !useSimulator && !overTCP {
		if _, statErr := os.Stat(device); statErr != nil {
			return nil, nil, fmt.Errorf("acme: open tpm: tpm device %s not found: %w", device, statErr)
		}
	}
	config, err := acmeEnrollTPMConfig(device, useSimulator)
	if err != nil {
		return nil, nil, fmt.Errorf("acme: tpm config: %w", err)
	}
	factory, err := xkms.NewTPMStorageFactory(logger, filepath.Join(dir, "tpm"))
	if err != nil {
		return nil, nil, fmt.Errorf("acme: open tpm: %w", err)
	}
	keys := factory.KeyBackend()
	tpm, err := newACMETPM(&xkms.TPMParams{
		Logger:    logger,
		Config:    config,
		Backend:   keys,
		CertStore: xkms.NewTPMBlobCertStore(logger, keys),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("acme: open tpm: %w", errors.Join(err, factory.Close()))
	}
	release := func() error { return errors.Join(tpm.Close(), factory.Close()) }
	return sdkacme.NewACMEXKMSTPMAdapter(tpm, keys), release, nil
}

// newACMETPM opens the TPM the ACME client enrolls with.
func newACMETPM(params *xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
	config := params.Config
	tpm, err := xkms.NewTPM2(params)
	// An unprovisioned TPM still serves the ACME client; provisioning is an operator action.
	unprovisioned := errors.Is(err, xkms.ErrTPMNotInitialized) && tpm != nil
	if err != nil && !unprovisioned {
		if tpm != nil {
			err = errors.Join(err, tpm.Close())
		}
		return nil, err
	}
	// A TPM the GUI provisioned holds its IAK under the GUI's handle.
	if _, err := xkms.ResolveIAKHandle(tpm, config); err != nil {
		return nil, errors.Join(err, tpm.Close())
	}
	if err := loadACMEEKAttributes(tpm); err != nil {
		return nil, errors.Join(err, tpm.Close())
	}
	return tpm, nil
}

// loadACMEEKAttributes caches the EK attributes, since EK() reads only the
// cache. An unprovisioned TPM, or one without an EK, has none to load and
// still serves the ACME client; any other failure is returned.
func loadACMEEKAttributes(tpm xkms.TrustedPlatformModule) error {
	_, err := tpm.EKAttributes()
	if err == nil || errors.Is(err, xkms.ErrTPMNotInitialized) || errors.Is(err, xkms.ErrTPMEKNotInitialized) {
		return nil
	}
	return fmt.Errorf("acme: open tpm: EK attributes: %w", err)
}

// tcpTPMDevicePrefix marks a TPM device reached over TCP (a swtpm command port).
const tcpTPMDevicePrefix = "tcp://"

// acmeEnrollTPMConfig is the enrollment TPM configuration, with the handles `xkey tpm provision` uses.
func acmeEnrollTPMConfig(device string, useSimulator bool) (*xkms.TPMConfig, error) {
	base, err := newTPMConfig(device, useSimulator, ekCertHandleRSA)
	if err != nil {
		return nil, err
	}
	// The blob certificate store keys certificates by CN, so the identity
	// default is the GUI's, as for a device the GUI enrolled.
	if def := xkms.DefaultTPMConfig.IDevID; def != nil && base.IDevID != nil {
		base.IDevID.Model, base.IDevID.Serial = def.Model, def.Serial
	}
	// The device's provisioning settings (EK algorithm, IAK and IDevID
	// handles, certificate indexes, passwords, identity) come from the
	// config file the root command selected, over the CLI's provisioning
	// defaults; the CLI's explicit choices are applied last.
	merged, err := guiapp.LoadTPMConfigFrom(slog.New(slog.NewTextHandler(io.Discard, nil)), acmeConfigPath(), *base)
	if err != nil {
		return nil, fmt.Errorf("acme: load TPM config: %w", err)
	}
	config := merged
	config.Device = device
	config.UseSimulator = useSimulator
	config.CommandAddress = ""
	if address, overTCP := strings.CutPrefix(device, tcpTPMDevicePrefix); overTCP && !useSimulator {
		config.Device = ""
		config.CommandAddress = address
	}
	if tpmCfg.hierarchyAuth != "" && config.EK != nil {
		ek := *config.EK
		ek.HierarchyAuth = base.EK.HierarchyAuth
		config.EK = &ek
	}
	return &config, nil
}

// acmeConfigPath is the config file the root command loaded: --config,
// else the resolved xkey home, else the per-user default.
func acmeConfigPath() string {
	switch {
	case cfgFile != "":
		return cfgFile
	case resolvedHome != nil:
		return resolvedHome.ConfigPath()
	default:
		return xkeyconfig.ConfigPath()
	}
}

type acmeEnrollFlags struct {
	challenge  string
	ip         string
	port       string
	listenHost string
	commonName string
	timeout    time.Duration
	dataDir    string
	tpmDevice  string
	simulator  bool
	outDir     string
}

func (f *acmeEnrollFlags) validate() error {
	if f.challenge == "" {
		return errors.New("acme: enroll needs --challenge")
	}
	if !acmeEnrollChallenges[f.challenge] {
		return fmt.Errorf("acme: unknown enroll challenge %q (want %s, %s or %s)", f.challenge,
			sdkacme.ACMEChallengeTypeEnroll01, sdkacme.ACMEChallengeTypeEndorse01, sdkacme.ACMEChallengeTypeDeviceAttest01)
	}
	if f.challenge == sdkacme.ACMEChallengeTypeDeviceAttest01 {
		// The attested key is named by the common name; without it the TPM
		// refuses the key only after the ACME order exists.
		if f.commonName == "" {
			return fmt.Errorf("acme: enroll challenge %s needs --common-name", f.challenge)
		}
		return nil
	}
	if f.ip == "" {
		return fmt.Errorf("acme: enroll challenge %s needs --ip", f.challenge)
	}
	return nil
}

func (f *acmeEnrollFlags) config(tpm sdkacme.ACMETPMModule) *sdkacme.ACMEEnrollmentConfig {
	return &sdkacme.ACMEEnrollmentConfig{
		Challenge:  f.challenge,
		IPAddress:  f.ip,
		TPMModule:  tpm,
		Port:       f.port,
		ListenHost: f.listenHost,
		CommonName: f.commonName,
		Timeout:    f.timeout,
	}
}

// writeEnrollment writes the enrolled certificates as PEM: one file each in
// outDir, or all of them to stdout when outDir is empty.
func writeEnrollment(c *cobra.Command, outDir string, res *services.ACMEEnrollment) error {
	var chain [][]byte
	for _, cert := range res.Chain {
		chain = append(chain, cert.Raw)
	}
	// Each certificate goes to the file of its role, so an EK or attested
	// certificate never overwrites a device's idevid.pem.
	parts := []struct {
		name string
		ders [][]byte
	}{
		{res.Role.FileName(), nil},
		{"iak.pem", nil},
		{"chain.pem", chain},
	}
	if res.Certificate != nil {
		parts[0].ders = [][]byte{res.Certificate.Raw}
	}
	if res.IAKCertificate != nil {
		parts[1].ders = [][]byte{res.IAKCertificate.Raw}
	}
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o750); err != nil {
			return fmt.Errorf("acme: out dir: %w", err)
		}
	}
	for _, p := range parts {
		if len(p.ders) == 0 {
			continue
		}
		path := ""
		if outDir != "" {
			path = filepath.Join(outDir, p.name)
		}
		if err := writePEMOutput(c.OutOrStdout(), path, p.ders...); err != nil {
			return err
		}
	}
	return nil
}

// enroll runs the protocol of the selected --challenge through the dispatch
// the GUI shares.
func (f *acmeEnrollFlags) enroll(ctx context.Context, client acmeClient, cfg *sdkacme.ACMEEnrollmentConfig) (*services.ACMEEnrollment, error) {
	return services.RunACMEEnrollment(ctx, client, f.challenge, cfg)
}

func newACMEEnrollCmd(flags *acmeFlags) *cobra.Command {
	ef := &acmeEnrollFlags{}
	c := &cobra.Command{
		Use:   "enroll",
		Short: "Enroll this device's TPM through an ACME device challenge",
		Long: `Enroll the local TPM with an ACME server using the enroll-01,
endorse-01 or device-attest-01 challenge, and write the issued IDevID, IAK
and chain certificates as PEM to --out-dir, or to stdout. No key material is
ever written.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := ef.validate(); err != nil {
				return err
			}
			tpm, release, err := openACMETPMModuleFunc(slog.Default(), ef.dataDir, ef.tpmDevice, ef.simulator)
			if err != nil {
				return err
			}
			defer func() { _ = release() }()
			return flags.withACMEClient(c, "", func(client acmeClient) error {
				ctx, cancel := services.ACMEEnrollContext(c.Context(), ef.timeout)
				defer cancel()
				res, err := ef.enroll(ctx, client, ef.config(tpm))
				if err != nil {
					return err
				}
				return writeEnrollment(c, ef.outDir, res)
			})
		},
	}
	fl := c.Flags()
	fl.StringVar(&ef.challenge, "challenge", "", "device challenge: enroll-01, endorse-01 or device-attest-01 (required)")
	fl.StringVar(&ef.ip, "ip", "", "device IP address the server validates (required unless device-attest-01)")
	fl.StringVar(&ef.port, "port", "8080", "port of the challenge listener")
	fl.StringVar(&ef.listenHost, "listen-host", "", "host the challenge listener binds")
	fl.StringVar(&ef.commonName, "common-name", "", "common name of the device certificate")
	fl.DurationVar(&ef.timeout, "timeout", 30*time.Second, "enrollment timeout")
	fl.StringVar(&ef.dataDir, "data-dir", "", "xkey data directory (TPM key store)")
	fl.StringVar(&ef.tpmDevice, "tpm-device", "", "TPM device path")
	fl.BoolVar(&ef.simulator, "tpm-simulator", false, "use the TPM simulator")
	fl.StringVar(&ef.outDir, "out-dir", "", "directory for the issued certificate (idevid.pem, ek.pem or attested.pem), iak.pem and chain.pem (default stdout)")
	return c
}
