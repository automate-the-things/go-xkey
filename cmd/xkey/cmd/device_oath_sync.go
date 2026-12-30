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

//go:build ble

package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/oath"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// OATH phone sync errors.
var (
	// ErrOATHSyncFailed indicates OATH credential sync with phone failed.
	ErrOATHSyncFailed = errors.New("oath: phone sync failed")

	// ErrOATHPushFailed indicates pushing OATH credential to phone failed.
	ErrOATHPushFailed = errors.New("oath: push to phone failed")

	// ErrOATHPullFailed indicates pulling OATH credentials from phone failed.
	ErrOATHPullFailed = errors.New("oath: pull from phone failed")
)

// oathSyncPhoneCmd synchronizes OATH credentials with a paired phone.
var oathSyncPhoneCmd = &cobra.Command{
	Use:   "sync",
	Short: "Sync OATH credentials with a paired phone",
	Long: `Synchronize OATH TOTP/HOTP credentials between this device and a
paired phone over a secure BLE Noise protocol channel.

Credentials present on this device but not on the phone are pushed.
Credentials present on the phone but not on this device are pulled.

Examples:
  xkey oath sync
  xkey oath sync --device "Pixel 8"
  xkey oath sync --timeout 2m`,
	RunE: runOATHSync,
}

// oathPushPhoneCmd pushes an OATH credential to a paired phone.
var oathPushPhoneCmd = &cobra.Command{
	Use:   "push <name-or-id>",
	Short: "Push OATH credential to a paired phone",
	Long: `Push an OATH TOTP/HOTP credential to a paired phone device over
a secure BLE Noise protocol channel.

The credential is sent to the phone for storage. This allows generating
OTP codes on the phone using the same shared secret.

Examples:
  xkey oath push "GitHub"
  xkey oath push "GitHub" --device "Pixel 8"`,
	Args: cobra.ExactArgs(1),
	RunE: runOATHPush,
}

// oathPullPhoneCmd pulls OATH credentials from a paired phone.
var oathPullPhoneCmd = &cobra.Command{
	Use:   "pull",
	Short: "Pull OATH credentials from a paired phone",
	Long: `Pull OATH TOTP/HOTP credentials from a paired phone device over
a secure BLE Noise protocol channel.

Retrieves all credentials stored on the phone and imports any that
are not already present in the local store.

Examples:
  xkey oath pull
  xkey oath pull --device "Pixel 8"`,
	RunE: runOATHPull,
}

func init() {
	OATHCmd.AddCommand(oathSyncPhoneCmd)
	OATHCmd.AddCommand(oathPushPhoneCmd)
	OATHCmd.AddCommand(oathPullPhoneCmd)

	registerOATHSyncPhoneFlags(oathSyncPhoneCmd)
	registerOATHPushPhoneFlags(oathPushPhoneCmd)
	registerOATHPullPhoneFlags(oathPullPhoneCmd)
}

// runOATHSync synchronizes OATH credentials between this device and a phone.
func runOATHSync(cmd *cobra.Command, args []string) (err error) {
	deviceName, _ := cmd.Flags().GetString("device")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	storePath, _ := cmd.Flags().GetString("store")
	logger := slog.Default()

	// Load phone config
	cfg, err := loadDevicesConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrDeviceNotPaired
		}
		return &SentinelCauseError{Sentinel: ErrDeviceConfigLoadFailed, Cause: err}
	}

	if len(cfg.Devices) == 0 {
		return ErrDeviceNotPaired
	}

	// Select device
	device, err := selectDevice(cfg, deviceName)
	if err != nil {
		return err
	}
	if device == nil {
		if deviceName != "" {
			return &DetailError{Err: ErrDeviceNotFound, Detail: fmt.Sprintf(": %s", deviceName)}
		}
		return ErrDeviceNotPaired
	}

	// Open local OATH store
	store, err := openOATHStore(cmd, storePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Syncing OATH credentials with device \"%s\"...\n\n", device.Name)

	// Connect to phone
	phoneBackend, err := connectToPhone(device, timeout, logger)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHSyncFailed, Cause: err}
	}
	defer func() {
		if closeErr := phoneBackend.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Connecting to phone...")
	if err := phoneBackend.Connect(ctx); err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHSyncFailed, Cause: err}
	}

	// Get local credentials
	localCreds, err := store.List()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHSyncFailed, Cause: err}
	}
	defer destroyOATHCredentials(localCreds)

	// Get remote credentials from phone
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Fetching phone credentials...")
	req := pairingproto.NewRequest(pairingproto.MethodLocalOATHList, &pairingproto.LocalOATHListParams{})
	resp, err := phoneBackend.SendRequest(ctx, req)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHSyncFailed, Cause: err}
	}
	if resp.Error != nil {
		return &DetailError{Err: ErrOATHSyncFailed, Detail: fmt.Sprintf(": [%d] %s", resp.Error.Code, resp.Error.Message)}
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalOATHListResult](resp)
	if err != nil {
		return &DetailError{Err: ErrOATHSyncFailed, Detail: fmt.Sprintf(": failed to decode list result: %v", err)}
	}
	defer result.Destroy()

	// Build maps for comparison
	localMap := make(map[string]*oath.Credential, len(localCreds))
	for _, cred := range localCreds {
		localMap[strings.ToLower(cred.Name)] = cred
	}

	remoteMap := make(map[string]pairingproto.OATHCredentialInfo, len(result.Credentials))
	for _, cred := range result.Credentials {
		remoteMap[strings.ToLower(cred.Name)] = cred
	}

	// Push local credentials missing on phone
	pushed := 0
	for _, cred := range localCreds {
		if _, exists := remoteMap[strings.ToLower(cred.Name)]; !exists {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Pushing: %s\n", cred.Name)
			info, infoErr := credentialToPhoneInfo(cred)
			if infoErr != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "    Error: %v\n", infoErr)
				continue
			}
			pushReq := pairingproto.NewRequest(pairingproto.MethodLocalOATHAdd, &pairingproto.LocalOATHAddParams{
				Credential: info,
			})
			pushResp, pushErr := phoneBackend.SendRequest(ctx, pushReq)
			info.Destroy()
			if pushErr != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "    Error: %v\n", pushErr)
				continue
			}
			if pushResp.Error != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "    Error: %s\n", pushResp.Error.Message)
				continue
			}
			pushResult, decodeErr := pairingproto.DecodeResult[pairingproto.LocalOATHAddResult](pushResp)
			if decodeErr != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "    Error: failed to decode push result: %v\n", decodeErr)
				continue
			}
			if !pushResult.Success {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "    Error: the phone did not store the credential")
				continue
			}
			pushed++
		}
	}

	// Pull remote credentials missing locally
	pulled := 0
	for _, remoteCred := range result.Credentials {
		if _, exists := localMap[strings.ToLower(remoteCred.Name)]; !exists {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Pulling: %s\n", remoteCred.Name)
			localCred, convErr := deviceInfoToCredential(remoteCred)
			if convErr != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "    Error: %v\n", convErr)
				continue
			}
			addErr := store.Add(localCred)
			localCred.Destroy()
			if addErr != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "    Error: %v\n", addErr)
				continue
			}
			pulled++
		}
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout())
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Sync complete: %d pushed, %d pulled\n", pushed, pulled)

	return nil
}

// runOATHPush pushes an OATH credential to a paired phone.
func runOATHPush(cmd *cobra.Command, args []string) (err error) {
	nameOrID := args[0]
	deviceName, _ := cmd.Flags().GetString("device")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	storePath, _ := cmd.Flags().GetString("store")
	logger := slog.Default()

	// Load phone config
	cfg, err := loadDevicesConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrDeviceNotPaired
		}
		return &SentinelCauseError{Sentinel: ErrDeviceConfigLoadFailed, Cause: err}
	}

	if len(cfg.Devices) == 0 {
		return ErrDeviceNotPaired
	}

	// Select device
	device, err := selectDevice(cfg, deviceName)
	if err != nil {
		return err
	}
	if device == nil {
		if deviceName != "" {
			return &DetailError{Err: ErrDeviceNotFound, Detail: fmt.Sprintf(": %s", deviceName)}
		}
		return ErrDeviceNotPaired
	}

	// Open local OATH store and find credential
	store, err := openOATHStore(cmd, storePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	cred, err := store.Get(nameOrID)
	if errors.Is(err, oath.ErrCredentialNotFound) {
		return &SentinelCauseError{Sentinel: ErrOATHCredentialNotFound, Cause: err}
	}
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHPushFailed, Cause: err}
	}
	defer cred.Destroy()

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Pushing \"%s\" to device \"%s\"...\n\n", cred.Name, device.Name)

	// Connect to phone
	phoneBackend, err := connectToPhone(device, timeout, logger)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHPushFailed, Cause: err}
	}
	defer func() {
		if closeErr := phoneBackend.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Connecting to phone...")
	if err := phoneBackend.Connect(ctx); err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHPushFailed, Cause: err}
	}

	// Push credential to phone
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Sending credential...")
	info, err := credentialToPhoneInfo(cred)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHPushFailed, Cause: err}
	}
	req := pairingproto.NewRequest(pairingproto.MethodLocalOATHAdd, &pairingproto.LocalOATHAddParams{
		Credential: info,
	})

	resp, err := phoneBackend.SendRequest(ctx, req)
	info.Destroy()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHPushFailed, Cause: err}
	}
	if resp.Error != nil {
		return &DetailError{Err: ErrOATHPushFailed, Detail: fmt.Sprintf(": [%d] %s", resp.Error.Code, resp.Error.Message)}
	}

	pushResult, err := pairingproto.DecodeResult[pairingproto.LocalOATHAddResult](resp)
	if err != nil {
		return &DetailError{Err: ErrOATHPushFailed, Detail: fmt.Sprintf(": failed to decode push result: %v", err)}
	}

	if !pushResult.Success {
		return &DetailError{Err: ErrOATHPushFailed, Detail: ": the phone did not store the credential"}
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Credential ID: %s\n", pushResult.CredentialID)
	_, _ = fmt.Fprintln(cmd.OutOrStdout())
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Credential pushed successfully.")

	return nil
}

// runOATHPull pulls OATH credentials from a paired phone.
func runOATHPull(cmd *cobra.Command, args []string) (err error) {
	deviceName, _ := cmd.Flags().GetString("device")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	storePath, _ := cmd.Flags().GetString("store")
	logger := slog.Default()

	// Load phone config
	cfg, err := loadDevicesConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrDeviceNotPaired
		}
		return &SentinelCauseError{Sentinel: ErrDeviceConfigLoadFailed, Cause: err}
	}

	if len(cfg.Devices) == 0 {
		return ErrDeviceNotPaired
	}

	// Select device
	device, err := selectDevice(cfg, deviceName)
	if err != nil {
		return err
	}
	if device == nil {
		if deviceName != "" {
			return &DetailError{Err: ErrDeviceNotFound, Detail: fmt.Sprintf(": %s", deviceName)}
		}
		return ErrDeviceNotPaired
	}

	// Open local OATH store
	store, err := openOATHStore(cmd, storePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Pulling OATH credentials from device \"%s\"...\n\n", device.Name)

	// Connect to phone
	phoneBackend, err := connectToPhone(device, timeout, logger)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHPullFailed, Cause: err}
	}
	defer func() {
		if closeErr := phoneBackend.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Connecting to phone...")
	if err := phoneBackend.Connect(ctx); err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHPullFailed, Cause: err}
	}

	// Fetch credentials from phone
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Fetching credentials...")
	req := pairingproto.NewRequest(pairingproto.MethodLocalOATHList, &pairingproto.LocalOATHListParams{})
	resp, err := phoneBackend.SendRequest(ctx, req)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHPullFailed, Cause: err}
	}
	if resp.Error != nil {
		return &DetailError{Err: ErrOATHPullFailed, Detail: fmt.Sprintf(": [%d] %s", resp.Error.Code, resp.Error.Message)}
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalOATHListResult](resp)
	if err != nil {
		return &DetailError{Err: ErrOATHPullFailed, Detail: fmt.Sprintf(": failed to decode list result: %v", err)}
	}
	defer result.Destroy()

	if len(result.Credentials) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No credentials found on phone.")
		return nil
	}

	// Import credentials not already in local store
	imported := 0
	skipped := 0
	for _, remoteCred := range result.Credentials {
		localCred, convErr := deviceInfoToCredential(remoteCred)
		if convErr != nil {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Error importing %s: %v\n", remoteCred.Name, convErr)
			continue
		}
		err := store.Add(localCred)
		localCred.Destroy()
		if err != nil {
			if errors.Is(err, oath.ErrCredentialExists) {
				skipped++
				continue
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Error importing %s: %v\n", remoteCred.Name, err)
			continue
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Imported: %s\n", remoteCred.Name)
		imported++
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout())
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Pull complete: %d imported, %d already present\n", imported, skipped)

	return nil
}

// connectToPhone establishes a BLE connection to a paired phone device.
func connectToPhone(device *PairedDevice, timeout time.Duration, logger *slog.Logger) (pairedDeviceTransport, error) {
	cfg, err := newPairedDeviceBackendConfig(device, timeout, logger)
	if err != nil {
		return nil, err
	}
	return dialPairedDevice(cfg)
}

// credentialToPhoneInfo converts a local OATH credential to the phone
// protocol representation. The result carries a copy of the shared secret in
// protected memory, which the caller releases with OATHCredentialInfo.Destroy
// once it has been sent.
func credentialToPhoneInfo(cred *oath.Credential) (pairingproto.OATHCredentialInfo, error) {
	plain, err := cred.Secret()
	if err != nil {
		return pairingproto.OATHCredentialInfo{}, err
	}
	defer secure.Wipe(plain)
	secret, err := xkms.NewSecretText(plain)
	if err != nil {
		return pairingproto.OATHCredentialInfo{}, err
	}
	return pairingproto.OATHCredentialInfo{
		Name:        cred.Name,
		Issuer:      cred.Issuer,
		AccountName: cred.AccountName,
		Secret:      secret,
		Type:        cred.Type,
		Algorithm:   cred.Algorithm,
		Digits:      cred.Digits,
		Period:      cred.Period,
		Counter:     cred.Counter,
	}, nil
}

// deviceInfoToCredential converts a phone OATH credential to a local
// OATH credential, adopting the secret into protected memory. The error is
// oath.ErrProtectedMemory (wrapped) when that allocation fails.
func deviceInfoToCredential(info pairingproto.OATHCredentialInfo) (*oath.Credential, error) {
	algorithm := info.Algorithm
	if algorithm == "" {
		algorithm = oath.DefaultAlgorithm
	}
	digits := info.Digits
	if digits == 0 {
		digits = oath.DefaultDigits
	}
	period := info.Period
	if period == 0 {
		period = oath.DefaultPeriod
	}
	otpType := info.Type
	if otpType == "" {
		otpType = oath.TypeTOTP
	}

	name := info.Name
	if name == "" && info.Issuer != "" {
		name = info.Issuer
	}

	id := strings.ToLower(name)
	if info.Issuer != "" && info.AccountName != "" {
		id = fmt.Sprintf("%s:%s", strings.ToLower(info.Issuer), strings.ToLower(info.AccountName))
	}

	cred := &oath.Credential{
		ID:          id,
		Name:        name,
		Issuer:      info.Issuer,
		AccountName: info.AccountName,
		Type:        otpType,
		Algorithm:   algorithm,
		Digits:      digits,
		Period:      period,
		Counter:     info.Counter,
		CreatedAt:   time.Now(),
	}
	plain, err := info.Secret.Copy()
	if err != nil {
		return nil, err
	}
	defer secure.Wipe(plain)
	if err := cred.SetSecret(plain); err != nil {
		return nil, err
	}
	return cred, nil
}
