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

package services

import (
	"errors"
	"fmt"

	"github.com/automate-the-things/go-xkey/pkg/staticpw"
)

// SSHService errors.
var (
	// ErrSSHUnavailable indicates the SSH subsystem is not configured.
	ErrSSHUnavailable = errors.New("ssh_service: SSH subsystem not configured")

	// ErrSSHMissingName indicates a required key name was empty.
	ErrSSHMissingName = errors.New("ssh_service: key name is required")
)

// SSHHostKeyMissingHostError indicates the host whose pinned key is to be
// removed was empty.
type SSHHostKeyMissingHostError struct{}

func (e *SSHHostKeyMissingHostError) Error() string {
	return "ssh_hostkey_service: host is required"
}

// SSHAuthorizedKeyInvalidError indicates the line that is to be added is not a
// public key in the authorized_keys format. It does not repeat the line.
type SSHAuthorizedKeyInvalidError struct {
	Err error
}

func (e *SSHAuthorizedKeyInvalidError) Error() string {
	return "ssh_authorizedkey_service: not a valid SSH public key: " + e.Err.Error()
}

// Unwrap returns why the line was refused.
func (e *SSHAuthorizedKeyInvalidError) Unwrap() error { return e.Err }

// renameInterruptedError refuses the rename of a password folder, because an
// earlier rename may have stopped halfway and this process has no record of what
// that one has moved. It matches errStaticPWRenameInterrupted.
type renameInterruptedError struct {
	entry, folder string

	// otherFolder is the second folder that holds the entry. It is empty when
	// the entry is only in folder but may have moved there.
	otherFolder string

	oldPath, newPath string
}

func (e *renameInterruptedError) Error() string {
	found := fmt.Sprintf("entry %q may have been moved already; move the entries that are left by hand", e.folder+"/"+e.entry)
	if e.otherFolder != "" {
		found = fmt.Sprintf("entry %q exists twice, as %q and as %q, and the two may differ; compare them before you delete either, then move the entries that are left by hand",
			e.entry, e.folder+"/"+e.entry, e.otherFolder+"/"+e.entry)
	}
	return fmt.Sprintf("staticpw_service: an earlier rename of folder %q to %q was interrupted: %s",
		e.oldPath, e.newPath, found)
}

// Unwrap returns the sentinel errors that the refusal matches: an entry that
// exists twice is also one whose new place is taken.
func (e *renameInterruptedError) Unwrap() []error {
	if e.otherFolder == "" {
		return []error{errStaticPWRenameInterrupted}
	}
	return []error{errStaticPWRenameInterrupted, staticpw.ErrPasswordExists}
}

// SSHRemoteUnavailableError indicates a remote xkms backend was selected for
// SSH but no remote connection is available.
type SSHRemoteUnavailableError struct {
	Backend string
}

func (e *SSHRemoteUnavailableError) Error() string {
	return fmt.Sprintf("ssh_service: remote backend %q selected but no connection is available", e.Backend)
}

// SSHServerUnavailableError indicates a server is connected but its SSH API
// could not be dialed; SSH fails closed instead of using the local store.
type SSHServerUnavailableError struct {
	Err error
}

func (e *SSHServerUnavailableError) Error() string {
	return fmt.Sprintf("ssh_service: the connected server's SSH API is unavailable: %v", e.Err)
}

// Unwrap returns the dial failure.
func (e *SSHServerUnavailableError) Unwrap() error { return e.Err }

// AuditReadDeniedError refuses an audit read the go-qrdb authorizer did not
// allow: no authorizer is set, no identity is bound to the context, or the
// identity lacks audit:read. It matches ErrAdminNotAuthorized.
type AuditReadDeniedError struct {
	// Reason names why the read was refused.
	Reason string
	// Err is the authorizer's denial, nil when no decision was made.
	Err error
}

func (e *AuditReadDeniedError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("admin_service: audit read refused (%s): %v", e.Reason, e.Err)
	}
	return fmt.Sprintf("admin_service: audit read refused (%s)", e.Reason)
}

// Is reports ErrAdminNotAuthorized as the refusal's class.
func (e *AuditReadDeniedError) Is(target error) bool { return target == ErrAdminNotAuthorized }

// Unwrap returns the authorizer's denial.
func (e *AuditReadDeniedError) Unwrap() error { return e.Err }

// SSHLocalBackendConnectedError indicates a local backend was chosen
// explicitly for an SSH key while a server is connected, where keys live
// on the server.
type SSHLocalBackendConnectedError struct {
	Backend string
}

func (e *SSHLocalBackendConnectedError) Error() string {
	return fmt.Sprintf("ssh_service: local backend %q selected while connected to a server; SSH keys live on the server until it disconnects", e.Backend)
}

// AppService errors.
var (
	// ErrAppConfigNil indicates a nil configuration was provided.
	ErrAppConfigNil = errors.New("app_service: nil configuration")

	// ErrAppFIDO2ToggleUnavailable indicates the FIDO2 toggle function has not been configured.
	ErrAppFIDO2ToggleUnavailable = errors.New("app_service: FIDO2 toggle function not configured")

	// ErrAppConfigEventFailed indicates that the configuration was saved, but
	// its audit event was not written. It is returned with the cause.
	ErrAppConfigEventFailed = errors.New("app_service: configuration saved, but its audit event was not written")
)

// ConnectionService errors.
var (
	// ErrServerNotConnected indicates there is no active server connection.
	ErrServerNotConnected = errors.New("connection_service: not connected")

	// ErrServerAlreadyConnected indicates a connection is already active.
	ErrServerAlreadyConnected = errors.New("connection_service: already connected")

	// ErrInvalidProtocol indicates an unrecognized server protocol.
	ErrInvalidProtocol = errors.New("connection_service: invalid protocol")

	// ErrInvalidAddress indicates an empty or malformed server address.
	ErrInvalidAddress = errors.New("connection_service: invalid address")

	// ErrHealthCheckFailed indicates the server health check did not succeed.
	ErrHealthCheckFailed = errors.New("connection_service: health check failed")
)

// KeyService errors.
var (
	// ErrKeyServiceNoClient indicates the key service has no connected client.
	ErrKeyServiceNoClient = errors.New("key_service: no connected client")

	// ErrKeyInvalidRequest indicates the key service received an invalid request.
	ErrKeyInvalidRequest = errors.New("key_service: invalid request")

	// ErrKeyServiceNoLocalClient indicates the key service has no local client configured.
	ErrKeyServiceNoLocalClient = errors.New("key_service: no local client")

	// ErrFileReadFailed indicates that reading a file for a key operation failed.
	ErrFileReadFailed = errors.New("key_service: file read failed")

	// ErrFileWriteFailed indicates that writing a file for a key operation failed.
	ErrFileWriteFailed = errors.New("key_service: file write failed")

	// ErrKeyServiceNoRegistry indicates the key service has no backend registry configured.
	ErrKeyServiceNoRegistry = errors.New("key_service: registry not set")
)

// StorageService errors.
var (
	// ErrStorageRequiresRoot indicates the operation requires root privileges.
	ErrStorageRequiresRoot = errors.New("storage_service: operation requires root privileges")

	// ErrStorageInvalidSize indicates the volume size is outside the allowed range (1-100 GB).
	ErrStorageInvalidSize = errors.New("storage_service: invalid volume size")

	// ErrStorageWeakPassphrase indicates the passphrase is too short.
	ErrStorageWeakPassphrase = errors.New("storage_service: passphrase too short (minimum 8 characters)")

	// ErrStorageInvalidStandard indicates an unrecognized wipe standard.
	ErrStorageInvalidStandard = errors.New("storage_service: invalid wipe standard")
)

// TPMService errors for Phase 2 operations.
var (
	// ErrTPMDataDirNotSet indicates the data directory has not been configured.
	ErrTPMDataDirNotSet = errors.New("tpm_service: data directory not set")

	// ErrTPMInvalidHandle indicates an invalid TPM handle value was provided.
	ErrTPMInvalidHandle = errors.New("tpm_service: invalid handle")

	// ErrTPMInvalidAuth indicates an empty or missing authorization value.
	ErrTPMInvalidAuth = errors.New("tpm_service: invalid authorization value")

	// ErrTPMInvalidNVHandle indicates a handle outside the NV index range.
	ErrTPMInvalidNVHandle = errors.New("tpm_service: invalid NV index handle")

	// ErrTPMInvalidNVSize indicates an invalid NV data size.
	ErrTPMInvalidNVSize = errors.New("tpm_service: invalid NV data size")

	// ErrTPMInvalidNVData indicates empty or nil NV data.
	ErrTPMInvalidNVData = errors.New("tpm_service: invalid NV data")

	// ErrTPMInvalidProvisionMode indicates an unrecognized provision mode.
	ErrTPMInvalidProvisionMode = errors.New("tpm_service: invalid provision mode")

	// ErrTPMLockoutResetFailed indicates the lockout reset operation failed.
	ErrTPMLockoutResetFailed = errors.New("tpm_service: lockout reset failed")

	// ErrTPMClearFailed indicates the TPM clear operation failed.
	ErrTPMClearFailed = errors.New("tpm_service: TPM clear failed")

	// ErrTPMNilClearRequest indicates ClearTPM or ForceClearTPM was called
	// with a nil request.
	ErrTPMNilClearRequest = errors.New("tpm_service: nil clear request")

	// ErrTPMForceClearFailed indicates the TPM force clear via PPI failed.
	ErrTPMForceClearFailed = errors.New("tpm_service: TPM force clear via PPI failed")

	// ErrTPMElevationRequired indicates the operation requires privilege elevation.
	ErrTPMElevationRequired = errors.New("tpm_service: operation requires privilege elevation")

	// ErrTPMElevationUnavailable indicates privilege elevation is not available.
	ErrTPMElevationUnavailable = errors.New("tpm_service: privilege elevation unavailable")

	// ErrTPMInvalidCACert indicates an invalid CA certificate was provided.
	ErrTPMInvalidCACert = errors.New("tpm_service: invalid CA certificate")

	// ErrTPMHandleDescriptionFailed indicates failure to persist handle descriptions.
	ErrTPMHandleDescriptionFailed = errors.New("tpm_service: failed to persist handle description")

	// ErrTPMAuthRequired indicates the TPM operation requires hierarchy authorization.
	ErrTPMAuthRequired = errors.New("tpm_service: authorization required")

	// ErrTPMFactoryResetFailed indicates the factory reset operation failed.
	ErrTPMFactoryResetFailed = errors.New("tpm_service: factory reset failed")

	// ErrTPMProvisionIAKFailed indicates IAK provisioning failed.
	ErrTPMProvisionIAKFailed = errors.New("tpm_service: IAK provisioning failed")

	// ErrTPMProvisionIDevIDFailed indicates IDevID provisioning failed.
	ErrTPMProvisionIDevIDFailed = errors.New("tpm_service: IDevID provisioning failed")

	// ErrTPMEventLogReplayFailed indicates the event log replay operation failed.
	ErrTPMEventLogReplayFailed = errors.New("tpm_service: event log replay failed")
)

// OIDCService errors.
var (
	// ErrOIDCProviderNotFound indicates the requested OIDC provider was not found.
	ErrOIDCProviderNotFound = errors.New("oidc_service: provider not found")

	// ErrOIDCProviderExists indicates a provider with this name already exists.
	ErrOIDCProviderExists = errors.New("oidc_service: provider already exists")

	// ErrOIDCProviderNameRequired indicates the provider name is required.
	ErrOIDCProviderNameRequired = errors.New("oidc_service: provider name is required")

	// ErrOIDCInvalidProvider indicates an invalid provider configuration.
	ErrOIDCInvalidProvider = errors.New("oidc_service: invalid provider configuration")

	// ErrOIDCInvalidIssuer indicates an empty or invalid issuer URL.
	ErrOIDCInvalidIssuer = errors.New("oidc_service: invalid issuer URL")

	// ErrOIDCDiscoveryFailed indicates OIDC provider discovery failed.
	ErrOIDCDiscoveryFailed = errors.New("oidc_service: discovery failed")

	// ErrOIDCInvalidLaunchURL indicates an authorization URL failed launch
	// validation (disallowed scheme, missing host, a leading '-', or a
	// control character) before it was handed to the browser opener. See
	// pkg/urlsafety.ValidateLaunchURL.
	ErrOIDCInvalidLaunchURL = errors.New("oidc_service: authorization URL failed launch validation")

	// ErrOIDCLoginFailed indicates the login operation failed.
	ErrOIDCLoginFailed = errors.New("oidc_service: login failed")

	// ErrOIDCAWSRegionRequired indicates an AWS provider is missing its
	// required region.
	ErrOIDCAWSRegionRequired = errors.New("oidc_service: aws_region is required")

	// errOIDCAWSNoTokens indicates that an action needs stored OIDC tokens, which
	// an AWS provider does not have.
	errOIDCAWSNoTokens = errors.New("oidc_service: an AWS sign-in has no OIDC tokens")

	// errOIDCAWSSignInRequired indicates that the auto-refresh of an AWS
	// provider starts only with a sign-in.
	errOIDCAWSSignInRequired = errors.New("oidc_service: sign in to AWS again to start auto-refresh")

	// ErrOIDCCallbackFailed indicates the OAuth2 callback failed.
	ErrOIDCCallbackFailed = errors.New("oidc_service: callback failed")

	// ErrOIDCCallbackTimeout indicates the callback timed out waiting for the authorization code.
	ErrOIDCCallbackTimeout = errors.New("oidc_service: callback timeout")

	// ErrOIDCCallbackNoCode indicates no authorization code was received.
	ErrOIDCCallbackNoCode = errors.New("oidc_service: no authorization code received")

	// ErrOIDCStateMismatch indicates the state parameter did not match.
	ErrOIDCStateMismatch = errors.New("oidc_service: state mismatch")

	// ErrOIDCTokenExchangeFailed indicates the authorization code exchange failed.
	ErrOIDCTokenExchangeFailed = errors.New("oidc_service: token exchange failed")

	// ErrOIDCTokenNotFound indicates no token was found for the provider.
	ErrOIDCTokenNotFound = errors.New("oidc_service: token not found")

	// ErrOIDCTokenStoreUnavailable indicates the token store is not initialized.
	ErrOIDCTokenStoreUnavailable = errors.New("oidc_service: token store unavailable")

	// ErrOIDCNoRefreshToken indicates the stored token has no refresh token.
	ErrOIDCNoRefreshToken = errors.New("oidc_service: no refresh token available")

	// ErrOIDCRefreshFailed indicates the token refresh operation failed.
	ErrOIDCRefreshFailed = errors.New("oidc_service: token refresh failed")

	// ErrOIDCLogoutFailed indicates the logout operation failed.
	ErrOIDCLogoutFailed = errors.New("oidc_service: logout failed")

	// ErrOIDCAutoRefreshDisabled indicates auto-refresh is not configured for this provider.
	ErrOIDCAutoRefreshDisabled = errors.New("oidc_service: auto-refresh disabled for this provider")

	// ErrOIDCRefreshAlreadyRunning indicates a refresh loop is already active.
	ErrOIDCRefreshAlreadyRunning = errors.New("oidc_service: refresh already running")

	// ErrOIDCExecEmpty indicates an empty script was provided.
	ErrOIDCExecEmpty = errors.New("oidc_service: script is empty")

	// ErrOIDCExecFailed indicates script execution failed.
	ErrOIDCExecFailed = errors.New("oidc_service: script execution failed")

	// ErrOIDCTemplateNotFound indicates the requested provider template was not found.
	ErrOIDCTemplateNotFound = errors.New("oidc_service: template not found")

	// ErrOIDCScriptNameRequired indicates the script name is required.
	ErrOIDCScriptNameRequired = errors.New("oidc_service: script name is required")

	// ErrOIDCScriptContentRequired indicates the script content is required.
	ErrOIDCScriptContentRequired = errors.New("oidc_service: script content is required")

	// ErrOIDCScriptNotFound indicates the saved script was not found.
	ErrOIDCScriptNotFound = errors.New("oidc_service: script not found")

	// ErrOIDCScriptDirUnavailable indicates the script directory is not available.
	ErrOIDCScriptDirUnavailable = errors.New("oidc_service: script directory unavailable")
)

// ClipboardService errors.
var (
	// ErrClipboardToolUnavailable indicates no clipboard tool (xclip, xsel, wl-copy) was found.
	ErrClipboardToolUnavailable = errors.New("clipboard_service: no clipboard tool available")

	// ErrClipboardWriteFailed indicates writing to the clipboard failed.
	ErrClipboardWriteFailed = errors.New("clipboard_service: write failed")

	// ErrClipboardReadFailed indicates reading from the clipboard failed.
	ErrClipboardReadFailed = errors.New("clipboard_service: read failed")
)

// PINService errors.
var (
	// ErrPINServiceNotConfigured indicates the PIN service has not been wired.
	ErrPINServiceNotConfigured = errors.New("pin_service: not configured")

	// ErrSOPINNotSupported indicates the active PIN backend does not support
	// a separate Security Officer PIN (e.g. the tpm2 strategy binds all
	// authorization to the PlatformSRK auth value and has no SO PIN concept).
	ErrSOPINNotSupported = errors.New("pin_service: SO PIN not supported by the active PIN backend")
)

// CertificateService errors.
var (
	// ErrCertServiceNoClient indicates the certificate service has no connected client.
	ErrCertServiceNoClient = errors.New("certificate_service: no connected client")
)

// SetupWizardService errors.
var (
	// ErrSetupWizardPINServiceRequired indicates NewSetupWizardService was
	// called without a PIN service. The PIN service authorizes every
	// destructive or credential-gated wizard operation (FactoryReset,
	// ApplyUserOnboarding's SO PIN verification, ApplySOProvisioning's SO
	// PIN setup); it is a required constructor argument, not a setter,
	// specifically so a caller cannot construct a wizard whose credential
	// checks are unreachable (#313).
	ErrSetupWizardPINServiceRequired = errors.New("setup_wizard: PIN service is required")

	// ErrSetupAlreadyComplete indicates setup has already been completed.
	ErrSetupAlreadyComplete = errors.New("setup_wizard: setup already complete")

	// ErrSetupInvalidMode indicates an invalid operating mode was specified.
	ErrSetupInvalidMode = errors.New("setup_wizard: invalid mode")

	// ErrSetupStorageFailed indicates encrypted storage creation failed.
	ErrSetupStorageFailed = errors.New("setup_wizard: storage creation failed")

	// errSetupStoragePassword indicates that encrypted storage of an earlier
	// setup run exists and did not open with the password given.
	errSetupStoragePassword = errors.New("setup_wizard: encrypted storage already exists and could not be opened; choose encrypted storage and enter the password it was created with")

	// errSetupStorageOtherMount indicates that the file system mounted at the
	// xKey home is not the encrypted storage.
	errSetupStorageOtherMount = errors.New("setup_wizard: another file system is mounted at the xKey home, so encrypted storage cannot be used there; unmount it, or choose built-in encryption if it holds no encrypted storage")

	// errSetupStorageNotOpen indicates that encrypted storage exists but is
	// not mounted after it was opened.
	errSetupStorageNotOpen = errors.New("setup_wizard: encrypted storage exists but is not mounted; run setup again")

	// errSetupStorageLocked indicates that user onboarding, which asks for no
	// storage password, found encrypted storage that is locked.
	errSetupStorageLocked = errors.New("setup_wizard: encrypted storage exists but is locked; unlock it and run onboarding again")

	// errSetupStorageInUse indicates that a run of this session already keeps
	// its data in built-in encryption outside the new volume.
	errSetupStorageInUse = errors.New("setup_wizard: an earlier setup run already created built-in encryption without a volume; run setup again with built-in encryption, or restart xKey first to choose encrypted storage")

	// ErrSetupPasswordFailed indicates master password setup failed. The setup
	// wizard does not return it at present.
	ErrSetupPasswordFailed = errors.New("setup_wizard: master password setup failed")

	// ErrSetupUserPINRequired indicates that a user PIN is required for setup.
	ErrSetupUserPINRequired = errors.New("setup_wizard: user PIN is required")

	// errSetupUserPINDiffers indicates that an earlier setup run set another
	// User PIN than the one given now.
	errSetupUserPINDiffers = errors.New("setup_wizard: another User PIN is already set; choose manual setup and enter the User PIN of the earlier run")

	// errSetupSOPINDiffers indicates that an earlier provisioning run set
	// another SO PIN than the one given now.
	errSetupSOPINDiffers = errors.New("setup_wizard: another SO PIN is already set; enter the SO PIN that is already set and run provisioning again")

	// ErrSetupSOPINRequired indicates that an SO PIN is required for setup.
	ErrSetupSOPINRequired = errors.New("setup_wizard: SO PIN is required")

	// ErrSetupPINGenerationFailed indicates that random PIN generation failed.
	ErrSetupPINGenerationFailed = errors.New("setup_wizard: PIN generation failed")

	// ErrSetupSOPINNotRecorded indicates that quick setup was asked to apply a
	// wizard-generated SO PIN before the operator acknowledged recording it
	// out of band. The SO PIN is the device's recovery credential and is
	// shown exactly once; the device never keeps a retrievable copy (#290),
	// so applying without the acknowledgement would initialize a device whose
	// recovery credential nobody holds.
	ErrSetupSOPINNotRecorded = errors.New("setup_wizard: generated SO PIN must be acknowledged as recorded out of band before setup can apply")

	// ErrSetupSealStrategyUnavailable indicates the wizard was asked to seal
	// the barrier with a strategy (currently only tpm2) that this build/host
	// has no usable sealer for. It is the sibling of AppLockService's
	// ErrAppLockUnsealUnavailable, one step earlier: that one classifies an
	// unseal that already failed against an unavailable strategy; this one
	// stops the strategy from ever being written to config in the first
	// place. A barrier that already exists and fails to unseal for this
	// reason (barrierSealedShut) still has a real, working strategy on disk
	// -- retrying it under a different one would only strand it further, so
	// this error blocks nothing there but the fresh persistence of "tpm2"
	// into config; it is reported and the previous config value, if any, is
	// left untouched. Without it, a failed attempt could still commit
	// barrier_strategy: tpm2, leaving a config this build's GUI can never
	// unseal on its own (#510 item 1).
	ErrSetupSealStrategyUnavailable = errors.New("setup_wizard: requested barrier strategy is unavailable on this build/host - refusing to persist it")

	// ErrSetupTPMProvisioningFailed indicates that a TPM is present but
	// provisioning it failed, so setup stopped before it wrote any xkey
	// state. The error that carries it is a *SetupTPMProvisionError, which
	// names the failed step.
	ErrSetupTPMProvisioningFailed = errors.New("setup_wizard: TPM provisioning failed")
)

// Steps a SetupTPMProvisionError names.
const (
	// SetupTPMStepInstall is TPMService.Install: the EK, shared SRK, IAK and
	// IDevID keys, and the hierarchy password when one is set.
	SetupTPMStepInstall = "TPM key provisioning"
	// SetupTPMStepPlatformKeyStore is the platform key store and its SRK.
	SetupTPMStepPlatformKeyStore = "platform key store initialization"
)

// SetupTPMProvisionError reports the TPM provisioning step that failed
// during setup. errors.Is matches both ErrSetupTPMProvisioningFailed and the
// cause. Its text names the step and the cause and says what to do next; it
// never contains a PIN.
type SetupTPMProvisionError struct {
	Step  string
	Cause error
}

// Error implements the error interface.
func (e *SetupTPMProvisionError) Error() string {
	cause := "unknown error"
	if e.Cause != nil {
		cause = e.Cause.Error()
	}
	return ErrSetupTPMProvisioningFailed.Error() + " at step \"" + e.Step + "\": " + cause +
		". Setup stopped and wrote no xkey state. Fix the TPM and run setup again with the same SO PIN," +
		" or go back, choose manual setup and select Passphrase under Data Sealing."
}

// Unwrap returns the sentinel and the cause for errors.Is / errors.As.
func (e *SetupTPMProvisionError) Unwrap() []error {
	if e.Cause == nil {
		return []error{ErrSetupTPMProvisioningFailed}
	}
	return []error{ErrSetupTPMProvisioningFailed, e.Cause}
}

// BarrierService errors.
var (
	// ErrBarrierNotInitialized indicates the barrier has not been initialized.
	ErrBarrierNotInitialized = errors.New("barrier_service: not initialized")

	// ErrBarrierAlreadyInit indicates the barrier has already been initialized.
	ErrBarrierAlreadyInit = errors.New("barrier_service: already initialized")

	// ErrBarrierPasswordRequired indicates a password is required for the passphrase strategy.
	ErrBarrierPasswordRequired = errors.New("barrier_service: password required for passphrase strategy")

	// ErrBarrierResealFailed indicates the barrier root key re-seal failed
	// during a password change operation.
	ErrBarrierResealFailed = errors.New("barrier_service: barrier re-seal failed")

	// ErrBarrierPostUnsealFailed reports that the barrier unsealed but the
	// post-unseal hook failed, so the barrier was sealed and dropped again.
	ErrBarrierPostUnsealFailed = errors.New("barrier_service: post-unseal initialization failed - barrier sealed again")

	// ErrBarrierAlreadyBound reports that start-up work was refused because
	// downstream stores are already bound to the barrier.
	ErrBarrierAlreadyBound = errors.New("barrier_service: stores already bound to the barrier")

	// ErrBarrierSealed reports that start-up work was refused because the
	// barrier is sealed.
	ErrBarrierSealed = errors.New("barrier_service: barrier is sealed")

	// ErrBarrierCredentialNotVerified reports that a credential change was
	// stopped because the barrier is bound to the user PIN and the current
	// credential does not open it.
	ErrBarrierCredentialNotVerified = errors.New("barrier_service: current credential does not open the barrier")

	// ErrBarrierBindingUnreadable reports that the barrier's record of its
	// binding to the user PIN cannot be read or holds an unknown value. It
	// is not the same as a barrier with no record.
	ErrBarrierBindingUnreadable = errors.New("barrier_service: PIN binding record is unreadable")
)

// ErrBarrierStrategyUnavailable indicates the selected barrier strategy
// could not be created (e.g. TPM not available or CanSeal returned false).
type ErrBarrierStrategyUnavailable struct {
	Strategy string
}

func (e *ErrBarrierStrategyUnavailable) Error() string {
	return "barrier_service: strategy unavailable: " + e.Strategy
}

// AuthService errors.
var (
	// ErrAuthRequired indicates the user must authenticate before proceeding.
	ErrAuthRequired = errors.New("auth_service: authentication required")

	// ErrAuthSORequired indicates SO PIN authentication is required for this operation.
	ErrAuthSORequired = errors.New("auth_service: SO PIN authentication required")

	// ErrAuthInvalidCredentials indicates the provided credentials were incorrect.
	ErrAuthInvalidCredentials = errors.New("auth_service: invalid credentials")

	// ErrAuthAlreadyLoggedIn indicates the user is already authenticated.
	ErrAuthAlreadyLoggedIn = errors.New("auth_service: already logged in")
)

// AppLockService errors.
var (
	// ErrAppLockAlreadyLocked indicates the app is already locked.
	ErrAppLockAlreadyLocked = errors.New("app_lock: already locked")

	// ErrAppLockPINRequired indicates a PIN is required to unlock the app.
	ErrAppLockPINRequired = errors.New("app_lock: PIN required")

	// ErrAppLockPINInvalid indicates the provided PIN was incorrect.
	ErrAppLockPINInvalid = errors.New("app_lock: invalid PIN")

	// ErrAppLockSetupIncomplete indicates the app setup is incomplete.
	// This occurs when the barrier was never initialized or the PIN was
	// never set. The user should reset their config and re-run the wizard.
	ErrAppLockSetupIncomplete = errors.New("app_lock: setup incomplete - please reset config and re-run setup wizard")

	// ErrAppLockUnsealUnavailable indicates the barrier could not be unsealed
	// because the configured seal strategy is not available in this build --
	// the credential was never checked.
	//
	// It exists because the alternative is worse than unhelpful. Reporting a
	// strategy-registry failure as ErrAppLockPINInvalid tells an operator
	// their PIN is wrong when no PIN check ran: the retry counter does not
	// move, so they retry a correct PIN and can drive a backend that DOES
	// count attempts into a lockout, over a fault that no PIN could fix
	// (#510). "The lock is broken" and "your key is wrong" are different
	// facts and the operator can only act on the first one.
	ErrAppLockUnsealUnavailable = errors.New("app_lock: barrier seal strategy unavailable in this build - the PIN was not checked")

	// ErrAppLockStorageCorrupt indicates the barrier's stored root key could
	// not be parsed, so the unlock failed on the DATA rather than on the
	// credential -- which the PIN, right or wrong, cannot repair.
	//
	// Every other transport already classifies this as data loss: gRPC maps
	// seal.ErrCorruptRootKey to codes.DataLoss
	// (pkg/api/grpc/service_pin.go:53) and REST to 500
	// (pkg/api/rest/handlers_pin.go:499). Reporting it here as an
	// invalid PIN both contradicts them and hides storage corruption behind
	// credential retries.
	ErrAppLockStorageCorrupt = errors.New("app_lock: encrypted storage is corrupt - the PIN was not checked")

	// ErrAppLockBarrierUnknown reports that it cannot be found out whether a
	// barrier exists, so there is no knowing which credential opens the app.
	// The app stays locked and no unlock attempt is spent.
	ErrAppLockBarrierUnknown = errors.New("app_lock: encrypted storage cannot be read - the app stays locked")

	// ErrAppLockPostUnsealFailed reports that the PIN unsealed the barrier
	// but the services behind it (e.g. the audit sink) failed to start, so
	// the app stays locked.
	ErrAppLockPostUnsealFailed = errors.New("app_lock: encrypted storage services failed to start - the app stays locked")

	// ErrAppLockBarrierInitFailed indicates that the barrier could not be
	// initialized during unlock. This is a critical error that prevents
	// data from being stored securely.
	ErrAppLockBarrierInitFailed = errors.New("app_lock: barrier initialization failed - encrypted storage unavailable")

	// ErrAppLockBarrierSealFailed indicates the barrier could not be sealed
	// while locking the app. The app is still locked when this is returned:
	// the interface is inaccessible, but the barrier's data encryption key
	// is still resident, so the lock is weaker than it claims to be.
	ErrAppLockBarrierSealFailed = errors.New("app_lock: barrier seal failed - app locked with encryption key still resident")

	// ErrAppLockPINBlocked indicates the app lock's own unlock-attempt
	// budget (AppLockPINMaxAttempts, independent of and in addition to
	// whatever counter the PIN backend or hardware strategy keeps) is
	// exhausted. The PIN was not evaluated for this attempt: only an
	// SO-PIN-authorized reset (PINService.ResetLockout, PINService.SetUserPIN,
	// or "xkey pin reset-lockout" / "xkey pin set-user" against an
	// out-of-process daemon's data directory) restores it.
	ErrAppLockPINBlocked = errors.New("app_lock: unlock attempts exhausted - blocked until SO-PIN reset")

	// ErrAppLockAttemptsUnavailable indicates the persisted unlock-attempt
	// counter could not be read or written. Unlock refuses in this state
	// rather than falling back to an unlimited budget: a counter that
	// cannot be consulted must never be treated as an open one.
	ErrAppLockAttemptsUnavailable = errors.New("app_lock: unlock attempt counter unavailable - refusing until it can be read")
)

// AppLockAttemptsError decorates a credential rejection, or the refusal
// once the app lock's own unlock-attempt budget is exhausted, with the
// attempts remaining -- so a caller (the IPC unlock response, the CLI) can
// report the count without losing errors.Is / errors.As on the underlying
// cause (ErrAppLockPINInvalid, ErrAppLockPINBlocked, or a raw PIN-backend
// error such as qrdbsdk.ErrPINInvalid).
type AppLockAttemptsError struct {
	Cause     error
	Remaining int
}

// Error implements the error interface.
func (e *AppLockAttemptsError) Error() string {
	return fmt.Sprintf("%s (%d attempt(s) remaining)", e.Cause.Error(), e.Remaining)
}

// Unwrap returns the underlying cause for errors.Is / errors.As.
func (e *AppLockAttemptsError) Unwrap() error {
	return e.Cause
}

// CustodianService errors.
var (
	// ErrCustodianServiceNoClient indicates the custodian service has no connected client.
	ErrCustodianServiceNoClient = errors.New("custodian_service: no connected client")

	// ErrCustodianGroupNameRequired indicates a group name is required.
	ErrCustodianGroupNameRequired = errors.New("custodian_service: group name is required")

	// ErrCustodianGroupIDRequired indicates a group ID is required.
	ErrCustodianGroupIDRequired = errors.New("custodian_service: group ID is required")

	// ErrCustodianUserIDRequired indicates a user ID is required.
	ErrCustodianUserIDRequired = errors.New("custodian_service: user ID is required")

	// ErrCustodianInvalidThreshold indicates the threshold must be at least 1.
	ErrCustodianInvalidThreshold = errors.New("custodian_service: threshold must be at least 1")

	// ErrCustodianInvalidTotal indicates the total must be at least threshold.
	ErrCustodianInvalidTotal = errors.New("custodian_service: total must be >= threshold")
)

// TenantService errors.
var (
	// ErrTenantServiceNoClient indicates the tenant service has no connected client.
	ErrTenantServiceNoClient = errors.New("tenant_service: no connected client")

	// ErrTenantNameRequired indicates a tenant name is required.
	ErrTenantNameRequired = errors.New("tenant_service: tenant name is required")

	// ErrTenantIDRequired indicates a tenant ID is required.
	ErrTenantIDRequired = errors.New("tenant_service: tenant ID is required")
)

// SetupWizardService enterprise errors.
var (
	// ErrSetupInvalidDeploymentMode indicates an invalid deployment mode was specified.
	ErrSetupInvalidDeploymentMode = errors.New("setup_wizard: invalid deployment mode")

	// ErrSetupSOPINVerifyFailed indicates the SO PIN verification failed during user onboarding.
	ErrSetupSOPINVerifyFailed = errors.New("setup_wizard: SO PIN verification failed")

	// ErrSetupPINServiceUnavailable indicates an operation that must authorize
	// against the SO PIN was reached without a PIN service wired. The operation
	// is refused: an authorization check that cannot run has not passed.
	ErrSetupPINServiceUnavailable = errors.New("setup_wizard: PIN service unavailable, cannot verify the SO PIN")

	// ErrSetupNotSOProvisioned indicates SO provisioning has not been completed yet.
	ErrSetupNotSOProvisioned = errors.New("setup_wizard: SO provisioning not completed")

	// ErrPolicyTamperDetected indicates the security policy has been tampered with.
	ErrPolicyTamperDetected = errors.New("setup_wizard: policy tamper detected")

	// ErrPolicyVerificationRequired indicates the policy must be verified before proceeding.
	ErrPolicyVerificationRequired = errors.New("setup_wizard: policy verification required")
)

// BackupService errors.
var (
	// ErrBackupInvalidPath indicates an empty or invalid backup file path.
	ErrBackupInvalidPath = errors.New("staticpw_service: invalid backup file path")

	// ErrBackupPasswordRequired indicates a password is required for encrypted backups.
	ErrBackupPasswordRequired = errors.New("staticpw_service: password required for encrypted backup")

	// ErrBackupInvalidAlgorithm indicates an unrecognized encryption algorithm.
	ErrBackupInvalidAlgorithm = errors.New("staticpw_service: invalid algorithm (use aes-128, aes-192, or aes-256)")

	// ErrBackupFailed indicates the backup operation failed.
	ErrBackupFailed = errors.New("staticpw_service: backup failed")

	// ErrRestoreInvalidPath indicates an empty or invalid restore file path.
	ErrRestoreInvalidPath = errors.New("staticpw_service: invalid restore file path")

	// ErrRestoreDecryptFailed indicates decryption of the backup file failed (wrong password or corrupt data).
	ErrRestoreDecryptFailed = errors.New("staticpw_service: decryption failed (wrong password or corrupt file)")

	// ErrRestoreParseFailed indicates the backup file could not be parsed as valid JSON.
	ErrRestoreParseFailed = errors.New("staticpw_service: failed to parse backup file")

	// ErrRestoreFailed indicates the restore operation failed.
	ErrRestoreFailed = errors.New("staticpw_service: restore failed")
)

// TPM handle allocator errors.
var (
	// ErrTPMInvalidHierarchy indicates an unrecognized TPM hierarchy name.
	ErrTPMInvalidHierarchy = errors.New("tpm_handle_allocator: invalid hierarchy")

	// ErrTPMHandleRangeExhausted indicates all handles in the hierarchy range have been allocated.
	ErrTPMHandleRangeExhausted = errors.New("tpm_handle_allocator: handle range exhausted")

	// ErrTPMHandleOutOfRange indicates the provided handle value is outside the valid range.
	ErrTPMHandleOutOfRange = errors.New("tpm_handle_allocator: handle out of range")

	// ErrTPMHandlePersistFailed indicates the allocator advanced its
	// in-memory counter but could not persist the new value, so the
	// allocated handle is withheld rather than handed to the caller.
	ErrTPMHandlePersistFailed = errors.New("tpm_handle_allocator: failed to persist handle counter")
)

// NV index allocator errors.
var (
	// ErrNVIndexRangeExhausted indicates all NV indices in the owner-defined range have been allocated.
	ErrNVIndexRangeExhausted = errors.New("nv_index_allocator: NV index range exhausted")

	// ErrNVIndexOutOfRange indicates the provided NV index value is outside the valid range.
	ErrNVIndexOutOfRange = errors.New("nv_index_allocator: NV index out of valid range")

	// ErrNVIndexPersistFailed indicates the allocator advanced its
	// in-memory counter but could not persist the new value, so the
	// allocated NV index is withheld rather than handed to the caller.
	ErrNVIndexPersistFailed = errors.New("nv_index_allocator: failed to persist index counter")
)

// Policy errors.
//
// These are shared across every service that gates an operation behind a
// PolicySection capability flag (the "UserCan*" deny switches) so that the
// refusal, and the audit event that records it, take the same shape
// everywhere: AutoFillService.checkPreconditions established the pattern
// (ErrAutoFillPolicyEnforced + auditPreconditionFailure) that PolicyDeniedError
// generalizes for the rest (#668).

// PolicyDeniedError indicates a PolicySection capability flag denies the
// requested operation. Field names the PolicySection field responsible
// (its yaml/json tag, e.g. "user_can_manage_trust_store"), for the caller's
// message and the audit trail.
type PolicyDeniedError struct {
	Field string
}

// Error implements the error interface.
func (e *PolicyDeniedError) Error() string {
	return fmt.Sprintf("policy: %s denies this operation", e.Field)
}

// DetailError appends detail text directly after a wrapped error while
// preserving errors.Is / errors.As matching of the wrapped error through
// Unwrap. The detail text carries its own leading separator.
type DetailError struct {
	Err    error
	Detail string
}

// Error implements the error interface.
func (e *DetailError) Error() string {
	return e.Err.Error() + e.Detail
}

// Unwrap returns the wrapped cause.
func (e *DetailError) Unwrap() error {
	return e.Err
}

// MessageError is a typed error that carries a preformatted message. It
// replaces inline formatted-error constructions that do not wrap a cause.
type MessageError struct {
	Msg string
}

// Error implements the error interface.
func (e *MessageError) Error() string {
	return e.Msg
}

// SentinelCauseError attaches an underlying cause to a package sentinel
// error so errors.Is matches both the sentinel and the cause.
type SentinelCauseError struct {
	Sentinel error
	Cause    error
}

// Error implements the error interface.
func (e *SentinelCauseError) Error() string {
	return e.Sentinel.Error() + ": " + e.Cause.Error()
}

// Unwrap returns the sentinel and the cause for errors.Is / errors.As.
func (e *SentinelCauseError) Unwrap() []error {
	return []error{e.Sentinel, e.Cause}
}

// WrappedError wraps an underlying cause with a contextual message while
// preserving errors.Is / errors.As matching through Unwrap. It replaces
// inline formatted-error constructions that wrap another error.
type WrappedError struct {
	Msg string
	Err error
}

// Error implements the error interface.
func (e *WrappedError) Error() string {
	return e.Msg + ": " + e.Err.Error()
}

// Unwrap returns the wrapped cause.
func (e *WrappedError) Unwrap() error {
	return e.Err
}
