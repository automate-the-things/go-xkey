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

package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/oidc/handlers"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/spf13/cobra"
)

// AWS OIDC command errors.
//
// The interactive login dance's own failure modes -- authorization timeout,
// a state mismatch, a response with no credentials, a callback with no
// authorization code -- are NOT re-declared here. aws.Login already returns
// its own typed sentinels for them (aws.ErrLoginTimeout, aws.ErrStateMismatch,
// aws.ErrMissingCredentials, aws.ErrNoAuthorizationCode) and runAWSLogin
// propagates that error as-is, so errors.Is against the aws package's
// sentinel already works end to end; a second, cmd-level sentinel for the
// same concept would just be a duplicate identity to keep in sync. The same
// is true of the "--exec is required" check: handlers.NewForMode already
// returns handlers.ErrExecModeRequiresCommand, and handleAWSOutput
// propagates it unchanged.
var (
	ErrAWSMissingRegion          = errors.New("aws: --region is required")
	ErrAWSLoginFailed            = errors.New("aws: login failed")
	ErrAWSCallbackFailed         = errors.New("aws: callback failed")
	ErrAWSTokenExchangeFailed    = errors.New("aws: token exchange failed")
	ErrAWSCredentialsWriteFailed = errors.New("aws: failed to write credentials")
	ErrAWSSessionLoadFailed      = errors.New("aws: failed to load session")
	ErrAWSNoRefreshToken         = errors.New("aws: no refresh token in session")

	// ErrAWSDPoPKeySerializationFailed indicates the DPoP private key could
	// not be serialized to PEM for storage. This is a hard failure rather
	// than a silently empty DPoPKeyPEM: a stored session with no key can
	// never be used to refresh credentials.
	ErrAWSDPoPKeySerializationFailed = errors.New("aws: failed to serialize DPoP key")

	// ErrAWSSessionNotStored indicates a --background login whose session
	// could not be stored: the worker would load an older session, or none.
	ErrAWSSessionNotStored = errors.New("aws: background refresh not started, failed to store session")

	// ErrAWSBackgroundNeedsSessionStore indicates a --background refresh
	// asked for together with an empty --session-store: the worker reads the
	// session this login stores, and an empty value stores none.
	ErrAWSBackgroundNeedsSessionStore = errors.New("aws: --background with --auto-refresh needs a session store, --session-store is empty")

	// ErrAWSExpirationParseFailed indicates the AWS token response's
	// credential expiration could not be parsed.
	ErrAWSExpirationParseFailed = errors.New("aws: failed to parse credential expiration")
)

// AWSStoredSession represents a stored AWS session. The session of a software
// DPoP key carries that key in DPoPKeyPEM. The session of a key held by
// hardware carries no key: it names the key's kind and holds the reference its
// holder finds it by. A session without a kind is one of a software key.
type AWSStoredSession struct {
	Region       string    `json:"region"`
	Profile      string    `json:"profile"`
	AccessKeyID  string    `json:"access_key_id"`
	Expiration   time.Time `json:"expiration"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	DPoPKeyPEM   string    `json:"dpop_key_pem,omitempty"`

	DPoPKeyKind       string `json:"dpop_key_kind,omitempty"`
	DPoPKeyRef        string `json:"dpop_key_ref,omitempty"`
	DPoPKeyThumbprint string `json:"dpop_key_thumbprint,omitempty"`
}

// oidcAWSCmd is the AWS-specific OIDC login command.
var oidcAWSCmd = &cobra.Command{
	Use:   "aws",
	Short: "AWS Console OIDC login",
	Long: `Login to AWS using native OIDC authentication.

This command uses AWS's native OIDC signin endpoints with DPoP (Demonstrating
Proof-of-Possession) to obtain temporary AWS credentials directly, without
needing an IAM role or identity provider.

The flow is similar to 'aws login' from the AWS CLI:
1. Opens browser to AWS signin endpoint
2. User authenticates with AWS
3. Receives authorization code via callback
4. Exchanges code for DPoP-bound tokens
5. Writes credentials to ~/.aws/credentials

Features:
  - DPoP token binding (RFC 9449) for enhanced security
  - Cross-device authentication support
  - Automatic credential refresh
  - Multiple output modes: aws-credentials, json, exec

Examples:
  # Basic login (writes to ~/.aws/credentials default profile)
  xkey oidc aws --region us-east-1

  # Login to specific profile
  xkey oidc aws --region us-east-1 --profile my-profile

  # Cross-device login (shows QR code)
  xkey oidc aws --region us-east-1 --cross-device

  # Output credentials as JSON
  xkey oidc aws --region us-east-1 --output json

  # Keep the key that proves possession of the session in the TPM
  xkey oidc aws --region us-east-1 --dpop-key tpm

  # Auto-refresh credentials (runs in foreground)
  xkey oidc aws --region us-east-1 --auto-refresh 840

  # Run custom exec script after login
  xkey oidc aws --region us-east-1 --exec ./my-script.sh`,
	RunE: runOIDCAWS,
}

// runOIDCAWS executes the AWS OIDC login flow.
// awsLogin runs the AWS browser login. Tests point it at a local token
// endpoint through aws.LoginOptions.TokenEndpointOverride.
var awsLogin = aws.Login

// awsNewClient makes the client that refreshes AWS credentials. Only tests
// replace it, to point the client at a local token endpoint.
var awsNewClient = aws.NewClient

func runOIDCAWS(cmd *cobra.Command, args []string) error {
	// Check if running as background worker (internal use)
	backgroundWorker, _ := cmd.Flags().GetBool("background-worker")
	if backgroundWorker {
		return runAWSBackgroundWorker(cmd, args)
	}

	keyKind, err := awsDPoPKeyFromFlag(cmd)
	if err != nil {
		return err
	}

	region, _ := cmd.Flags().GetString("region")
	profile, _ := cmd.Flags().GetString("profile")
	crossDevice, _ := cmd.Flags().GetBool("cross-device")
	noBrowser, _ := cmd.Flags().GetBool("no-browser")
	output, _ := cmd.Flags().GetString("output")
	credentialsFile, _ := cmd.Flags().GetString("credentials-file")
	execCmd, _ := cmd.Flags().GetString("exec")
	autoRefresh, _ := cmd.Flags().GetInt("auto-refresh")
	sessionStore, _ := cmd.Flags().GetString("session-store")
	background, _ := cmd.Flags().GetBool("background")
	logFile, _ := cmd.Flags().GetString("log-file")

	callback, err := resolveOIDCCallback(cmd)
	if err != nil {
		return err
	}

	return runAWSLoginWithKey(cmd, cmd.OutOrStdout(), region, profile, crossDevice, noBrowser, output, credentialsFile, execCmd, autoRefresh, sessionStore, cmd.Flags().Changed("session-store"), background, logFile, "", callback, keyKind)
}

// writeAWSLoginSummary prints the outcome of a successful AWS login. The
// access key ID comes back from the AWS sign-in token endpoint, so it is
// sanitised before it reaches the terminal.
func writeAWSLoginSummary(out io.Writer, region, profile, accessKeyID string, expiration time.Time) {
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "AWS login successful!")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintf(out, "  Region:         %s\n", region)
	_, _ = fmt.Fprintf(out, "  Profile:        %s\n", profile)
	_, _ = fmt.Fprintf(out, "  Access Key ID:  %s\n", oidc.SanitizeProviderText(accessKeyID))
	_, _ = fmt.Fprintf(out, "  Expires:        %s\n", expiration.Format(time.RFC3339))
	_, _ = fmt.Fprintf(out, "  Time remaining: %s\n", formatDuration(time.Until(expiration)))
}

// runAWSLogin is runAWSLoginWithKey with a software key.
func runAWSLogin(cmd *cobra.Command, out io.Writer, region, profile string, crossDevice, noBrowser bool, output, credentialsFile, execCmd string, autoRefresh int, sessionStore string, sessionStoreExplicit bool, background bool, logFile, providerName string, callback oidc.Callback) error {
	return runAWSLoginWithKey(cmd, out, region, profile, crossDevice, noBrowser, output, credentialsFile, execCmd, autoRefresh, sessionStore, sessionStoreExplicit, background, logFile, providerName, callback, aws.KeyKindSoftware)
}

// runAWSLoginWithKey is the core AWS login implementation that can be called from both
// the aws subcommand and from provider-based login. The interactive OIDC
// dance itself (DPoP key, PKCE, callback listener, code exchange) lives in
// the shared aws.Login; this function is a thin caller that adds the CLI's
// presentation, output-mode dispatch, session persistence and background
// refresh.
//
// sessionStore always names a concrete path used to derive the default
// log/PID/status file locations (never a secret). Whether the AWS session
// itself (the refresh token and DPoP private key) is written to exactly that
// path, or instead follows the barrier-or-fallback decision rooted at the
// shared xkey data directory, is governed by sessionStoreExplicit: true when
// the operator actually asked for sessionStore (an --session-store flag set
// on the command, or a provider's saved AWSSessionStore configuration),
// false when it is only the flag's or provider's unconfigured default.
//
// keyKind says what holds the DPoP key. A login with a hardware key fails when
// its session cannot be stored, and every such login that fails deletes its key.
func runAWSLoginWithKey(cmd *cobra.Command, out io.Writer, region, profile string, crossDevice, noBrowser bool, output, credentialsFile, execCmd string, autoRefresh int, sessionStore string, sessionStoreExplicit bool, background bool, logFile, providerName string, callback oidc.Callback, keyKind aws.KeyKind) error {
	if region == "" {
		return ErrAWSMissingRegion
	}
	// The worker refreshes the session this login stores, so without a store
	// it would load an older session, or none.
	if background && autoRefresh > 0 && sessionStore == "" {
		return ErrAWSBackgroundNeedsSessionStore
	}
	sessionStoreOverride := ""
	if sessionStoreExplicit {
		sessionStoreOverride = sessionStore
	}
	if profile == "" {
		profile = handlers.DefaultAWSProfile
	}
	if credentialsFile == "" {
		credentialsFile = handlers.DefaultAWSCredentialsPath
	}
	// The login replaces the saved session before it hands out credentials, so
	// output settings that cannot work are refused before it starts. The
	// handler made here is not used: making one writes and starts nothing.
	if _, err := handlers.NewForMode(output, profile, credentialsFile, execCmd); err != nil {
		return err
	}

	onAuthURL := func(authURL string) {
		if noBrowser || crossDevice {
			_, _ = fmt.Fprintln(out, "Open the following URL in your browser:")
			_, _ = fmt.Fprintln(out)
			_, _ = fmt.Fprintln(out, authURL)
			_, _ = fmt.Fprintln(out)
			if crossDevice {
				_, _ = fmt.Fprintln(out, "(Cross-device mode: you can open this on a different device)")
			}
			_, _ = fmt.Fprintln(out, "Waiting for authorization...")
			return
		}
		_, _ = fmt.Fprintln(out, "Opening browser for AWS authentication...")
		if err := openLaunchURL(authURL); err != nil {
			_, _ = fmt.Fprintf(out, "Failed to open browser: %v\n", err)
			_, _ = fmt.Fprintln(out, "Please open the following URL manually:")
			_, _ = fmt.Fprintln(out)
			_, _ = fmt.Fprintln(out, authURL)
		}
		_, _ = fmt.Fprintln(out, "Waiting for authorization...")
	}

	// A hardware login is of no use without its stored session, so its store
	// is opened before the key is made and before the browser step.
	var store *awsCLISessionStore
	var err error
	if keyKind != aws.KeyKindSoftware && sessionStore != "" {
		if store, err = openAWSSessionStore(cmd, sessionStoreOverride); err != nil {
			return &SentinelCauseError{Sentinel: ErrAWSHardwareSessionNotStored, Cause: err}
		}
	}
	loginKey, err := newAWSLoginKey(cmd, keyKind)
	if err != nil {
		return err
	}
	defer loginKey.close()

	result, err := awsLogin(context.Background(), aws.LoginOptions{
		Region:      region,
		CrossDevice: crossDevice,
		Callback:    callback,
		KeyHolder:   loginKey.holder,
	}, onAuthURL)
	if err != nil {
		switch {
		case errors.Is(err, aws.ErrCallbackFailed):
			return &SentinelCauseError{Sentinel: ErrAWSCallbackFailed, Cause: err}
		case errors.Is(err, aws.ErrTokenExchangeFailed):
			return &SentinelCauseError{Sentinel: ErrAWSTokenExchangeFailed, Cause: err}
		default:
			// aws.Login already returns a fully typed, wrapped error
			// (including ErrLoginTimeout and ErrStateMismatch); it is
			// propagated as-is rather than re-wrapped.
			return err
		}
	}
	tokenResp := result.TokenResponse

	// Convert to token data
	tokenData, err := tokenResp.ToTokenData(region)
	if err != nil {
		return &WrappedError{Msg: "failed to convert token data", Err: err}
	}

	creds := tokenResp.GetCredentials()
	expiration, err := tokenResp.GetExpirationTime()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAWSExpirationParseFailed, Cause: err}
	}

	// Store session for refresh (if refresh token available). This comes before
	// any output, so a login refused here hands out no credentials. The
	// foreground refresh saves to this same store, so a barrier is unsealed only
	// once; it saves nothing when this login stored no session.
	var saveRefreshToken func(refreshToken string) error
	if tokenResp.RefreshToken != "" && sessionStore != "" {
		session := AWSStoredSession{
			Region:       region,
			Profile:      profile,
			AccessKeyID:  creds.AccessKeyID,
			Expiration:   expiration,
			RefreshToken: tokenResp.RefreshToken,
		}
		if err := setAWSSessionKey(&session, result); err != nil {
			return err
		}
		if store == nil {
			store, err = openAWSSessionStore(cmd, sessionStoreOverride)
		}
		if err == nil {
			err = loginKey.save(store, session)
		}
		if err != nil {
			if loginKey.isHardware() {
				return &SentinelCauseError{Sentinel: ErrAWSHardwareSessionNotStored, Cause: err}
			}
			if background && autoRefresh > 0 {
				return &SentinelCauseError{Sentinel: ErrAWSSessionNotStored, Cause: err}
			}
			// A barrier that does not open is a refusal, not a storage fault.
			if errors.Is(err, ErrBarrierStoreOpenFailed) {
				return err
			}
			_, _ = fmt.Fprintf(os.Stderr, "Warning: failed to store session: %v\n", err)
		} else {
			saveRefreshToken = awsRefreshTokenSaver(store, session.RefreshToken)
		}
	}

	// Process output. The stored session stays when this fails: it belongs to a
	// login that succeeded.
	if err := handleAWSOutput(output, tokenData, profile, credentialsFile, execCmd); err != nil {
		return err
	}

	// Print success message
	writeAWSLoginSummary(out, region, profile, creds.AccessKeyID, expiration)
	_, _ = fmt.Fprintf(out, "  DPoP key:       %s\n", keyKind)

	// Auto-refresh loop
	if autoRefresh > 0 {
		if tokenResp.RefreshToken == "" {
			_, _ = fmt.Fprintln(out, "\nWarning: No refresh token received. Auto-refresh will not work.")
			return nil
		}

		// Determine log file path
		if logFile == "" {
			logFile = getAWSDefaultLogFile(sessionStore, region)
		} else {
			logFile = expandPath(logFile)
		}

		if background {
			// Start background process
			return startAWSBackgroundRefresh(cmd, out, region, profile, credentialsFile, output, execCmd, sessionStore, sessionStoreOverride, logFile, autoRefresh, providerName)
		}

		_, _ = fmt.Fprintf(out, "\nAuto-refresh enabled: refreshing every %d seconds\n", autoRefresh)
		_, _ = fmt.Fprintln(out, "Press Ctrl+C to stop...")
		_, _ = fmt.Fprintln(out)

		refreshKey, err := awsLoginProofKey(result)
		if err != nil {
			return err
		}
		client, err := newAWSRefreshClient(&aws.ClientConfig{
			Region:      region,
			CrossDevice: crossDevice,
			RedirectURL: callback.AWSRedirectURL(),
		}, refreshKey)
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrAWSLoginFailed, Cause: err}
		}

		return runAWSAutoRefresh(client, tokenResp.RefreshToken, region, profile, credentialsFile, output, execCmd, sessionStore, providerName, time.Duration(autoRefresh)*time.Second, saveRefreshToken)
	}

	return nil
}

// handleAWSOutput processes the token data according to the output mode.
// It is a thin wrapper over handlers.NewForMode, the output-mode dispatch
// shared with the xKey GUI's OIDC service.
func handleAWSOutput(outputMode string, data *handlers.TokenData, profile, credentialsFile, execCmd string) error {
	handler, err := handlers.NewForMode(outputMode, profile, credentialsFile, execCmd)
	if err != nil {
		return err
	}
	return handler.Handle(context.Background(), data)
}

// runAWSAutoRefresh runs the auto-refresh loop for AWS credentials in the
// foreground. A nil saveRefreshToken saves nothing.
func runAWSAutoRefresh(client *aws.Client, refreshToken, region, profile, credentialsFile, output, execCmd, sessionStore, providerName string, interval time.Duration, saveRefreshToken func(refreshToken string) error) error {
	return runAWSAutoRefreshSaving(client, refreshToken, region, profile,
		credentialsFile, output, execCmd, sessionStore, providerName, interval, os.Stdout, refreshLoopStop, saveRefreshToken)
}

// runAWSAutoRefreshWithWriter runs the auto-refresh loop for AWS credentials with a custom writer.
//
// stop, when non-nil, ends the loop the same way an OS interrupt does; every
// production call site passes nil, so only an OS signal can stop it there. It
// exists so a test can end the loop deterministically instead of sending the
// process a real signal, as with runAutoRefresh.
func runAWSAutoRefreshWithWriter(client *aws.Client, refreshToken, region, profile, credentialsFile, output, execCmd, sessionStore, providerName string, interval time.Duration, logWriter io.Writer, stop <-chan struct{}) error {
	return runAWSAutoRefreshSaving(client, refreshToken, region, profile,
		credentialsFile, output, execCmd, sessionStore, providerName, interval, logWriter, stop, nil)
}

// awsRefreshTokenSaver returns a function that replaces the refresh token of
// the session in store, where stored is the token the session holds now.
//
// The store holds one session, which a new login overwrites and which can be
// removed while the refresh runs. A session that no longer holds a token this
// refresh put there is therefore left as it is.
//
// After a failed save the function can be called again, with the same token or
// a newer one. A write that reported an error may still have reached the store,
// so the tokens of the failed saves are also taken for this refresh's own.
func awsRefreshTokenSaver(store *awsCLISessionStore, stored string) func(refreshToken string) error {
	own := []string{stored}
	return func(refreshToken string) error {
		if len(own) == 1 && own[0] == refreshToken {
			return nil
		}
		if err := store.ReplaceRefreshToken(own, refreshToken); err != nil {
			if !slices.Contains(own, refreshToken) {
				own = append(own, refreshToken)
			}
			return err
		}
		own = []string{refreshToken}
		return nil
	}
}

// runAWSAutoRefreshSaving is runAWSAutoRefreshWithWriter with a function that
// saves the refresh token of each successful refresh. A nil saveRefreshToken
// saves nothing.
func runAWSAutoRefreshSaving(client *aws.Client, refreshToken, region, profile, credentialsFile, output, execCmd, sessionStore, providerName string, interval time.Duration, logWriter io.Writer, stop <-chan struct{}, saveRefreshToken func(refreshToken string) error) error {
	if logWriter == nil {
		logWriter = os.Stdout
	}
	log := func(format string, args ...interface{}) {
		_, _ = fmt.Fprintf(logWriter, format, args...)
	}

	// Set up signal handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	refreshCount := 0
	intervalSecs := int(interval.Seconds())

	// saveErr is why the session is not saved after the current round. The
	// token presented in the round may be spent, so a store that still holds
	// it is an error of the round, also when its credentials were delivered.
	var saveErr error

	// Helper to save status. An empty roundError means the credentials were
	// delivered.
	updateStatus := func(roundError string) {
		lastStatus, lastError := "success", roundError
		if saveErr != nil {
			if lastError != "" {
				lastError += "; "
			}
			lastError += fmt.Sprintf("failed to save the refreshed session: %v", saveErr)
		}
		if lastError != "" {
			lastStatus = "error"
		}
		status := &OIDCRefreshStatus{
			LastRefresh:  time.Now(),
			NextRefresh:  time.Now().Add(interval),
			RefreshCount: refreshCount,
			LastStatus:   lastStatus,
			LastError:    lastError,
			IntervalSecs: intervalSecs,
		}
		// Use session store directory for status file
		statusName := providerName
		if statusName == "" {
			statusName = fmt.Sprintf("aws-%s", region)
		}
		if err := saveRefreshStatus(sessionStore, statusName, status); err != nil {
			log("  Warning: failed to save status: %v\n", err)
		}
	}

	for {
		select {
		case <-sigChan:
			log("\n[%s] Auto-refresh stopped.\n", time.Now().Format("2006-01-02 15:04:05"))
			return nil

		case <-stop:
			log("\n[%s] Auto-refresh stopped.\n", time.Now().Format("2006-01-02 15:04:05"))
			return nil

		case <-ticker.C:
			refreshCount++
			log("[%s] Refreshing AWS credentials (#%d)...\n", time.Now().Format("2006-01-02 15:04:05"), refreshCount)

			// Refresh credentials through the shared refresh step.
			tokenResp, nextRefreshToken, err := aws.RefreshCredentials(context.Background(), client, refreshToken)
			if err == nil {
				refreshToken = nextRefreshToken
			}
			// The token just presented may be spent, so its replacement is
			// saved before anything below can fail. A failed save does not
			// cost this refresh its credentials. A round whose refresh failed
			// has no new token, but may still have to save an earlier one.
			if saveRefreshToken != nil {
				if saveErr = saveRefreshToken(refreshToken); saveErr != nil {
					log("  Warning: failed to save the refreshed session: %v\n", saveErr)
				}
			}
			if err != nil {
				log("  Error refreshing: %v\n", err)
				updateStatus(fmt.Sprintf("refresh failed: %v", err))
				continue
			}

			// Convert and output
			tokenData, err := tokenResp.ToTokenData(region)
			if err != nil {
				log("  Error converting: %v\n", err)
				updateStatus(fmt.Sprintf("conversion failed: %v", err))
				continue
			}

			if err := handleAWSOutput(output, tokenData, profile, credentialsFile, execCmd); err != nil {
				log("  Error outputting: %v\n", err)
				updateStatus(fmt.Sprintf("output failed: %v", err))
				continue
			}

			expiration, err := tokenResp.GetExpirationTime()
			if err != nil {
				log("  Error determining expiration: %v\n", err)
				updateStatus(fmt.Sprintf("expiration parse failed: %v", err))
				continue
			}
			log("  Credentials refreshed. Expires: %s\n", expiration.Format(time.RFC3339))
			updateStatus("")
		}
	}
}

// getAWSDefaultLogFile returns the default log file path for AWS refresh.
func getAWSDefaultLogFile(sessionStore, region string) string {
	dir := filepath.Dir(expandPath(sessionStore))
	logsDir := filepath.Join(dir, "logs")
	return filepath.Join(logsDir, fmt.Sprintf("aws-%s.log", region))
}

// getAWSPIDFile returns the PID file path for AWS background refresh.
// If providerName is provided, use it; otherwise fall back to aws-{region}.
func getAWSPIDFile(sessionStore, region, providerName string) string {
	dir := filepath.Dir(expandPath(sessionStore))
	pidsDir := filepath.Join(dir, "pids")
	name := providerName
	if name == "" {
		name = fmt.Sprintf("aws-%s", region)
	}
	return filepath.Join(pidsDir, name+".pid")
}

// startAWSBackgroundRefresh starts a background refresh process for AWS.
//
// parentCmd is the invoking command, read only for its --barrier-password-file
// flag value (forwarded to the detached worker below) and passed to
// loadAWSSession to unseal a barrier-backed session store; it is never the
// same value as the local cmd variable below, which is the *exec.Cmd for the
// detached worker process itself.
//
// sessionStoreOverride, when non-empty, is forwarded to the worker's
// --session-store flag so it resolves the same plain-file session the
// operator explicitly asked for; when empty, the worker independently makes
// the same barrier-or-fallback decision the parent just made, rooted at the
// same shared xkey data directory.
func startAWSBackgroundRefresh(parentCmd *cobra.Command, out io.Writer, region, profile, credentialsFile, output, execCmd, sessionStore, sessionStoreOverride, logFile string, autoRefresh int, providerName string) error {
	// Ensure log directory exists
	logDir := filepath.Dir(logFile)
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return &WrappedError{Msg: "failed to create log directory", Err: err}
	}

	// Ensure PID directory exists
	pidFile := getAWSPIDFile(sessionStore, region, providerName)
	pidDir := filepath.Dir(pidFile)
	if err := os.MkdirAll(pidDir, 0700); err != nil {
		return &WrappedError{Msg: "failed to create PID directory", Err: err}
	}

	// Check if already running
	displayName := providerName
	if displayName == "" {
		displayName = fmt.Sprintf("AWS region '%s'", region)
	} else {
		displayName = fmt.Sprintf("'%s'", displayName)
	}
	alreadyRunning := func() error {
		if pid, running := isAWSProcessRunning(pidFile); running {
			return &MessageError{Msg: fmt.Sprintf("background refresh for %s is already running (PID %d)", displayName, pid)}
		}
		return nil
	}
	if err := alreadyRunning(); err != nil {
		return err
	}

	// Load session to get refresh token and DPoP key
	session, err := loadAWSSession(parentCmd, sessionStoreOverride)
	if err != nil {
		return &DetailError{Err: &WrappedError{Msg: "failed to load session", Err: err}, Detail: " (run login without --background first)"}
	}

	if session.RefreshToken == "" {
		return &MessageError{Msg: "no refresh token in session store"}
	}

	// Open log file
	logFileHandle, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return &WrappedError{Msg: "failed to open log file", Err: err}
	}

	// Build command to run ourselves with --background-worker flag (skips login)
	args := []string{
		"oidc", "aws",
		"--background-worker",
		"--region", region,
		"--profile", profile,
		"--credentials-file", credentialsFile,
		"--output", output,
		"--auto-refresh", fmt.Sprintf("%d", autoRefresh),
		"--log-file", logFile,
	}
	// The session store path is only forwarded when the operator explicitly
	// asked for it: otherwise the worker makes its own barrier-or-fallback
	// decision, exactly matching what the parent just did, rather than being
	// forced onto sessionStore's flag-default value regardless of that
	// decision.
	if sessionStoreOverride != "" {
		args = append(args, "--session-store", sessionStoreOverride)
	}
	if providerName != "" {
		args = append(args, "--provider-name", providerName)
	}
	if execCmd != "" {
		args = append(args, "--exec", execCmd)
	}
	// --barrier-password VALUE is never forwarded on argv (visible in `ps`
	// to any local user); --barrier-password-file is, matching
	// startBackgroundRefresh's identical forwarding for the OIDC RP token
	// store (oidc.go). XKEY_BARRIER_PASSWORD reaches the child through
	// ordinary environment inheritance below.
	if barrierPasswordFile, _ := parentCmd.Flags().GetString("barrier-password-file"); barrierPasswordFile != "" {
		args = append(args, "--barrier-password-file", barrierPasswordFile)
	}

	cmd, err := backgroundWorkerCommand(args...)
	if err != nil {
		return &WrappedError{Msg: "failed to get executable path", Err: errors.Join(err, logFileHandle.Close())}
	}
	cmd.Stdout = logFileHandle
	cmd.Stderr = logFileHandle

	// A login of the same name can use this PID file too. The session is loaded
	// before the lock is taken, as that can ask for a password.
	release, err := lockWorkerPIDFile(pidFile, os.O_CREATE)
	if err != nil {
		return errors.Join(err, logFileHandle.Close())
	}
	defer release()
	if err := alreadyRunning(); err != nil {
		return errors.Join(err, logFileHandle.Close())
	}

	// Start the process
	if err := cmd.Start(); err != nil {
		return &WrappedError{Msg: "failed to start background process", Err: errors.Join(err, logFileHandle.Close())}
	}

	// Write PID file
	if err := fsutil.WriteFileAtomic(pidFile, []byte(fmt.Sprintf("%d", cmd.Process.Pid)), 0600); err != nil {
		killErr := cmd.Process.Kill()
		return &WrappedError{Msg: "failed to write PID file", Err: errors.Join(err, killErr, logFileHandle.Close())}
	}

	// Don't wait for the process - let it run in background. There is no
	// caller left to report a cleanup failure to at this point, so each is
	// logged instead of dropped.
	go func() {
		if waitErr := cmd.Wait(); waitErr != nil {
			slog.Debug("oidc aws: background worker exited with an error", "error", waitErr)
		}
		if closeErr := logFileHandle.Close(); closeErr != nil {
			slog.Warn("oidc aws: failed to close background worker log file", "error", closeErr)
		}
		removeEndedWorker(pidFile, cmd.Process.Pid)
	}()

	stopName := providerName
	if stopName == "" {
		stopName = fmt.Sprintf("aws-%s", region)
		_, _ = fmt.Fprintf(out, "Background refresh started for AWS region '%s'\n", region)
	} else {
		_, _ = fmt.Fprintf(out, "Background refresh started for '%s'\n", providerName)
	}
	_, _ = fmt.Fprintf(out, "  PID:      %d\n", cmd.Process.Pid)
	_, _ = fmt.Fprintf(out, "  Log file: %s\n", logFile)
	_, _ = fmt.Fprintf(out, "\nUse 'xkey oidc status' to see running refreshes\n")
	_, _ = fmt.Fprintf(out, "Use 'xkey oidc stop %s' to stop\n", stopName)

	return nil
}

// runAWSBackgroundWorker runs the actual AWS auto-refresh loop (called by background process).
// This function loads the stored session and goes directly to the refresh loop,
// skipping the interactive login flow.
func runAWSBackgroundWorker(cmd *cobra.Command, args []string) (err error) {
	region, _ := cmd.Flags().GetString("region")
	profile, _ := cmd.Flags().GetString("profile")
	credentialsFile, _ := cmd.Flags().GetString("credentials-file")
	output, _ := cmd.Flags().GetString("output")
	execCmd, _ := cmd.Flags().GetString("exec")
	autoRefresh, _ := cmd.Flags().GetInt("auto-refresh")
	sessionStore, _ := cmd.Flags().GetString("session-store")
	logFile, _ := cmd.Flags().GetString("log-file")
	providerName, _ := cmd.Flags().GetString("provider-name")

	// This worker's own argv makes the same explicit/auto-detect decision
	// startAWSBackgroundRefresh made in the parent process: --session-store
	// is only present on argv when the parent forwarded an explicit
	// override, so Changed here reflects the same choice, not merely
	// whether the flag has a default value.
	sessionStoreOverride := ""
	if cmd.Flags().Changed("session-store") {
		sessionStoreOverride = sessionStore
	}

	// Load stored session
	store, err := openAWSSessionStore(cmd, sessionStoreOverride)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAWSSessionLoadFailed, Cause: err}
	}
	session, err := store.Load()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAWSSessionLoadFailed, Cause: err}
	}

	if session.RefreshToken == "" {
		return ErrAWSNoRefreshToken
	}

	// Restore DPoP key from stored session
	dpopKey, err := awsSessionProofKey(cmd, session)
	if err != nil {
		return &WrappedError{Msg: "failed to restore DPoP key", Err: err}
	}

	// Create AWS client with restored DPoP key
	callback, err := resolveOIDCCallback(cmd)
	if err != nil {
		return err
	}
	clientConfig := &aws.ClientConfig{
		Region:      region,
		RedirectURL: callback.AWSRedirectURL(),
	}

	client, err := newAWSRefreshClient(clientConfig, dpopKey)
	if err != nil {
		return &WrappedError{Msg: "failed to create AWS client", Err: err}
	}

	// Open log file for writing
	var logWriter io.Writer = os.Stdout
	if logFile != "" {
		f, openErr := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if openErr != nil {
			return &WrappedError{Msg: "failed to open log file", Err: openErr}
		}
		defer func() {
			if closeErr := f.Close(); closeErr != nil {
				err = errors.Join(err, closeErr)
			}
		}()
		logWriter = f
	}

	// Determine display name for logging
	displayName := providerName
	if displayName == "" {
		displayName = fmt.Sprintf("aws-%s", region)
	}

	_, _ = fmt.Fprintf(logWriter, "[%s] Background refresh started for '%s'\n", time.Now().Format("2006-01-02 15:04:05"), displayName)
	_, _ = fmt.Fprintf(logWriter, "  Region: %s\n", region)
	_, _ = fmt.Fprintf(logWriter, "  Profile: %s\n", profile)
	_, _ = fmt.Fprintf(logWriter, "  Refresh interval: %d seconds\n", autoRefresh)
	_, _ = fmt.Fprintf(logWriter, "  DPoP key: %s\n", cmp.Or(session.DPoPKeyKind, string(aws.KeyKindSoftware)))
	if execCmd != "" {
		_, _ = fmt.Fprintf(logWriter, "  Exec command: %s\n", execCmd)
	}
	_, _ = fmt.Fprintf(logWriter, "\n")

	return runAWSAutoRefreshSaving(client, session.RefreshToken, region, profile, credentialsFile, output, execCmd, sessionStore, providerName, time.Duration(autoRefresh)*time.Second, logWriter, refreshLoopStop, awsRefreshTokenSaver(store, session.RefreshToken))
}

// isAWSProcessRunning checks if an AWS background process is running.
func isAWSProcessRunning(pidFile string) (int, bool) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, false
	}

	process, err := os.FindProcess(pid)
	if err != nil {
		return pid, false
	}

	err = process.Signal(syscall.Signal(0))
	return pid, err == nil
}

func init() {
	// Add aws subcommand to oidc
	OIDCCmd.AddCommand(oidcAWSCmd)

	// AWS OIDC flags
	oidcAWSCmd.Flags().StringP("region", "r", "", "AWS region (required)")
	oidcAWSCmd.Flags().String("profile", "default", "AWS profile name to write credentials to")
	oidcAWSCmd.Flags().Bool("cross-device", false, "Enable cross-device authentication flow")
	oidcAWSCmd.Flags().Bool("no-browser", false, "Don't open browser, print URL instead")
	oidcAWSCmd.Flags().StringP("output", "o", "aws-credentials", "Output mode: aws-credentials, json, exec, none")
	oidcAWSCmd.Flags().String("credentials-file", "~/.aws/credentials", "Path to AWS credentials file")
	oidcAWSCmd.Flags().String("exec", "", "Execute script after login (for --output exec)")
	oidcAWSCmd.Flags().Int("auto-refresh", 0, "Auto-refresh interval in seconds (0 to disable)")
	oidcAWSCmd.Flags().String("session-store", "~/.xkey/aws-session", "Directory of an unencrypted AWS session store (bypasses the barrier when set)")
	registerAWSDPoPKeyFlag(oidcAWSCmd.Flags())
	oidcAWSCmd.Flags().Bool("background", false, "Run auto-refresh in background (requires --auto-refresh)")
	oidcAWSCmd.Flags().String("log-file", "", "Log file for background refresh (default: ~/.xkey/logs/aws-{region}.log)")

	// Hidden flags for background worker mode (used internally)
	oidcAWSCmd.Flags().Bool("background-worker", false, "Internal: run as background worker")
	oidcAWSCmd.Flags().String("provider-name", "", "Internal: provider name for PID file")
	_ = oidcAWSCmd.Flags().MarkHidden("background-worker")
	_ = oidcAWSCmd.Flags().MarkHidden("provider-name")

	registerOIDCCallbackFlags(oidcAWSCmd.Flags())

	// Barrier-aware session store (go-xkms#1325): --barrier-password-stdin
	// and --barrier-password-file, shared with `xkey oath`, `xkey oidc`, and
	// every other command that may open a barrier-backed store.
	addBarrierPasswordFlags(oidcAWSCmd)

	// Mark region as required
	_ = oidcAWSCmd.MarkFlagRequired("region")
}
