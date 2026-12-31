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
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/oidc/handlers"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// awsFlagCmd returns an `xkey oidc aws` command with its real flags, set to
// log in against h and write to credentialsFile, and with flags set on top.
func awsFlagCmd(t *testing.T, h *awsLoginHarness, credentialsFile string, flags map[string]string) *cobra.Command {
	t.Helper()
	cmd, _ := newDetachedOIDCCmd(t, oidcAWSCmd)
	for name, value := range map[string]string{
		"region":           "us-east-1",
		"credentials-file": credentialsFile,
		"callback-port":    strconv.Itoa(h.callback.Port),
	} {
		require.NoError(t, cmd.Flags().Set(name, value))
	}
	for name, value := range flags {
		require.NoError(t, cmd.Flags().Set(name, value))
	}
	return cmd
}

// TestRunOIDCAWS_BackgroundRefusesEmptySessionStore covers a background
// refresh asked for together with an empty --session-store while the default
// store holds an older session: nothing may start or be written.
func TestRunOIDCAWS_BackgroundRefusesEmptySessionStore(t *testing.T) {
	isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	launched := withLaunchBrowser(t, nil)
	workerArgs := withStandInWorker(t)
	h := newAWSLoginHarness(t, awsTokenHandler("EXAMPLEACCESSKEY", "refresh-new"))
	dir := t.TempDir()
	credentialsFile := filepath.Join(dir, "credentials")

	cmd := awsFlagCmd(t, h, credentialsFile, map[string]string{
		"session-store": "",
		"background":    "true",
		"auto-refresh":  "60",
		"log-file":      filepath.Join(dir, "logs", "aws.log"),
	})
	require.NoError(t, storeAWSSession(cmd, "", AWSStoredSession{Region: "us-east-1", RefreshToken: "refresh-old"}))

	err := finishAWSLogin(t, h, cmd)

	assert.ErrorIs(t, err, ErrAWSBackgroundNeedsSessionStore)
	assert.Empty(t, launched, "no browser opens")
	assert.NoFileExists(t, credentialsFile, "no credentials are written")
	assert.Empty(t, *workerArgs, "no worker starts")
}

// TestRunOIDCAWS_EmptySessionStoreStoresNothing pins the meaning of an empty
// --session-store when no worker is to start: the login succeeds and stores no
// session.
func TestRunOIDCAWS_EmptySessionStoreStoresNothing(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]string
	}{
		{name: "foreground"},
		{name: "background without auto-refresh", flags: map[string]string{"background": "true"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolatedBackupHome(t)
			t.Chdir(t.TempDir())
			withLaunchBrowser(t, nil)
			workerArgs := withStandInWorker(t)
			h := newAWSLoginHarness(t, awsTokenHandler("EXAMPLEACCESSKEY", "refresh-new"))
			credentialsFile := filepath.Join(t.TempDir(), "credentials")

			cmd := awsFlagCmd(t, h, credentialsFile, tt.flags)
			require.NoError(t, cmd.Flags().Set("session-store", ""))
			require.NoError(t, finishAWSLogin(t, h, cmd))

			assert.FileExists(t, credentialsFile)
			assert.Empty(t, *workerArgs)
			_, err := loadAWSSession(cmd, "")
			assert.Error(t, err, "no session is stored")
		})
	}
}

// TestAWSLogin_UnopenedBarrierFails covers a login whose session belongs in
// an initialized barrier that does not open: the command fails in every mode,
// run directly or through a saved provider, and starts no worker.
func TestAWSLogin_UnopenedBarrierFails(t *testing.T) {
	modes := []struct {
		name  string
		flags map[string]string
	}{
		{name: "foreground"},
		{name: "foreground auto-refresh", flags: map[string]string{"auto-refresh": "60"}},
		{name: "background without auto-refresh", flags: map[string]string{"background": "true"}},
		{name: "background", flags: map[string]string{"background": "true", "auto-refresh": "60"}},
	}
	// No case opens the barrier, so all of them share one.
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	initTestOATHBarrier(t, home, "correct-password")
	passwords := map[string]string{"wrong password": "wrong-password", "missing password": ""}

	for _, mode := range modes {
		for passwordName, password := range passwords {
			for _, viaProvider := range []bool{false, true} {
				name := mode.name + "/" + passwordName + "/direct"
				if viaProvider {
					name = mode.name + "/" + passwordName + "/provider"
				}
				t.Run(name, func(t *testing.T) {
					t.Setenv("XKEY_BARRIER_PASSWORD", password)
					withLaunchBrowser(t, nil)
					workerArgs := withStandInWorker(t)
					withRefreshLoopStopped(t)
					h := newAWSLoginHarness(t, awsTokenHandler("EXAMPLEACCESSKEY", "refresh-new"))

					var err error
					if viaProvider {
						provider := awsDevProvider(t)
						provider.AWSSessionStore = ""
						_, err = awsProviderLogin(t, h, provider, mode.flags)
					} else {
						cmd := awsFlagCmd(t, h, filepath.Join(t.TempDir(), "credentials"), mode.flags)
						err = finishAWSLogin(t, h, cmd)
					}

					assert.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
					assert.ErrorIs(t, err, ErrAWSSessionStoreFailed)
					assert.Empty(t, *workerArgs, "no worker starts")
				})
			}
		}
	}
}

// TestRunOIDCAWS_OtherStoreFaultOnlyWarns pins that a foreground login whose
// session store cannot be opened for a reason other than the barrier still
// succeeds.
// blockedAWSSessionStore returns a session store that holds an older session
// and fails every save.
func blockedAWSSessionStore(t *testing.T) string {
	t.Helper()
	sessionStore := filepath.Join(t.TempDir(), "session")
	require.NoError(t, storeAWSSession(&cobra.Command{}, sessionStore, AWSStoredSession{Region: "us-east-1", RefreshToken: "refresh-old"}))
	// A directory in the place of the lock file makes every save fail.
	lockFile := filepath.Join(sessionStore, awsSessionLockName)
	require.NoError(t, os.RemoveAll(lockFile))
	require.NoError(t, os.Mkdir(lockFile, 0o700))
	return sessionStore
}

// TestAWSLogin_RefusedSessionHandsOutNothing covers a login that is refused
// because its session is not stored: the credentials file stays as it was, no
// --exec program runs, no success is printed and no worker starts, run
// directly or through a saved provider.
func TestAWSLogin_RefusedSessionHandsOutNothing(t *testing.T) {
	background := map[string]string{"background": "true", "auto-refresh": "60"}
	tests := []struct {
		name     string
		password string
		blocked  bool // use a store that opens and cannot save, not the barrier
		flags    map[string]string
		wantErr  error
	}{
		{name: "wrong password", password: "wrong-password", wantErr: ErrBarrierStoreOpenFailed},
		{name: "missing password", wantErr: ErrBarrierStoreOpenFailed},
		{name: "wrong password in the background", password: "wrong-password", flags: background, wantErr: ErrBarrierStoreOpenFailed},
		{name: "failed save in the background", blocked: true, flags: background, wantErr: ErrAWSSessionNotStored},
	}
	// No case opens the barrier, so all of them share one.
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	initTestOATHBarrier(t, home, "correct-password")
	const oldCredentials = "[other]\naws_access_key_id = OLDACCESSKEY\n"

	for _, tt := range tests {
		for _, output := range []string{handlers.ModeAWSCredentials, handlers.ModeExec} {
			for _, route := range []string{"direct", "provider"} {
				t.Run(tt.name+"/"+output+"/"+route, func(t *testing.T) {
					t.Setenv("XKEY_BARRIER_PASSWORD", tt.password)
					withLaunchBrowser(t, nil)
					workerArgs := withStandInWorker(t)
					h := newAWSLoginHarness(t, awsTokenHandler("EXAMPLEACCESSKEY", "refresh-new"))
					dir := t.TempDir()
					credentialsFile := filepath.Join(dir, "credentials")
					require.NoError(t, os.WriteFile(credentialsFile, []byte(oldCredentials), 0o600))
					marker := filepath.Join(dir, "exec-ran")
					sessionStore := ""
					if tt.blocked {
						sessionStore = blockedAWSSessionStore(t)
					}
					flags := map[string]string{
						"exec":     "touch '" + marker + "'",
						"log-file": filepath.Join(dir, "logs", "aws.log"),
					}
					for name, value := range tt.flags {
						flags[name] = value
					}

					var printed string
					var err error
					if route == "provider" {
						provider := awsDevProvider(t)
						provider.AWSCredentialsFile = credentialsFile
						provider.AWSOutput = output
						provider.AWSSessionStore = sessionStore
						printed, err = awsProviderLogin(t, h, provider, flags)
					} else {
						flags["output"] = output
						if tt.blocked {
							flags["session-store"] = sessionStore
						}
						cmd := awsFlagCmd(t, h, credentialsFile, flags)
						var out bytes.Buffer
						cmd.SetOut(&out)
						err = finishAWSLogin(t, h, cmd)
						printed = out.String()
					}

					assert.ErrorIs(t, err, tt.wantErr)
					assert.ErrorIs(t, err, ErrAWSSessionStoreFailed)
					credentials, err := os.ReadFile(credentialsFile)
					require.NoError(t, err)
					assert.Equal(t, oldCredentials, string(credentials))
					assert.NoFileExists(t, marker, "the --exec program does not run")
					assert.NotContains(t, printed, "AWS login successful!")
					assert.NotContains(t, printed, "EXAMPLEACCESSKEY")
					assert.Empty(t, *workerArgs, "no worker starts")
				})
			}
		}
	}
}

// TestRunOIDCAWS_NothingToStoreOpensNoStore pins that a login with no session
// to store succeeds although the barrier does not open: it opens no store.
func TestRunOIDCAWS_NothingToStoreOpensNoStore(t *testing.T) {
	tests := []struct {
		name         string
		refreshToken string
		flags        map[string]string
	}{
		{name: "no refresh token"},
		{name: "empty session store", refreshToken: "refresh-new", flags: map[string]string{"session-store": ""}},
	}
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	initTestOATHBarrier(t, home, "correct-password")
	t.Setenv("XKEY_BARRIER_PASSWORD", "wrong-password")

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withLaunchBrowser(t, nil)
			h := newAWSLoginHarness(t, awsTokenHandler("EXAMPLEACCESSKEY", tt.refreshToken))
			credentialsFile := filepath.Join(t.TempDir(), "credentials")
			cmd := awsFlagCmd(t, h, credentialsFile, tt.flags)
			var out bytes.Buffer
			cmd.SetOut(&out)

			require.NoError(t, finishAWSLogin(t, h, cmd))

			credentials, err := os.ReadFile(credentialsFile)
			require.NoError(t, err)
			assert.Contains(t, string(credentials), "EXAMPLEACCESSKEY")
			assert.Contains(t, out.String(), "AWS login successful!")
		})
	}
}

// TestRunOIDCAWS_FailedOutputKeepsSession pins that the session of a login
// stays stored when its credentials cannot be written afterwards.
func TestRunOIDCAWS_FailedOutputKeepsSession(t *testing.T) {
	isolatedBackupHome(t)
	withLaunchBrowser(t, nil)
	h := newAWSLoginHarness(t, awsTokenHandler("EXAMPLEACCESSKEY", "refresh-new"))
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	sessionStore := filepath.Join(dir, "session")
	cmd := awsFlagCmd(t, h, filepath.Join(blocker, "credentials"), map[string]string{"session-store": sessionStore})
	var out bytes.Buffer
	cmd.SetOut(&out)

	require.Error(t, finishAWSLogin(t, h, cmd))

	assert.NotContains(t, out.String(), "AWS login successful!")
	session, err := loadAWSSession(cmd, sessionStore)
	require.NoError(t, err)
	assert.Equal(t, "refresh-new", session.RefreshToken)
}

func TestRunOIDCAWS_OtherStoreFaultOnlyWarns(t *testing.T) {
	isolatedBackupHome(t)
	withLaunchBrowser(t, nil)
	h := newAWSLoginHarness(t, awsTokenHandler("EXAMPLEACCESSKEY", "refresh-new"))
	dir := t.TempDir()
	credentialsFile := filepath.Join(dir, "credentials")
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	store := filepath.Join(blocker, "session")

	cmd := awsFlagCmd(t, h, credentialsFile, map[string]string{"session-store": store})
	_, err := openAWSSessionStore(cmd, store)
	require.ErrorIs(t, err, ErrAWSSessionStoreFailed)

	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	require.NoError(t, err)
	previous := os.Stderr
	os.Stderr = stderr
	err = finishAWSLogin(t, h, cmd)
	os.Stderr = previous
	require.NoError(t, stderr.Close())
	require.NoError(t, err)
	printed, err := os.ReadFile(stderr.Name())
	require.NoError(t, err)
	assert.Contains(t, string(printed), "Warning: failed to store session")
	credentials, err := os.ReadFile(credentialsFile)
	require.NoError(t, err)
	assert.Contains(t, string(credentials), "EXAMPLEACCESSKEY")
}
