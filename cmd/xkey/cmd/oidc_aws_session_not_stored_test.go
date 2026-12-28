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
	"net/url"
	"path/filepath"
	"strconv"
	"testing"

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

// finishAWSLogin runs login and returns its error. It plays the browser when
// the login asks for one, so a login that should have been refused runs on to
// its end instead of waiting for the redirect.
func finishAWSLogin(t *testing.T, h *awsLoginHarness, login func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- login() }()
	select {
	case err := <-done:
		return err
	case authURL := <-h.authURLs:
		h.authURLs <- authURL
		h.redirect(t, url.Values{"code": {"auth-code"}})
		return <-done
	}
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

	err := finishAWSLogin(t, h, func() error { return runOIDCAWS(cmd, nil) })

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
			require.NoError(t, finishAWSLogin(t, h, func() error { return runOIDCAWS(cmd, nil) }))

			assert.FileExists(t, credentialsFile)
			assert.Empty(t, *workerArgs)
			_, err := loadAWSSession(cmd, "")
			assert.Error(t, err, "no session is stored")
		})
	}
}
