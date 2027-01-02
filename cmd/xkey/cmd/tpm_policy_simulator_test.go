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

//go:build tpm_simulator

// These tests run the tpm policy commands in local mode against the
// in-process TPM 2.0 simulator. The simulator is in memory; the data
// directory is a test temporary directory.
package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/evidence"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// localSimTPMPolicies points the tpm policy commands at the local TPM
// policy service over a provisioned simulator, with its data directory in
// dataDir, and returns the service. The simulator stays open for the test.
func localSimTPMPolicies(t *testing.T, dataDir string) (*localtpm.Host, *slog.Logger) {
	t.Helper()
	useTPMSimulator(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	opened, err := openTPMWithKeyStore(logger, dataDir, "")
	require.NoError(t, err)
	require.NoError(t, opened.TPM().Provision(nil))
	cfg := xkms.DefaultTPMConfig
	require.NoError(t, xkmstest.EnrollPlatformSRK(opened.TPM(), &cfg))

	// The signer comes from the data directory the way the CLI loads it.
	params, err := localTPMPolicyParams(logger, dataDir, "")
	require.NoError(t, err)
	local, err := localtpm.Open(localtpm.Params{
		TPM:             opened.TPM(),
		Keys:            opened.Keys(),
		DataDir:         dataDir,
		OpenStore:       openEngineStore,
		Logger:          logger,
		ReferenceSigner: params.ReferenceSigner,
	})
	require.NoError(t, err)
	session := &localtpm.Host{Policies: local, Device: opened}
	t.Cleanup(func() { assert.NoError(t, session.Close()) })

	previous := tpmPolicySessionFactory
	tpmPolicySessionFactory = func(*cobra.Command) (*tpmPolicySession, error) {
		svc := services.NewTPMPolicyService()
		svc.SetLocal(local)
		// The session is closed by the test cleanup, not by each command.
		return &tpmPolicySession{svc: svc, local: local}, nil
	}
	t.Cleanup(func() { tpmPolicySessionFactory = previous })
	return session, logger
}

func TestTPMPolicyCommands_LocalModeLifecycle(t *testing.T) {
	localSimTPMPolicies(t, t.TempDir())
	withTPMPolicyFlags(t, "23", "sha256", false, false)

	out, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, "Branch:       name=branch-1;pcr=sha256:23 (approved: yes)")

	out, err = runTPMPolicyCommand(t, runTPMPolicyList)
	require.NoError(t, err)
	assert.Contains(t, out, "Source: local TPM (system scope)")
	assert.Contains(t, out, "boot")

	_, err = runTPMPolicyCommand(t, runTPMPolicyVerify, "boot")
	require.NoError(t, err)

	out, err = runTPMPolicyCommand(t, runTPMAuthorityRotate)
	require.NoError(t, err)
	assert.Contains(t, out, "Generation: 2")

	_, err = runTPMPolicyCommand(t, runTPMPolicyDelete, "boot")
	require.NoError(t, err)
}

// newReferenceKey returns a new key that signs reference values.
func newReferenceKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// writeBootCoRIM writes a CoRIM signed by signer that predicts a new value of
// PCR 23, and returns its path.
func writeBootCoRIM(t *testing.T, signer *ecdsa.PrivateKey) string {
	t.Helper()
	next := sha256.Sum256([]byte("bootloader-v2"))
	corim, err := appraisaltest.SignCoRIM(map[uint32][]byte{23: next[:]}, signer, nil)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "boot.corim")
	require.NoError(t, os.WriteFile(path, corim, 0o600))
	return path
}

// TestTPMPolicyCommands_LocalSignedBranchUpdate proves xKey local mode
// approves an expected platform change: with the trusted reference signer
// in the data directory, update --branch --reference-values applies a CoRIM
// that signer signed, and one signed by another key is refused.
func TestTPMPolicyCommands_LocalSignedBranchUpdate(t *testing.T) {
	dataDir := t.TempDir()
	key := newReferenceKey(t)
	writeReferenceSigner(t, dataDir, key)
	session, _ := localSimTPMPolicies(t, dataDir)
	withTPMPolicyFlags(t, "23", "sha256", false, false)

	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)

	_, err = runTPMPolicyBranchUpdate(t, "branch-1", writeBootCoRIM(t, newReferenceKey(t)))
	require.ErrorIs(t, err, evidence.ErrCoRIMSignature, "a CoRIM from an untrusted signer must be refused")

	out, err := runTPMPolicyBranchUpdate(t, "branch-1", writeBootCoRIM(t, key))
	require.NoError(t, err)
	assert.Contains(t, out, "approved: yes")

	next := sha256.Sum256([]byte("bootloader-v2"))
	updated := localPolicy(t, session, "boot")
	require.Len(t, updated.Branches, 1)
	require.Len(t, updated.Branches[0].Conditions, 1)
	assert.Equal(t, hex.EncodeToString(next[:]), updated.Branches[0].Conditions[0].PCRValues[23], "the branch holds the value of the CoRIM")
}

// localPolicy returns the whole policy named name as the local TPM policy
// service holds it.
func localPolicy(t *testing.T, session *localtpm.Host, name string) *transport.TPMPolicy {
	t.Helper()
	p, err := session.Policies.TPMPolicyGet(t.Context(), &transport.TPMPolicyRequest{Name: name})
	require.NoError(t, err)
	return p
}

// TestTPMPolicyUpdate_NoSignerFileChangesNothing proves a signed update is
// refused with a typed error when the data directory names no reference
// signer, and that the policy stays as it was.
func TestTPMPolicyUpdate_NoSignerFileChangesNothing(t *testing.T) {
	session, _ := localSimTPMPolicies(t, t.TempDir())
	withTPMPolicyFlags(t, "23", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	before := localPolicy(t, session, "boot")

	_, err = runTPMPolicyBranchUpdate(t, "branch-1", writeBootCoRIM(t, newReferenceKey(t)))
	require.ErrorIs(t, err, xkms.ErrTPMPolicyNoReferenceSigner)

	assert.Equal(t, before, localPolicy(t, session, "boot"))
}

// TestTPMPolicyUpdate_OtherSignerChangesNothing proves a CoRIM signed by a
// key other than the trusted reference signer leaves the policy as it was.
func TestTPMPolicyUpdate_OtherSignerChangesNothing(t *testing.T) {
	dataDir := t.TempDir()
	writeReferenceSigner(t, dataDir, newReferenceKey(t))
	session, _ := localSimTPMPolicies(t, dataDir)
	withTPMPolicyFlags(t, "23", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	before := localPolicy(t, session, "boot")

	_, err = runTPMPolicyBranchUpdate(t, "branch-1", writeBootCoRIM(t, newReferenceKey(t)))
	require.ErrorIs(t, err, evidence.ErrCoRIMSignature)

	assert.Equal(t, before, localPolicy(t, session, "boot"))
}

func TestTPMPolicyAutoUnseal_LocalSealsTheBarrierCredential(t *testing.T) {
	// The barrier is initialized first: its go-qrdb file engine claims the
	// data directory before the TPM key store writes beneath it.
	dataDir := t.TempDir()
	barrier := services.NewBarrierService(dataDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	barrier.SetDataDir(dataDir)
	require.NoError(t, barrier.Initialize("barrier password", string(xkms.StrategyPassphrase)))
	require.NoError(t, barrier.Seal())

	session, logger := localSimTPMPolicies(t, dataDir)
	withTPMPolicyFlags(t, "23", "sha256", true, false)

	// create --auto-unseal reads the barrier password and seals it under the
	// new policy.
	pipeBarrier(t, "barrier password")
	out, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, "Auto-unseal:  yes")

	// The TPM releases it to the barrier sealed with that password.
	auto := services.NewBarrierAutoUnsealService(services.WithBarrierAutoUnsealLocal(session.Policies),
		services.WithBarrierAutoUnsealBarrier(barrier), services.WithBarrierAutoUnsealLogger(logger))
	ok, err := auto.TryAutoUnseal(context.Background(), string(xkms.StrategyPassphrase))
	require.NoError(t, err)
	assert.True(t, ok)

	// --off clears the mark and the credential.
	withTPMPolicyFlags(t, "", "", false, true)
	out, err = runTPMPolicyCommand(t, runTPMPolicyAutoUnseal)
	require.NoError(t, err)
	assert.Contains(t, out, "Barrier auto-unseal disabled")
	status, err := auto.GetAutoUnsealStatus()
	require.NoError(t, err)
	assert.False(t, status.PolicyConfigured)

	// Enabling again needs the password; an empty one is refused.
	withTPMPolicyFlags(t, "", "", false, false)
	pipeBarrier(t, "")
	_, err = runTPMPolicyCommand(t, runTPMPolicyAutoUnseal, "boot")
	assert.ErrorIs(t, err, ErrBarrierPasswordEmpty)
	pipeBarrier(t, "barrier password")
	out, err = runTPMPolicyCommand(t, runTPMPolicyAutoUnseal, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, `enabled under TPM policy "boot"`)
}

func TestTryBarrierPolicyAutoUnseal_UnprovisionedTPMCannotOpen(t *testing.T) {
	// A fresh simulator has no Platform SRK, so the local service cannot be
	// built over it and the caller is told why.
	useTPMSimulator(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	barrierSvc := services.NewBarrierService(t.TempDir(), logger)
	unsealed, closer, err := tryBarrierPolicyAutoUnseal(context.Background(), logger, barrierSvc, t.TempDir(),
		xkms.StrategyTPM2, "")
	assert.False(t, unsealed)
	assert.Nil(t, closer)
	assert.ErrorIs(t, err, ErrLocalTPMPoliciesOpenFailed)
}
