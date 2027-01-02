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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/tpmpolicyfake"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// serverTPMPolicies points the tpm policy commands at a fake xkmsd for the
// test and returns it. PCR 7 reads 0xaa.
func serverTPMPolicies(t *testing.T) *tpmpolicyfake.Fake {
	t.Helper()
	fake := &tpmpolicyfake.Fake{}
	fake.SetPCR(7, []byte{0xaa})
	previous := tpmPolicySessionFactory
	tpmPolicySessionFactory = func(*cobra.Command) (*tpmPolicySession, error) {
		svc := services.NewTPMPolicyService()
		svc.SetClient(fake)
		return &tpmPolicySession{svc: svc}, nil
	}
	t.Cleanup(func() { tpmPolicySessionFactory = previous })
	return fake
}

// runTPMPolicyCommand runs a tpm policy command and returns its output.
func runTPMPolicyCommand(t *testing.T, run func(*cobra.Command, []string) error, args ...string) (string, error) {
	t.Helper()
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetContext(context.Background())
	err := run(cmd, args)
	return out.String(), err
}

// withTPMPolicyFlags sets the create/auto-unseal flags for a test, with no
// --branch and no --description.
func withTPMPolicyFlags(t *testing.T, pcrs, bank string, autoUnseal, off bool) {
	t.Helper()
	withTPMPolicyBranches(t, nil, "")
	prevPCRs, prevBank, prevAuto, prevOff := tpmPolicyPCRs, tpmPolicyBank, tpmPolicyAutoUnseal, tpmPolicyOff
	tpmPolicyPCRs, tpmPolicyBank, tpmPolicyAutoUnseal, tpmPolicyOff = pcrs, bank, autoUnseal, off
	t.Cleanup(func() {
		tpmPolicyPCRs, tpmPolicyBank, tpmPolicyAutoUnseal, tpmPolicyOff = prevPCRs, prevBank, prevAuto, prevOff
	})
}

// withTPMPolicyBranches sets the --branch and --description flags for a
// test.
func withTPMPolicyBranches(t *testing.T, specs []string, description string) {
	t.Helper()
	prevSpecs, prevDescription := tpmPolicyBranchSpecs, tpmPolicyDescription
	tpmPolicyBranchSpecs, tpmPolicyDescription = specs, description
	t.Cleanup(func() { tpmPolicyBranchSpecs, tpmPolicyDescription = prevSpecs, prevDescription })
}

func TestTPMPolicyCreate_ServerModeCapturesAndRenders(t *testing.T) {
	serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", false, false)
	out, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, "Name:         boot")
	assert.Contains(t, out, "Branch:       name=branch-1;pcr=sha256:7 (approved: yes)")
	assert.Contains(t, out, "aa")
}

// create --pcrs says on stderr, not in the output, that a change of the PCR
// values ends the use of what is bound to the policy.
func TestTPMPolicyCreate_PCRsWarnThatObjectsAreLostWithTheValues(t *testing.T) {
	create := func(t *testing.T, stderr io.Writer) (string, error) {
		serverTPMPolicies(t)
		cmd := &cobra.Command{}
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(stderr)
		cmd.SetContext(t.Context())
		err := runTPMPolicyCreate(cmd, []string{"boot"})
		return out.String(), err
	}

	withTPMPolicyFlags(t, "0,7", "sha256", false, false)
	var stderr bytes.Buffer
	out, err := create(t, &stderr)
	require.NoError(t, err)
	assert.Contains(t, stderr.String(), `Warning: a key or sealed object bound to TPM policy "boot" cannot be used after`)
	assert.Contains(t, stderr.String(), "created or sealed again")
	assert.NotContains(t, out, "Warning")

	_, err = create(t, failingWriter{})
	require.NoError(t, err, "the policy was created")

	withTPMPolicyFlags(t, "", "", false, false)
	withTPMPolicyBranches(t, []string{"auth_value"}, "")
	stderr.Reset()
	_, err = create(t, &stderr)
	require.NoError(t, err)
	assert.Empty(t, stderr.String())
}

func TestTPMPolicyCreate_CompositeBranchesAndDescription(t *testing.T) {
	fake := serverTPMPolicies(t)
	withTPMPolicyFlags(t, "", "", false, false)
	withTPMPolicyBranches(t, []string{"pcr=sha256:7;locality=0", "auth_value"}, "firmware or PIN")
	out, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot-or-pin")
	require.NoError(t, err)
	assert.Contains(t, out, "Description:  firmware or PIN")
	assert.Contains(t, out, "Branch:       name=branch-1;pcr=sha256:7;locality=0")
	assert.Contains(t, out, "Branch:       name=branch-2;auth_value")

	out, err = runTPMPolicyCommand(t, runTPMPolicyDescribe, "boot-or-pin", "changed")
	require.NoError(t, err)
	assert.Contains(t, out, "Description:  changed")
	p, err := fake.TPMPolicyGet(context.Background(), &xkms.TPMPolicyRequest{Name: "boot-or-pin"})
	require.NoError(t, err)
	assert.Equal(t, "changed", p.Description)

	_, err = runTPMPolicyCommand(t, runTPMPolicyDescribe, "missing", "x")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
}

func TestTPMPolicyCreate_RequiresValidPCRs(t *testing.T) {
	serverTPMPolicies(t)
	withTPMPolicyFlags(t, "", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNoSelection, "--bank alone selects nothing")

	withTPMPolicyFlags(t, "7", "", false, false)
	withTPMPolicyBranches(t, []string{"auth_value"}, "")
	_, err = runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyPCRsAndBranches)

	withTPMPolicyFlags(t, "", "", false, false)
	withTPMPolicyBranches(t, []string{"time=5"}, "")
	_, err = runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyConditionUnknown)

	withTPMPolicyFlags(t, "7-x", "sha256", false, false)
	_, err = runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	assert.ErrorIs(t, err, ErrInvalidPCRIndices)
}

func TestTPMPolicyCreate_AutoUnsealOnServerSetsTheMark(t *testing.T) {
	serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", true, false)
	withTPMOutputFormat(t, "json")
	out, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	var p services.TPMPolicyInfo
	require.NoError(t, json.Unmarshal([]byte(out), &p))
	assert.True(t, p.AutoUnseal)
}

func TestTPMPolicyList_ShowsPlatformAndObjectCounts(t *testing.T) {
	fake := serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	fake.Assign("", "key", "k1", "boot")

	out, err := runTPMPolicyCommand(t, runTPMPolicyList)
	require.NoError(t, err)
	assert.Contains(t, out, "Source: xkmsd")
	assert.Contains(t, out, "platform PCR or password")
	assert.Regexp(t, `boot\s+name=branch-1;pcr=sha256:7\s+yes\s+no\s+1`, out)

	withTPMOutputFormat(t, "json")
	out, err = runTPMPolicyCommand(t, runTPMPolicyList)
	require.NoError(t, err)
	var policies []services.TPMPolicyInfo
	require.NoError(t, json.Unmarshal([]byte(out), &policies))
	require.Len(t, policies, 2)
	assert.True(t, policies[0].Builtin)
}

func TestTPMPolicyGetUpdateRevoke(t *testing.T) {
	fake := serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)

	out, err := runTPMPolicyCommand(t, runTPMPolicyGet, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, "Approved:     yes")

	// A pcr policy is re-approved only from a signed CoRIM: update by name
	// alone is refused, and the refusal says so.
	fake.SetPCR(7, []byte{0xbb})
	_, err = runTPMPolicyCommand(t, runTPMPolicyUpdate, "boot")
	assert.ErrorIs(t, err, services.ErrTPMPolicyCoRIMRequired)
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyBranchUpdate)
	assert.Contains(t, err.Error(), "signed CoRIM")

	out, err = runTPMPolicyCommand(t, runTPMPolicyRevoke, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, "Approved:     no")

	_, err = runTPMPolicyCommand(t, runTPMPolicyGet, "missing")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
}

// runTPMPolicyBranchUpdate runs update with --reference-values corim and,
// unless branch is "", --branch branch.
func runTPMPolicyBranchUpdate(t *testing.T, branch, corim string) (string, error) {
	t.Helper()
	prevBranch, prevCorim := tpmPolicyUpdateBranch, tpmPolicyReferenceValues
	t.Cleanup(func() { tpmPolicyUpdateBranch, tpmPolicyReferenceValues = prevBranch, prevCorim })
	cmd := &cobra.Command{}
	cmd.Flags().StringVar(&tpmPolicyUpdateBranch, "branch", "", "")
	if branch != "" {
		require.NoError(t, cmd.Flags().Set("branch", branch))
	}
	tpmPolicyReferenceValues = corim
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetContext(context.Background())
	err := runTPMPolicyUpdate(cmd, []string{"boot"})
	return out.String(), err
}

// TestTPMPolicyUpdate_FromReferenceValues proves --branch and
// --reference-values update that branch from the file's bytes, and that the
// flags come together and the file must be readable.
func TestTPMPolicyUpdate_FromReferenceValues(t *testing.T) {
	serverTPMPolicies(t)
	withTPMPolicyFlags(t, "", "", false, false)
	withTPMPolicyBranches(t, []string{"name=current;pcr=7", "name=next;pcr=7"}, "")
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)

	corim := []byte{0xd2, 0x84}
	path := filepath.Join(t.TempDir(), "boot.corim")
	require.NoError(t, os.WriteFile(path, corim, 0o600))
	out, err := runTPMPolicyBranchUpdate(t, "next", path)
	require.NoError(t, err)
	digest := sha256.Sum256(corim)
	assert.Contains(t, out, "Branch:       name=next;pcr=sha256:7")
	assert.Contains(t, out, fmt.Sprintf("(no id), sha256 %x", digest))

	out, err = runTPMPolicyCommand(t, runTPMPolicyVerify, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, fmt.Sprintf("  Reference: (no id), sha256 %x", digest), "verify prints the branch reference")

	_, err = runTPMPolicyBranchUpdate(t, "", path)
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyBranchUpdate, "reference values without a branch")
	_, err = runTPMPolicyBranchUpdate(t, "branch-1", path)
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNoSuchBranch, "a named branch keeps its name")
	_, err = runTPMPolicyBranchUpdate(t, "next", filepath.Join(t.TempDir(), "missing.corim"))
	assert.ErrorIs(t, err, ErrTPMPolicyReferenceValuesRead)
}

func TestTPMPolicyVerify_FailsWhenThePlatformChanged(t *testing.T) {
	fake := serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)

	out, err := runTPMPolicyCommand(t, runTPMPolicyVerify, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, "PCRs match")

	fake.SetPCR(7, []byte{0xcc})
	out, err = runTPMPolicyCommand(t, runTPMPolicyVerify, "boot")
	assert.ErrorIs(t, err, ErrTPMPolicyNotSatisfied)
	assert.Contains(t, out, "PCRs changed: 7")
}

func TestTPMPolicyDelete_RefusedWhileObjectsAreBound(t *testing.T) {
	fake := serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	fake.Assign("", "key", "k1", "boot")
	fake.Assign("", "key", "k2", "boot")

	_, err = runTPMPolicyCommand(t, runTPMPolicyDelete, "boot")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key/k1, key/k2")

	out, err := runTPMPolicyCommand(t, runTPMPolicyObjects, "boot")
	require.NoError(t, err)
	assert.Equal(t, "key/k1\nkey/k2\n", out)

	serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", false, false)
	_, err = runTPMPolicyCommand(t, runTPMPolicyCreate, "unused")
	require.NoError(t, err)
	out, err = runTPMPolicyCommand(t, runTPMPolicyObjects, "unused")
	require.NoError(t, err)
	assert.Contains(t, out, "No objects are bound")
	out, err = runTPMPolicyCommand(t, runTPMPolicyDelete, "unused")
	require.NoError(t, err)
	assert.Contains(t, out, `Deleted TPM policy "unused"`)
}

func TestTPMPolicyKey(t *testing.T) {
	fake := serverTPMPolicies(t)
	fake.Assign("", "key", "k1", "")
	out, err := runTPMPolicyCommand(t, runTPMPolicyKey, "k1")
	require.NoError(t, err)
	assert.Contains(t, out, "Policy:     platform")

	_, err = runTPMPolicyCommand(t, runTPMPolicyKey, "k9")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotAssigned)
}

func TestTPMPolicyAutoUnseal_ServerMarksAndClears(t *testing.T) {
	serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)

	out, err := runTPMPolicyCommand(t, runTPMPolicyAutoUnseal, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, `"boot" is the auto-unseal policy`)

	withTPMPolicyFlags(t, "", "", false, true)
	out, err = runTPMPolicyCommand(t, runTPMPolicyAutoUnseal)
	require.NoError(t, err)
	assert.Contains(t, out, `"boot" is no longer the auto-unseal policy`)

	out, err = runTPMPolicyCommand(t, runTPMPolicyAutoUnseal)
	require.NoError(t, err)
	assert.Contains(t, out, "No TPM policy is the auto-unseal policy")
}

func TestTPMPolicyAutoUnseal_NeedsNameOrOff(t *testing.T) {
	serverTPMPolicies(t)
	withTPMPolicyFlags(t, "", "", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyAutoUnseal)
	assert.ErrorIs(t, err, ErrTPMPolicyAutoUnsealName)

	withTPMPolicyFlags(t, "", "", false, true)
	_, err = runTPMPolicyCommand(t, runTPMPolicyAutoUnseal, "boot")
	assert.ErrorIs(t, err, ErrTPMPolicyAutoUnsealName)
}

func TestTPMAuthorityRotate(t *testing.T) {
	serverTPMPolicies(t)
	out, err := runTPMPolicyCommand(t, runTPMAuthorityRotate)
	require.NoError(t, err)
	assert.Contains(t, out, "Generation: 2")
}

func TestTPMPolicyCommands_SessionErrorsPropagate(t *testing.T) {
	errOpen := errors.New("no tpm here")
	previous := tpmPolicySessionFactory
	tpmPolicySessionFactory = func(*cobra.Command) (*tpmPolicySession, error) { return nil, errOpen }
	t.Cleanup(func() { tpmPolicySessionFactory = previous })

	_, err := runTPMPolicyCommand(t, runTPMPolicyList)
	assert.ErrorIs(t, err, errOpen)
	_, err = runTPMPolicyCommand(t, runTPMAuthorityRotate)
	assert.ErrorIs(t, err, errOpen)
}

func TestTPMPolicyCommands_UnknownPolicyIsNotFound(t *testing.T) {
	serverTPMPolicies(t)
	withTPMPolicyFlags(t, "", "sha256", false, false)

	for name, run := range map[string]func(*cobra.Command, []string) error{
		"verify":      runTPMPolicyVerify,
		"objects":     runTPMPolicyObjects,
		"auto-unseal": runTPMPolicyAutoUnseal,
	} {
		t.Run(name, func(t *testing.T) {
			out, err := runTPMPolicyCommand(t, run, "missing")
			assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
			assert.Empty(t, out)
		})
	}
}

func TestTPMPolicyCreate_RefusesAnExistingName(t *testing.T) {
	fake := serverTPMPolicies(t)
	withTPMPolicyFlags(t, "7", "sha256", false, false)
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)

	fake.SetPCR(7, []byte{0xcc})
	out, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyExists)
	assert.Empty(t, out)

	out, err = runTPMPolicyCommand(t, runTPMPolicyVerify, "boot")
	assert.ErrorIs(t, err, ErrTPMPolicyNotSatisfied, "the refused create left the original PCR capture in place")
	assert.Contains(t, out, "PCRs changed: 7")
}

// localTPMPolicies points the tpm policy commands at a session that says it is
// local but keeps its policies in the returned fake, and replaces the sealing
// of the barrier password with seal: neither touches a TPM.
func localTPMPolicies(t *testing.T, seal func(name, password string) error) *tpmpolicyfake.Fake {
	t.Helper()
	fake := serverTPMPolicies(t)
	tpmPolicySessionFactory = func(*cobra.Command) (*tpmPolicySession, error) {
		svc := services.NewTPMPolicyService()
		svc.SetClient(fake)
		return &tpmPolicySession{svc: svc, local: &localtpm.Policies{}}, nil
	}
	previous := enableLocalAutoUnseal
	enableLocalAutoUnseal = func(_ *localtpm.Policies, name, password string) error {
		return seal(name, password)
	}
	t.Cleanup(func() { enableLocalAutoUnseal = previous })
	return fake
}

// TestEnableLocalAutoUnseal_PasswordError requires a password that cannot be
// read to leave no policy behind, so that the same command can run again.
func TestEnableLocalAutoUnseal_PasswordError(t *testing.T) {
	var sealed []string
	fake := localTPMPolicies(t, func(name, password string) error {
		sealed = append(sealed, name+":"+password)
		return nil
	})
	withTPMPolicyFlags(t, "7", "sha256", true, false)

	pipeBarrier(t, "")
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.ErrorIs(t, err, ErrBarrierPasswordEmpty)
	_, err = fake.TPMPolicyGet(t.Context(), &transport.TPMPolicyRequest{Name: "boot"})
	require.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
	assert.Empty(t, sealed)

	pipeBarrier(t, "barrier password")
	out, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)
	assert.Contains(t, out, "Auto-unseal:  yes")
	assert.Equal(t, []string{"boot:barrier password"}, sealed)
}

// TestEnableLocalAutoUnseal_SealErrorNamesThePolicy requires the error to name
// the policy that stays when the password cannot be sealed under it.
func TestEnableLocalAutoUnseal_SealErrorNamesThePolicy(t *testing.T) {
	sealErr := errors.New("seal failed")
	fake := localTPMPolicies(t, func(string, string) error { return sealErr })
	withTPMPolicyFlags(t, "7", "sha256", true, false)

	pipeBarrier(t, "barrier password")
	_, err := runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.ErrorIs(t, err, sealErr)
	assert.ErrorContains(t, err, `policy "boot" was created`)
	_, err = fake.TPMPolicyGet(t.Context(), &transport.TPMPolicyRequest{Name: "boot"})
	require.NoError(t, err)

	// The auto-unseal command reports the same failure as it is.
	pipeBarrier(t, "barrier password")
	_, err = runTPMPolicyCommand(t, runTPMPolicyAutoUnseal, "boot")
	require.ErrorIs(t, err, sealErr)
}

func TestOpenLocalTPMPolicies_FailsWithoutATPM(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := openLocalTPMPolicies(logger, t.TempDir(), filepath.Join(t.TempDir(), "no-such-tpm"))
	assert.ErrorIs(t, err, ErrLocalTPMPoliciesOpenFailed)
}

// writeReferenceSigner writes key's public key as the trusted reference
// signer file in dataDir.
func writeReferenceSigner(t *testing.T, dataDir string, key *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	data := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, localtpm.ReferenceSignerFile), data, 0o600))
}

// TestLocalTPMPolicyParams_CarriesTheTrustedReferenceSigner proves the local
// policy service the CLI opens trusts the signer named in the data
// directory, so a signed branch update can verify in xKey local mode.
func TestLocalTPMPolicyParams_CarriesTheTrustedReferenceSigner(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	dir := t.TempDir()

	params, err := localTPMPolicyParams(logger, dir, "/dev/tpm-test")
	require.NoError(t, err)
	assert.Nil(t, params.ReferenceSigner, "no signer file configures no signer")

	writeReferenceSigner(t, dir, key)
	params, err = localTPMPolicyParams(logger, dir, "/dev/tpm-test")
	require.NoError(t, err)
	require.NotNil(t, params.ReferenceSigner)
	assert.True(t, key.PublicKey.Equal(params.ReferenceSigner.PublicKey))
	assert.Equal(t, dir, params.DataDir)
	assert.Equal(t, "/dev/tpm-test", params.Device)
	assert.False(t, params.UseSimulator)
}

// TestOpenLocalTPMPolicies_RefusesAnInvalidReferenceSigner proves a signer
// file that names no key, or is no regular file, fails the open rather than
// silently trusting none.
func TestOpenLocalTPMPolicies_RefusesAnInvalidReferenceSigner(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	noTPM := filepath.Join(t.TempDir(), "no-such-tpm")

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, localtpm.ReferenceSignerFile), []byte("not a key"), 0o600))
	_, err := openLocalTPMPolicies(logger, dir, noTPM)
	assert.ErrorIs(t, err, ErrLocalTPMPoliciesOpenFailed)
	assert.ErrorIs(t, err, localtpm.ErrReferenceSignerInvalid)

	dir = t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, localtpm.ReferenceSignerFile), 0o700))
	_, err = openLocalTPMPolicies(logger, dir, noTPM)
	assert.ErrorIs(t, err, ErrLocalTPMPoliciesOpenFailed)
	assert.ErrorIs(t, err, localtpm.ErrReferenceSignerUnsafe)
}

func TestTryBarrierPolicyAutoUnseal_FailsWithoutATPM(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	barrierSvc := services.NewBarrierService(t.TempDir(), logger)
	unsealed, closer, err := tryBarrierPolicyAutoUnseal(context.Background(), logger, barrierSvc, t.TempDir(),
		xkms.StrategyPassphrase, filepath.Join(t.TempDir(), "no-such-tpm"))
	assert.False(t, unsealed)
	assert.Nil(t, closer)
	assert.ErrorIs(t, err, ErrLocalTPMPoliciesOpenFailed)
}

func TestOpenEngineStore(t *testing.T) {
	store, err := openEngineStore(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, store.Put(context.Background(), "k", []byte("v")))
	require.NoError(t, store.Close())

	_, err = openEngineStore("")
	assert.Error(t, err, "a store needs a directory")
}

func TestTPMPolicySession_CloseWithoutCloser(t *testing.T) {
	assert.NoError(t, (&tpmPolicySession{}).Close())
}

func TestOpenTPMPolicySession_ServerModeCallsTheServer(t *testing.T) {
	isolateXKMSdEndpoint(t)
	address, _ := startTestXKMSd(t)
	xkmsdURL = address

	// The harness server has no TPM policy service, so it answers "not
	// configured" -- which proves the command reached it over the transport.
	_, err := runTPMPolicyCommand(t, runTPMPolicyList)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not configured")
}

func TestOpenTPMPolicySession_UnreachableServer(t *testing.T) {
	isolateXKMSdEndpoint(t)
	address, cleanup := startTestXKMSd(t)
	xkmsdURL = address
	cleanup()

	_, err := runTPMPolicyCommand(t, runTPMPolicyList)
	assert.ErrorIs(t, err, ErrTPMPolicyServerConnect)
}

func TestOpenTPMPolicySession_LocalModeWithoutATPM(t *testing.T) {
	isolateXKMSdEndpoint(t)
	t.Setenv("XKEY_DATA_DIR", t.TempDir())
	previous := tpmCfg.device
	tpmCfg.device = filepath.Join(t.TempDir(), "no-such-tpm")
	t.Cleanup(func() { tpmCfg.device = previous })

	_, err := runTPMPolicyCommand(t, runTPMPolicyList)
	assert.ErrorIs(t, err, ErrLocalTPMPoliciesOpenFailed)
}
