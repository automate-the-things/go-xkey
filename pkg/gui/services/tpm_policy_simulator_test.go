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

// These tests run the local TPM policy service -- the in-process service
// xKey runs over its own TPM -- against the in-process TPM 2.0 simulator, so
// every policy is enforced by real TPM policy sessions. The simulator and all
// stores are in memory; nothing touches the host.
package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// simPCR is the PCR the test policies select: an application PCR a
// locality-0 caller may extend, and not the platform PCR (16).
const simPCR = 23

// simQuietLogger discards the TPM's logging.
var simQuietLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// simTPM is a provisioned simulator TPM with its in-memory key store.
type simTPM struct {
	tpm  xkms.TrustedPlatformModule
	keys xkms.TPMKeyBackend
}

// openSimTPM opens and provisions the in-process simulator. It is closed
// when the test ends; the simulator allows one open instance per process.
func openSimTPM(t *testing.T) *simTPM {
	t.Helper()
	factory, err := xkms.NewTPMStorageFactory(simQuietLogger, "")
	require.NoError(t, err)
	cfg := xkms.DefaultTPMConfig
	cfg.UseSimulator = true
	tpm, err := xkms.NewTPM2(&xkms.TPMParams{
		Logger:  simQuietLogger,
		Config:  &cfg,
		Backend: factory.KeyBackend(),
	})
	if err != nil {
		require.ErrorIs(t, err, xkms.ErrTPMNotInitialized, "a fresh simulator only needs provisioning")
	}
	require.NotNil(t, tpm)
	t.Cleanup(func() {
		assert.NoError(t, tpm.Close())
		assert.NoError(t, factory.Close())
	})
	require.NoError(t, tpm.Provision(nil))
	require.NoError(t, xkmstest.EnrollPlatformSRK(tpm, &cfg))
	return &simTPM{tpm: tpm, keys: factory.KeyBackend()}
}

// openSimLocal opens the local TPM policy service over the simulator, with
// its registry in memory, and a TPMPolicyService in local mode over it.
func openSimLocal(t *testing.T) (*simTPM, *localtpm.Policies, *TPMPolicyService) {
	t.Helper()
	return openSimLocalTrusting(t, nil)
}

// openSimLocalTrusting is openSimLocal with a service that updates a branch
// from a CoRIM which verifies under reference.
func openSimLocalTrusting(t *testing.T, reference *refvalue.VerifyOptions) (*simTPM, *localtpm.Policies, *TPMPolicyService) {
	t.Helper()
	sim := openSimTPM(t)
	local, err := localtpm.Open(localtpm.Params{
		TPM:             sim.tpm,
		Keys:            sim.keys,
		DataDir:         t.TempDir(),
		OpenStore:       func(string) (xkms.StorageBackend, error) { return xkms.NewStorageMemory(), nil },
		Logger:          simQuietLogger,
		ReferenceSigner: reference,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, local.Close()) })
	svc := NewTPMPolicyService()
	svc.SetContext(context.Background())
	svc.SetLocal(local)
	return sim, local, svc
}

// newSimKeyBackend returns a TPM2 key backend over the simulator, as xKey's
// local key store is: its keys may name a policy, and the service's resolver
// on the TPM supplies it.
func newSimKeyBackend(t *testing.T, sim *simTPM) *xkms.TPM2Backend {
	t.Helper()
	store, err := xkms.NewMemoryBackend()
	require.NoError(t, err)
	keys, err := xkms.NewTPMBackendBlobStore(simQuietLogger, store)
	require.NoError(t, err)
	backend, err := xkms.NewTPM2BackendWithTPM(&xkms.TPM2BackendExternalConfig{
		TPM:        sim.tpm,
		KeyBackend: keys,
		Logger:     simQuietLogger,
	})
	require.NoError(t, err)
	return backend
}

// createSimKey creates an ECDSA signing key bound to policy and records it,
// as KeyService does for a local TPM key.
func createSimKey(t *testing.T, svc *TPMPolicyService, backend *xkms.TPM2Backend, cn, policy string) *xkms.KeyAttributes {
	t.Helper()
	attrs := &xkms.KeyAttributes{
		CN:                 cn,
		Hash:               crypto.SHA256,
		KeyAlgorithm:       x509.ECDSA,
		KeyType:            xkms.KeyTypeSigning,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		TPMPolicy:          policy,
	}
	_, err := backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	require.NoError(t, svc.assignLocal(context.Background(), xkms.TPMObjectKindKey, cn, policy))
	return attrs
}

// signWith signs a digest with the key, which the TPM authorizes through the
// key's policy.
func signWith(backend *xkms.TPM2Backend, attrs *xkms.KeyAttributes) error {
	signer, err := backend.Signer(context.Background(), attrs)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte("xkey tpm policy test"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	return err
}

// assertCoRIMRequired asserts err is UpdatePolicy's typed refusal of the PCR
// policy name: it matches ErrTPMPolicyCoRIMRequired and go-xkms's
// xkms.ErrTPMPolicyBranchUpdate, and says a signed CoRIM re-approves it.
func assertCoRIMRequired(t *testing.T, err error, name string) {
	t.Helper()
	var refused *TPMPolicyCoRIMRequiredError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, name, refused.Policy)
	assert.ErrorIs(t, err, ErrTPMPolicyCoRIMRequired)
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyBranchUpdate)
	assert.Contains(t, err.Error(), "signed CoRIM")
}

// signedPCRValues returns a CoRIM, signed by signer, whose reference values
// are the ones simPCR holds now.
func signedPCRValues(t *testing.T, svc *TPMPolicyService, signer crypto.Signer) []byte {
	t.Helper()
	const probe = "probe"
	captured, err := svc.CreatePolicy(probe, "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)
	require.NoError(t, svc.DeletePolicy(probe, ""))
	value, err := hex.DecodeString(captured.Branches[0].Conditions[0].PCRValues[simPCR])
	require.NoError(t, err)
	corim, err := appraisaltest.SignCoRIM(map[uint32][]byte{simPCR: value}, signer, nil)
	require.NoError(t, err)
	return corim
}

// driftPCR extends simPCR, so it no longer holds the value a policy
// captured.
func driftPCR(t *testing.T, sim *simTPM) {
	t.Helper()
	require.NoError(t, sim.tpm.ExtendPCR(simPCR, "sha256", []byte("platform change")))
}

func TestLocalTPMPolicies_PolicyLifecycleWithKeys(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sim, _, svc := openSimLocalTrusting(t, &refvalue.VerifyOptions{PublicKey: signer.Public()})
	assert.Equal(t, TPMPolicyModeLocal, svc.GetStatus().Mode)
	assert.Equal(t, "system", svc.GetStatus().Scope)

	created, err := svc.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)
	assert.Len(t, created.Branches[0].Conditions[0].PCRValues, 1, "the value is captured from the TPM")
	assert.True(t, created.Approved)

	backend := newSimKeyBackend(t, sim)
	k1 := createSimKey(t, svc, backend, "key-one", "boot")
	createSimKey(t, svc, backend, "key-two", "boot")
	require.NoError(t, signWith(backend, k1))

	// Both keys are listed against the policy.
	policies, err := svc.ListPolicies()
	require.NoError(t, err)
	require.Len(t, policies, 2)
	assert.Equal(t, 2, policies[1].ObjectCount)
	objects, err := svc.PolicyObjects("boot")
	require.NoError(t, err)
	assert.Equal(t, []string{"key/key-one", "key/key-two"}, objects)
	keyPolicy, err := svc.KeyPolicy("key-one")
	require.NoError(t, err)
	assert.Equal(t, "boot", keyPolicy.Policy)

	// Deleting the policy is refused, and the refusal lists both keys.
	err = svc.DeletePolicy("boot", "")
	var inUse *xkms.TPMPolicyInUseError
	require.ErrorAs(t, err, &inUse)
	assert.Equal(t, []string{"key/key-one", "key/key-two"}, inUse.Objects)

	// Rotating the authority re-approves every policy: no re-key.
	rotated, err := svc.RotateAuthority()
	require.NoError(t, err)
	assert.Equal(t, uint64(2), rotated.Generation)
	require.NoError(t, signWith(backend, k1))

	// A platform change: verify reports it, and the TPM refuses the key.
	driftPCR(t, sim)
	v, err := svc.VerifyPolicy("boot")
	require.NoError(t, err)
	assert.False(t, v.Match)
	assert.Equal(t, []uint{simPCR}, v.Branches[0].Mismatched)
	assert.Error(t, signWith(backend, k1), "the TPM enforces the policy on use")

	// An update by name alone is refused: go-xkms re-approves a PCR policy
	// only from a signed CoRIM for a named branch, never from the current
	// PCR values. The policy is unchanged and the TPM still refuses the key.
	updated, err := svc.UpdatePolicy("boot")
	assert.Nil(t, updated)
	assertCoRIMRequired(t, err, "boot")
	unchanged, err := svc.GetPolicy("boot")
	require.NoError(t, err)
	assert.Equal(t, created.Branches[0].Conditions[0].PCRValues[simPCR], unchanged.Branches[0].Conditions[0].PCRValues[simPCR])
	v, err = svc.VerifyPolicy("boot")
	require.NoError(t, err)
	assert.False(t, v.Match)
	assert.True(t, v.Approved)
	assert.Error(t, signWith(backend, k1))

	// A signed CoRIM for the named branch re-approves the policy: the key
	// signs again, with no re-key.
	_, err = svc.UpdateBranch("boot", created.Branches[0].Name, signedPCRValues(t, svc, signer))
	require.NoError(t, err)
	v, err = svc.VerifyPolicy("boot")
	require.NoError(t, err)
	assert.True(t, v.Match)
	require.NoError(t, signWith(backend, k1))

	// Revoke withdraws the approval: the TPM refuses the key, although the
	// PCR still holds the value the policy names.
	revoked, err := svc.RevokePolicy("boot")
	require.NoError(t, err)
	assert.False(t, revoked.Approved)
	v, err = svc.VerifyPolicy("boot")
	require.NoError(t, err)
	assert.Empty(t, v.Branches[0].Mismatched)
	assert.Error(t, signWith(backend, k1))

	// With its keys gone, the policy can be deleted.
	require.NoError(t, svc.unassignLocal(context.Background(), xkms.TPMObjectKindKey, "key-one"))
	require.NoError(t, svc.unassignLocal(context.Background(), xkms.TPMObjectKindKey, "key-two"))
	require.NoError(t, svc.DeletePolicy("boot", ""))
	_, err = svc.GetPolicy("boot")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
}

func TestLocalTPMPolicies_AutoUnsealAttribute(t *testing.T) {
	_, _, svc := openSimLocal(t)
	_, err := svc.CreatePolicy("first", "", pcrBranches(simPCR), true, "")
	require.NoError(t, err)
	_, err = svc.CreatePolicy("second", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)

	first, err := svc.GetPolicy("first")
	require.NoError(t, err)
	assert.True(t, first.AutoUnseal)

	_, err = svc.SetAutoUnseal("second", true)
	require.NoError(t, err)
	first, err = svc.GetPolicy("first")
	require.NoError(t, err)
	assert.False(t, first.AutoUnseal, "at most one policy per scope carries auto-unseal")

	_, err = svc.CreatePolicy("first", "", pcrBranches(simPCR), false, "")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyExists)
}

func TestLocalTPMPolicies_SealedObjectFollowsItsPolicy(t *testing.T) {
	sim, local, svc := openSimLocal(t)
	_, err := svc.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)
	ctx := context.Background()

	require.NoError(t, local.SealObject(ctx, "secret", "boot", []byte("sealed data")))
	objects, err := svc.PolicyObjects("boot")
	require.NoError(t, err)
	assert.Equal(t, []string{"sealed/secret"}, objects, "the backend records the sealed object")

	data, err := local.UnsealObject(ctx, "secret")
	require.NoError(t, err)
	assert.Equal(t, []byte("sealed data"), data)

	driftPCR(t, sim)
	_, err = local.UnsealObject(ctx, "secret")
	assert.Error(t, err, "the TPM refuses the object after a PCR change")

	require.NoError(t, local.DeleteObject(ctx, "secret"), "deleting needs no unseal")
	objects, err = svc.PolicyObjects("boot")
	require.NoError(t, err)
	assert.Empty(t, objects)
	require.NoError(t, svc.DeletePolicy("boot", ""))
}

func TestLocalTPMPolicies_ObjectOperationsNeedAName(t *testing.T) {
	_, local, _ := openSimLocal(t)
	ctx := context.Background()
	assert.ErrorIs(t, local.SealObject(ctx, "", "", []byte("x")), localtpm.ErrObjectNameRequired)
	_, err := local.UnsealObject(ctx, "")
	assert.ErrorIs(t, err, localtpm.ErrObjectNameRequired)
	assert.ErrorIs(t, local.DeleteObject(ctx, ""), localtpm.ErrObjectNameRequired)
	var kindErr *xkms.InvalidTPMObjectKindError
	assert.ErrorAs(t, local.Assign(ctx, "bogus", "k", ""), &kindErr)
	assert.ErrorAs(t, local.Unassign(ctx, "bogus", "k"), &kindErr)
}

// newSimPassphraseBarrier initializes a passphrase barrier in a temporary
// directory and seals it.
func newSimPassphraseBarrier(t *testing.T, password string) *BarrierService {
	t.Helper()
	barrier := NewBarrierService(t.TempDir(), simQuietLogger)
	require.NoError(t, barrier.Initialize(password, string(xkms.StrategyPassphrase)))
	require.NoError(t, barrier.Seal())
	require.False(t, barrier.IsUnsealed())
	return barrier
}

func TestBarrierAutoUnseal_TPMReleasesTheCredentialOnlyUnderThePolicy(t *testing.T) {
	sim, local, svc := openSimLocal(t)
	const password = "correct horse battery staple"
	barrier := newSimPassphraseBarrier(t, password)
	auto := NewBarrierAutoUnsealService(WithBarrierAutoUnsealLocal(local), WithBarrierAutoUnsealBarrier(barrier),
		WithBarrierAutoUnsealLogger(simQuietLogger))
	ctx := context.Background()
	strategy := string(xkms.StrategyPassphrase)

	// Nothing configured: a silent no-op.
	ok, err := auto.TryAutoUnseal(ctx, strategy)
	require.NoError(t, err)
	assert.False(t, ok)

	_, err = svc.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)
	require.NoError(t, auto.EnableAutoUnseal("boot", password))

	status, err := auto.GetAutoUnsealStatus()
	require.NoError(t, err)
	assert.True(t, status.PolicyConfigured)
	assert.Equal(t, "boot", status.PolicyName)
	assert.True(t, status.CredentialSealed)
	assert.True(t, status.PCRsMatch)
	assert.True(t, status.BarrierSealed)

	// The credential object is bound to the policy, so it cannot be
	// deleted from under auto-unseal.
	err = svc.DeletePolicy("boot", "")
	var inUse *xkms.TPMPolicyInUseError
	require.ErrorAs(t, err, &inUse)
	assert.Equal(t, []string{"sealed/" + BarrierAutoUnsealObject}, inUse.Objects)

	ok, err = auto.TryAutoUnseal(ctx, strategy)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.True(t, barrier.IsUnsealed())

	// After a PCR change the TPM refuses the policy session, and the barrier
	// stays sealed for a manual unseal.
	require.NoError(t, barrier.Seal())
	driftPCR(t, sim)
	status, err = auto.GetAutoUnsealStatus()
	require.NoError(t, err)
	assert.False(t, status.PCRsMatch)
	ok, err = auto.TryAutoUnseal(ctx, strategy)
	assert.False(t, ok)
	assert.ErrorIs(t, err, ErrBarrierAutoUnsealRefused)
	assert.False(t, barrier.IsUnsealed())

	// An update by name alone is refused (a PCR policy is re-approved only
	// from a signed CoRIM), so auto-unseal stays refused.
	_, err = svc.UpdatePolicy("boot")
	assertCoRIMRequired(t, err, "boot")
	ok, err = auto.TryAutoUnseal(ctx, strategy)
	assert.False(t, ok)
	assert.ErrorIs(t, err, ErrBarrierAutoUnsealRefused)
	assert.False(t, barrier.IsUnsealed())

	// Disabling clears the mark and the credential: nothing is configured.
	require.NoError(t, auto.DisableAutoUnseal())
	status, err = auto.GetAutoUnsealStatus()
	require.NoError(t, err)
	assert.False(t, status.PolicyConfigured)
	require.NoError(t, svc.DeletePolicy("boot", ""))
}

func TestBarrierAutoUnseal_MovedMarkFailsClosed(t *testing.T) {
	_, local, svc := openSimLocal(t)
	barrier := newSimPassphraseBarrier(t, "barrier password")
	auto := NewBarrierAutoUnsealService(WithBarrierAutoUnsealLocal(local), WithBarrierAutoUnsealBarrier(barrier),
		WithBarrierAutoUnsealLogger(simQuietLogger))
	ctx := context.Background()

	for _, name := range []string{"boot", "other"} {
		_, err := svc.CreatePolicy(name, "", pcrBranches(simPCR), false, "")
		require.NoError(t, err)
	}

	// A mark with no credential sealed under it is not enrolled.
	_, err := svc.SetAutoUnseal("other", true)
	require.NoError(t, err)
	ok, err := auto.TryAutoUnseal(ctx, string(xkms.StrategyPassphrase))
	assert.False(t, ok)
	assert.ErrorIs(t, err, ErrBarrierAutoUnsealNotEnrolled)

	// Moving the mark away from the credential's policy fails closed.
	require.NoError(t, auto.EnableAutoUnseal("boot", "barrier password"))
	_, err = svc.SetAutoUnseal("other", true)
	require.NoError(t, err)
	ok, err = auto.TryAutoUnseal(ctx, string(xkms.StrategyPassphrase))
	assert.False(t, ok)
	assert.ErrorIs(t, err, ErrBarrierAutoUnsealPolicyMoved)
	status, err := auto.GetAutoUnsealStatus()
	require.NoError(t, err)
	assert.False(t, status.CredentialSealed)
}

func TestBarrierAutoUnseal_WrongCredentialIsReportedAsABarrierFailure(t *testing.T) {
	_, local, svc := openSimLocal(t)
	barrier := newSimPassphraseBarrier(t, "the real password")
	auto := NewBarrierAutoUnsealService(WithBarrierAutoUnsealLocal(local), WithBarrierAutoUnsealBarrier(barrier),
		WithBarrierAutoUnsealLogger(simQuietLogger))
	_, err := svc.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)
	require.NoError(t, auto.EnableAutoUnseal("boot", "not the password"))

	ok, err := auto.TryAutoUnseal(context.Background(), string(xkms.StrategyPassphrase))
	assert.False(t, ok)
	assert.True(t, errors.Is(err, ErrBarrierAutoUnsealFailed))
}

// echoSealClient is a local seal client that reports the object it was
// asked to seal as the one it sealed, as the embedded xkms client does.
func echoSealClient() *sealMockClient {
	mc := defaultSealMockClient()
	mc.sealFn = func(_ context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
		return &transport.SealResponse{Backend: req.Backend, Ciphertext: req.Data, KeyID: req.KeyID}, nil
	}
	return mc
}

func TestSealService_LocalBlobUnderNamedPolicyIsRecordedAndForgotten(t *testing.T) {
	_, _, policies := openSimLocal(t)
	_, err := policies.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)

	seal := NewSealService(t.TempDir())
	seal.SetContext(context.Background())
	seal.SetLocalClient(echoSealClient())
	seal.SetTPMPolicyService(policies)

	req := validSealRequest()
	req.TPMPolicy = "boot"
	entry, err := seal.SealData(req)
	require.NoError(t, err)
	assert.Equal(t, "boot", entry.TPMPolicy)

	objects, err := policies.PolicyObjects("boot")
	require.NoError(t, err)
	assert.Equal(t, []string{"sealed/" + sealedObjectPrefix + entry.ID}, objects)
	assert.Error(t, policies.DeletePolicy("boot", ""), "the blob keeps its policy")

	require.NoError(t, seal.DeleteBlob(entry.ID))
	objects, err = policies.PolicyObjects("boot")
	require.NoError(t, err)
	assert.Empty(t, objects)
	require.NoError(t, policies.DeletePolicy("boot", ""))
}

func TestSealService_ServerBlobIsNotRecordedLocally(t *testing.T) {
	_, _, policies := openSimLocal(t)
	_, err := policies.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)

	seal := newSealServiceWithMockClient(t, echoSealClient())
	seal.SetTPMPolicyService(policies)
	req := validSealRequest()
	req.TPMPolicy = "boot"
	_, err = seal.SealData(req)
	require.NoError(t, err)

	objects, err := policies.PolicyObjects("boot")
	require.NoError(t, err)
	assert.Empty(t, objects, "the server records the objects it seals")
}

func TestKeyService_LocalTPMKeyIsRecordedAndForgotten(t *testing.T) {
	_, _, policies := openSimLocal(t)
	_, err := policies.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)

	var sent *transport.GenerateKeyRequest
	client := &mockClient{
		generateKeyFn: func(_ context.Context, req *transport.GenerateKeyRequest) (*transport.GenerateKeyResponse, error) {
			sent = req
			return &transport.GenerateKeyResponse{KeyID: "tpm2:signing:ecdsa-p256:" + req.KeyID}, nil
		},
		deleteKeyFn: func(context.Context, string, string) (*transport.DeleteKeyResponse, error) {
			return &transport.DeleteKeyResponse{}, nil
		},
	}
	keys := NewKeyService()
	keys.SetContext(context.Background())
	keys.SetLocalClient(client)
	keys.SetTPMPolicyService(policies)

	_, err = keys.GenerateKey("local", &GenerateKeyParams{KeyID: "signer", Backend: "tpm2", Algorithm: "ecdsa", TPMPolicy: "boot"})
	require.NoError(t, err)
	require.NotNil(t, sent)
	assert.Equal(t, "boot", sent.TPMPolicy)

	info, err := policies.KeyPolicy("signer")
	require.NoError(t, err)
	assert.Equal(t, "boot", info.Policy)

	require.NoError(t, keys.DeleteKey("local", "tpm2", "tpm2:signing:ecdsa-p256:signer"))
	_, err = policies.KeyPolicy("signer")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotAssigned)
}

func TestSetupWizard_EnableBarrierAutoUnsealCreatesThePolicyOnce(t *testing.T) {
	_, local, policies := openSimLocal(t)
	wizard := &SetupWizardService{}
	wizard.SetTPMPolicyService(policies)
	wizard.SetBarrierAutoUnsealService(NewBarrierAutoUnsealService(WithBarrierAutoUnsealLocal(local),
		WithBarrierAutoUnsealLogger(simQuietLogger)))

	require.NoError(t, wizard.enableBarrierAutoUnseal("barrier password", ""))
	p, err := policies.GetPolicy(wizardAutoUnsealPolicy)
	require.NoError(t, err)
	assert.Equal(t, wizardAutoUnsealPCRs, p.Branches[0].Conditions[0].PCRs)
	assert.True(t, p.AutoUnseal)

	// A re-run reuses the policy instead of failing on it.
	require.NoError(t, wizard.enableBarrierAutoUnseal("barrier password", ""))
	objects, err := policies.PolicyObjects(wizardAutoUnsealPolicy)
	require.NoError(t, err)
	assert.Equal(t, []string{"sealed/" + BarrierAutoUnsealObject}, objects)
}

func TestLocalTPMPolicies_ErrorsFromTheService(t *testing.T) {
	_, local, svc := openSimLocal(t)
	ctx := context.Background()
	assert.NotNil(t, local.Service())

	_, err := svc.VerifyPolicy("missing")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
	_, err = svc.UpdatePolicy("missing")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
	_, err = svc.SetAutoUnseal("missing", true)
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
	assert.ErrorIs(t, svc.DeletePolicy("missing", ""), xkms.ErrTPMPolicyNotFound)
	_, err = svc.PolicyObjects("missing")
	assert.NoError(t, err, "an unknown policy simply has no objects")
	_, err = svc.KeyPolicy("never-created")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotAssigned)
	_, err = local.TPMObjectPolicy(ctx, &transport.TPMObjectPolicyRequest{KeyID: "k", Kind: "bogus"})
	var kindErr *xkms.InvalidTPMObjectKindError
	assert.ErrorAs(t, err, &kindErr)
	_, err = local.AutoUnsealPolicy(ctx)
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
	assert.NoError(t, local.DeleteObject(ctx, "never-sealed"), "deleting a missing object is not an error")
}

func TestLocalTPMPolicies_SharesTheTPMAccessor(t *testing.T) {
	sim := openSimTPM(t)
	accessor := NewTPMAccessor(func() xkms.TrustedPlatformModule { return sim.tpm })
	local, err := localtpm.Open(localtpm.Params{
		TPM:       sim.tpm,
		Keys:      sim.keys,
		DataDir:   t.TempDir(),
		OpenStore: func(string) (xkms.StorageBackend, error) { return xkms.NewStorageMemory(), nil },
		Lock:      accessor.Lock,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, local.Close()) })

	svc := NewTPMPolicyService()
	svc.SetLocal(local)
	_, err = svc.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)
	policies, err := svc.ListPolicies()
	require.NoError(t, err)
	assert.Len(t, policies, 2)

	// With the accessor shut down, every operation reports it rather than
	// racing the TPM's other users.
	accessor.Shutdown()
	_, err = svc.ListPolicies()
	assert.ErrorIs(t, err, ErrTPMShuttingDown)
}

func TestKeyService_UnrecordableKeyIsDeletedAgain(t *testing.T) {
	_, _, policies := openSimLocal(t)
	var deleted string
	client := &mockClient{
		generateKeyFn: func(_ context.Context, req *transport.GenerateKeyRequest) (*transport.GenerateKeyResponse, error) {
			return &transport.GenerateKeyResponse{KeyID: "tpm2:signing:ecdsa-p256:" + req.KeyID}, nil
		},
		deleteKeyFn: func(_ context.Context, _, keyID string) (*transport.DeleteKeyResponse, error) {
			deleted = keyID
			return &transport.DeleteKeyResponse{}, nil
		},
	}
	keys := NewKeyService()
	keys.SetContext(context.Background())
	keys.SetLocalClient(client)
	keys.SetTPMPolicyService(policies)

	// The policy does not exist, so the assignment cannot be recorded.
	_, err := keys.GenerateKey("local", &GenerateKeyParams{KeyID: "signer", Backend: "tpm2", Algorithm: "ecdsa", TPMPolicy: "missing"})
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
	assert.Equal(t, "tpm2:signing:ecdsa-p256:signer", deleted)
}

func TestSealService_UnrecordableBlobIsNotKept(t *testing.T) {
	_, _, policies := openSimLocal(t)
	seal := NewSealService(t.TempDir())
	seal.SetContext(context.Background())
	seal.SetLocalClient(echoSealClient())
	seal.SetTPMPolicyService(policies)

	req := validSealRequest()
	req.TPMPolicy = "missing"
	_, err := seal.SealData(req)
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotFound)
	blobs, err := seal.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, blobs)
}

// simSealClient is a local seal client that seals a real object on the
// simulator under the name it is asked for, and reports that name in sealed.
// The simulator refuses an object with neither a policy nor a password, so
// one asked for without a policy is sealed under the platform policy.
func simSealClient(local *localtpm.Policies, sealed *string) *sealMockClient {
	mc := defaultSealMockClient()
	mc.sealFn = func(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
		policy := req.TPMPolicy
		if policy == "" {
			policy = xkms.TPMPolicyPlatform
		}
		if err := local.SealObject(ctx, req.KeyID, policy, req.Data); err != nil {
			return nil, err
		}
		*sealed = req.KeyID
		return &transport.SealResponse{Backend: req.Backend, KeyID: req.KeyID}, nil
	}
	return mc
}

// assertNoSimObject asserts that the sealed object name and its assignment
// are gone.
func assertNoSimObject(t *testing.T, local *localtpm.Policies, name string) {
	t.Helper()
	ctx := context.Background()
	_, err := local.UnsealObject(ctx, name)
	assert.Error(t, err, "the object is gone")
	_, err = local.TPMObjectPolicy(ctx, &transport.TPMObjectPolicyRequest{KeyID: name, Kind: xkms.TPMObjectKindSealed})
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyNotAssigned)
}

func TestSealService_UnsavedBlobLeavesNoObject(t *testing.T) {
	for name, policy := range map[string]string{"named policy": "boot", "no policy": ""} {
		t.Run(name, func(t *testing.T) {
			_, local, policies := openSimLocal(t)
			_, err := policies.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
			require.NoError(t, err)

			var object string
			seal, backend := newFaultySealService(t)
			seal.SetLocalClient(simSealClient(local, &object))
			seal.SetTPMPolicyService(policies)
			req := validSealRequest()
			req.TPMPolicy = policy

			// The object can be unsealed while its record is stored.
			_, err = seal.SealData(req)
			require.NoError(t, err)
			_, err = local.UnsealObject(context.Background(), object)
			require.NoError(t, err)
			require.NoError(t, seal.DeleteBlob(object[len(sealedObjectPrefix):]))
			assertNoSimObject(t, local, object)

			previous := object
			backend.putErr = errSealTestStorage
			entry, err := seal.SealData(req)
			assert.ErrorIs(t, err, ErrSealStorageFailed)
			assert.Nil(t, entry)
			require.NotEqual(t, previous, object, "the object was sealed")
			assertNoSimObject(t, local, object)
			assert.NoError(t, policies.DeletePolicy("boot", ""))
		})
	}
}

// A save that stored the record and still failed leaves neither the record
// nor the object, or both; never one the error does not name.
func TestSealService_StoredThenFailedSave(t *testing.T) {
	tests := map[string]struct {
		cancel bool
		fault  func(b *faultyBackend, key string)
		kept   bool
	}{
		"cleaned up":                  {},
		"cleaned up after a cancel":   {cancel: true},
		"record cannot be read":       {kept: true, fault: func(b *faultyBackend, key string) { b.getErr[key] = errSealTestStorage }},
		"record cannot be deleted":    {kept: true, fault: func(b *faultyBackend, _ string) { b.deleteErr = errSealTestStorage }},
		"canceled and cannot be read": {cancel: true, kept: true, fault: func(b *faultyBackend, key string) { b.getErr[key] = errSealTestStorage }},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, local, policies := openSimLocal(t)
			_, err := policies.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var object, key string
			seal, backend := newFaultySealService(t)
			seal.SetContext(ctx)
			seal.SetLocalClient(simSealClient(local, &object))
			seal.SetTPMPolicyService(policies)
			backend.storedErr = errors.New("test sync fault")
			backend.onPut = func(k string) {
				key = k
				if tt.cancel {
					cancel()
				}
				if tt.fault != nil {
					tt.fault(backend, k)
				}
			}
			req := validSealRequest()
			req.TPMPolicy = "boot"

			entry, err := seal.SealData(req)
			assert.ErrorIs(t, err, ErrSealStorageFailed)
			assert.Nil(t, entry)
			require.NotEmpty(t, object, "the object was sealed")
			exists, existsErr := backend.Exists(context.Background(), key)
			require.NoError(t, existsErr)
			assert.Equal(t, tt.kept, exists)

			if !tt.kept {
				assert.NotErrorIs(t, err, ErrSealObjectLeft)
				assertNoSimObject(t, local, object)
				assert.NoError(t, policies.DeletePolicy("boot", ""))
				return
			}
			assert.ErrorIs(t, err, ErrSealObjectLeft)
			assert.ErrorIs(t, err, errSealTestStorage)
			assert.ErrorContains(t, err, object)
			_, err = local.UnsealObject(context.Background(), object)
			assert.NoError(t, err, "the object stays with its record")
		})
	}
}

// newSimBlob seals a blob whose object is on the simulator, in a store whose
// faults the caller sets. UnsealData of it goes to the simulator too.
func newSimBlob(t *testing.T, local *localtpm.Policies, policies *TPMPolicyService) (*SealService, *faultyBackend, *SealedBlobEntry) {
	t.Helper()
	var object string
	client := simSealClient(local, &object)
	client.unsealFn = func(ctx context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error) {
		data, err := local.UnsealObject(ctx, req.KeyID)
		if err != nil {
			return nil, err
		}
		return &transport.UnsealResponse{Plaintext: data}, nil
	}
	seal, backend := newFaultySealService(t)
	seal.SetLocalClient(client)
	seal.SetTPMPolicyService(policies)
	entry, err := seal.SealData(validSealRequest())
	require.NoError(t, err)
	require.Equal(t, sealedObjectPrefix+entry.ID, object)
	return seal, backend, entry
}

func TestSealService_DeleteBlob_FailedRecordRemovalKeepsTheBlobUsable(t *testing.T) {
	_, local, policies := openSimLocal(t)
	seal, backend, entry := newSimBlob(t, local, policies)

	backend.deleteErr = errSealTestStorage
	err := seal.DeleteBlob(entry.ID)
	assert.ErrorIs(t, err, errSealTestStorage)
	assert.NotErrorIs(t, err, ErrSealObjectLeft, "the record still refers to the object")
	data, err := seal.UnsealData(entry.ID, "")
	require.NoError(t, err)
	assert.Equal(t, validSealRequest().Data, data)

	backend.deleteErr = nil
	require.NoError(t, seal.DeleteBlob(entry.ID))
	assertNoSimObject(t, local, sealedObjectPrefix+entry.ID)
}

func TestSealService_DeleteBlob_ObjectAfterItsRecordIsGone(t *testing.T) {
	tests := map[string]struct {
		fault func(b *faultyBackend, cancel func())
		left  bool
	}{
		"removed by another process": {fault: func(b *faultyBackend, _ func()) {
			b.onDeleted = func() error { return xkms.ErrStorageNotFound }
		}},
		"storage reports an error": {left: true, fault: func(b *faultyBackend, cancel func()) {
			b.onDeleted = func() error { cancel(); return errSealTestStorage }
		}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, local, policies := openSimLocal(t)
			seal, backend, entry := newSimBlob(t, local, policies)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			seal.SetContext(ctx)
			tt.fault(backend, cancel)
			object := sealedObjectPrefix + entry.ID

			err := seal.DeleteBlob(entry.ID)
			if !tt.left {
				assert.NoError(t, err)
				assertNoSimObject(t, local, object)
				return
			}
			assert.ErrorIs(t, err, ErrSealObjectLeft)
			assert.ErrorIs(t, err, errSealTestStorage)
			assert.ErrorContains(t, err, object)
			_, err = local.UnsealObject(context.Background(), object)
			assert.NoError(t, err, "the object is kept for a record that can come back")
		})
	}
}

// A record file whose removal is not durable can come back, so a rollback
// keeps the object of it and names it.
func TestSealService_DiscardUnsavedKeepsTheObjectAfterAFailedDirectorySync(t *testing.T) {
	_, local, policies := openSimLocal(t)
	seal, _, entry := newSimBlob(t, local, policies)
	seal.SetBackend(nil, "")
	require.NoError(t, seal.saveBlob(localTestBlob(entry.ID)))
	seal.syncDir = func(string) error { return errSealTestStorage }

	object := sealedObjectPrefix + entry.ID
	err := seal.discardUnsaved(context.Background(), entry.ID)
	assert.ErrorIs(t, err, ErrSealObjectLeft)
	assert.ErrorIs(t, err, errSealTestStorage)
	assert.ErrorContains(t, err, object)
	_, err = local.UnsealObject(context.Background(), object)
	assert.NoError(t, err)
}

// The same holds for a file that is already gone when the rollback starts.
func TestSealService_DiscardUnsavedFlushesTheDirectoryOfAMissingRecord(t *testing.T) {
	_, local, policies := openSimLocal(t)
	seal, _, entry := newSimBlob(t, local, policies)
	seal.SetBackend(nil, "")
	object := sealedObjectPrefix + entry.ID

	seal.syncDir = func(string) error { return errSealTestStorage }
	err := seal.discardUnsaved(context.Background(), entry.ID)
	assert.ErrorIs(t, err, ErrSealObjectLeft)
	assert.ErrorIs(t, err, errSealTestStorage)
	assert.ErrorContains(t, err, object)
	_, err = local.UnsealObject(context.Background(), object)
	assert.NoError(t, err)

	seal.syncDir = syncDirectory
	require.NoError(t, seal.discardUnsaved(context.Background(), entry.ID))
	assertNoSimObject(t, local, object)
}

func TestAutoUnsealService_Disable_KeepsTheConfigOfABlobThatStays(t *testing.T) {
	_, local, policies := openSimLocal(t)
	seal, backend, entry := newSimBlob(t, local, policies)
	errAudit := errors.New("test audit fault")
	seal.SetAuditLogger(&failingSealAuditLogger{err: errAudit})
	backend.deleteErr = errSealTestStorage

	auto := NewAutoUnsealService(seal, NewStorageService())
	auto.SetConfigFunc(func() *GUIConfigData { return testConfigDataWithAutoUnseal(entry.ID) })
	auto.SetConfigSaveFunc(func(*GUIConfigData) error {
		t.Error("the configuration of a blob that stays is kept")
		return nil
	})

	err := auto.Disable()
	assert.ErrorIs(t, err, errSealTestStorage)
	assert.ErrorIs(t, err, errAudit)
	seal.SetAuditLogger(&sealCoverageAuditLogger{})
	data, err := seal.UnsealData(entry.ID, "")
	require.NoError(t, err, "the kept configuration still unseals")
	assert.Equal(t, validSealRequest().Data, data)
}

// newSimFileBlob is newSimBlob for a blob under the named policy "boot" whose
// record is a file.
func newSimFileBlob(t *testing.T, local *localtpm.Policies, policies *TPMPolicyService) (*SealService, *SealedBlobEntry) {
	t.Helper()
	_, err := policies.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)
	var object string
	seal := NewSealService(t.TempDir())
	seal.SetContext(context.Background())
	seal.SetLocalClient(simSealClient(local, &object))
	seal.SetTPMPolicyService(policies)
	req := validSealRequest()
	req.TPMPolicy = "boot"
	entry, err := seal.SealData(req)
	require.NoError(t, err)
	require.Equal(t, sealedObjectPrefix+entry.ID, object)
	return seal, entry
}

// The first attempt removes the record but cannot make that durable, so it
// keeps the object. A later one, which finds no record, removes the object.
func TestAutoUnsealService_Disable_FinishesTheCleanUpOfTheObject(t *testing.T) {
	_, local, policies := openSimLocal(t)
	seal, entry := newSimFileBlob(t, local, policies)
	object := sealedObjectPrefix + entry.ID
	auto, app := newAutoUnsealAppSvc(seal, testConfigDataWithAutoUnseal(entry.ID), func() error { return nil })

	seal.syncDir = func(string) error { return errSealTestStorage }
	for _, attempt := range []string{"record removed", "record already gone"} {
		err := auto.Disable()
		assert.ErrorIs(t, err, errSealTestStorage, attempt)
		assert.ErrorIs(t, err, ErrSealObjectLeft, attempt)
		assert.ErrorContains(t, err, object, attempt)
		assert.Equal(t, entry.ID, app.GetConfig().AutoUnsealBlobID, attempt)
		_, err = local.UnsealObject(context.Background(), object)
		assert.NoError(t, err, attempt)
	}

	seal.syncDir = syncDirectory
	require.NoError(t, auto.Disable())
	assert.Empty(t, app.GetConfig().AutoUnsealBlobID)
	assertNoSimObject(t, local, object)
	assert.NoError(t, policies.DeletePolicy("boot", ""), "nothing is assigned to the policy")
	assert.ErrorIs(t, seal.DeleteBlob(entry.ID), ErrSealBlobNotFound, "nothing is left to delete")
}

// After a restart nothing remembers the first attempt, so the object that has
// no record is reported and not removed.
func TestAutoUnsealService_Disable_ReportsAnObjectWithoutARecordAfterARestart(t *testing.T) {
	_, local, policies := openSimLocal(t)
	seal, entry := newSimFileBlob(t, local, policies)
	object := sealedObjectPrefix + entry.ID
	seal.syncDir = func(string) error { return errSealTestStorage }
	require.ErrorIs(t, seal.DeleteBlob(entry.ID), errSealTestStorage)

	restarted := NewSealService(seal.storageDir)
	restarted.SetContext(context.Background())
	restarted.SetTPMPolicyService(policies)
	auto, app := newAutoUnsealAppSvc(restarted, testConfigDataWithAutoUnseal(entry.ID), func() error { return nil })
	err := auto.Disable()
	assert.ErrorIs(t, err, ErrSealObjectLeft)
	assert.ErrorIs(t, err, errSealRecordGone)
	assert.ErrorContains(t, err, object)
	assert.Empty(t, app.GetConfig().AutoUnsealBlobID)
	_, err = local.UnsealObject(context.Background(), object)
	assert.NoError(t, err)
}

// A policy service that cannot answer does not count as "no object".
func TestSealService_DeleteBlob_UnknownObjectWithoutARecord(t *testing.T) {
	sim := openSimTPM(t)
	accessor := NewTPMAccessor(func() xkms.TrustedPlatformModule { return sim.tpm })
	local, err := localtpm.Open(localtpm.Params{
		TPM:       sim.tpm,
		Keys:      sim.keys,
		DataDir:   t.TempDir(),
		OpenStore: func(string) (xkms.StorageBackend, error) { return xkms.NewStorageMemory(), nil },
		Lock:      accessor.Lock,
		Logger:    simQuietLogger,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, local.Close()) })
	policies := NewTPMPolicyService()
	policies.SetLocal(local)
	seal, _ := newFaultySealService(t)
	seal.SetTPMPolicyService(policies)
	assert.ErrorIs(t, seal.DeleteBlob("never-sealed"), ErrSealBlobNotFound)

	accessor.Shutdown()
	err = seal.DeleteBlob("never-sealed")
	assert.ErrorIs(t, err, ErrTPMShuttingDown)
	assert.ErrorIs(t, err, ErrSealObjectLeft)
	assert.ErrorContains(t, err, "may remain")
}

// The record is removed for good, but its object is not: deleting the blob
// again removes the object.
func TestSealService_DeleteBlob_RetriesTheObjectAlone(t *testing.T) {
	_, local, policies := openSimLocal(t)
	seal, _, entry := newSimBlob(t, local, policies)
	seal.SetTPMPolicyService(nil)
	for _, attempt := range []string{"record and object", "object alone"} {
		err := seal.DeleteBlob(entry.ID)
		assert.ErrorIs(t, err, ErrTPMPolicyUnavailable, attempt)
		assert.ErrorContains(t, err, sealedObjectPrefix+entry.ID, attempt)
	}

	seal.SetTPMPolicyService(policies)
	require.NoError(t, seal.DeleteBlob(entry.ID))
	assertNoSimObject(t, local, sealedObjectPrefix+entry.ID)
}

// A "not found" of a backend that reported an error for the removal does not
// say that the record cannot come back, so the object and the settings stay
// until the store of the record has confirmed it, also if the service has
// another store by then.
func TestAutoUnsealService_Disable_KeepsTheObjectUntilTheStoreConfirms(t *testing.T) {
	for name, moved := range map[string]bool{"same store": false, "another store": true} {
		t.Run(name, func(t *testing.T) {
			_, local, policies := openSimLocal(t)
			seal, backend, entry := newSimBlob(t, local, policies)
			object := sealedObjectPrefix + entry.ID
			auto, app := newAutoUnsealAppSvc(seal, testConfigDataWithAutoUnseal(entry.ID), func() error { return nil })

			backend.onDeleted = func() error { return errSealTestStorage }
			for _, attempt := range []string{"record out of view", "record not found"} {
				err := auto.Disable()
				assert.ErrorIs(t, err, errSealTestStorage, attempt)
				assert.ErrorIs(t, err, ErrSealObjectLeft, attempt)
				assert.ErrorContains(t, err, object, attempt)
				assert.Equal(t, entry.ID, app.GetConfig().AutoUnsealBlobID, attempt)
				_, err = local.UnsealObject(context.Background(), object)
				assert.NoError(t, err, attempt)
				if moved {
					seal.SetBackend(xkms.NewStorageMemory(), "sealed/")
				}
			}

			backend.onDeleted = nil
			require.NoError(t, auto.Disable())
			assert.Empty(t, app.GetConfig().AutoUnsealBlobID)
			assertNoSimObject(t, local, object)
			exists, err := backend.Exists(context.Background(), "sealed/"+entry.ID)
			require.NoError(t, err)
			assert.False(t, exists)
		})
	}
}

// What a failed SealData could not clean up is removed by DeleteBlob, once the
// TPM service or the storage is back.
func TestSealService_DeleteBlob_FinishesTheCleanUpOfAFailedSeal(t *testing.T) {
	tests := map[string]struct {
		// fault runs once the object is sealed, onPut when its record is stored.
		fault func(b *faultyBackend, policies *TPMPolicyService)
		onPut func(b *faultyBackend, policies *TPMPolicyService, key string)
	}{
		"no TPM service after a failed save": {
			fault: func(b *faultyBackend, _ *TPMPolicyService) { b.storedErr = errSealTestStorage },
			onPut: func(_ *faultyBackend, policies *TPMPolicyService, _ string) { policies.SetLocal(nil) },
		},
		"unconfirmed removal of the record": {
			fault: func(b *faultyBackend, _ *TPMPolicyService) {
				b.storedErr = errSealTestStorage
				b.onDeleted = func() error { return errSealTestStorage }
			},
		},
		"record cannot be read": {
			fault: func(b *faultyBackend, _ *TPMPolicyService) { b.putErr = errSealTestStorage },
			onPut: func(b *faultyBackend, _ *TPMPolicyService, key string) { b.getErr[key] = errSealTestStorage },
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, local, policies := openSimLocal(t)
			var object string
			client := simSealClient(local, &object)
			sealObject := client.sealFn
			seal, backend := newFaultySealService(t)
			client.sealFn = func(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
				resp, err := sealObject(ctx, req)
				tt.fault(backend, policies)
				return resp, err
			}
			if tt.onPut != nil {
				backend.onPut = func(key string) { tt.onPut(backend, policies, key) }
			}
			seal.SetLocalClient(client)
			seal.SetTPMPolicyService(policies)

			_, err := seal.SealData(validSealRequest())
			assert.ErrorIs(t, err, ErrSealObjectLeft)
			require.NotEmpty(t, object)
			assert.ErrorContains(t, err, object)
			_, err = local.UnsealObject(context.Background(), object)
			require.NoError(t, err)

			policies.SetLocal(local)
			backend.onPut, backend.onDeleted, backend.putErr, backend.storedErr = nil, nil, nil, nil
			clear(backend.getErr)
			id := object[len(sealedObjectPrefix):]
			require.NoError(t, seal.DeleteBlob(id))
			assertNoSimObject(t, local, object)
			assert.ErrorIs(t, seal.DeleteBlob(id), ErrSealBlobNotFound, "nothing is left to delete")
		})
	}
}

// An object that cannot be assigned to its policy is removed. If that fails
// too, DeleteBlob removes it later, although it never had a record.
func TestSealService_DeleteBlob_FinishesTheCleanUpOfAFailedAssignment(t *testing.T) {
	sim, local, policies := openSimLocal(t)
	_, err := policies.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)

	var object string
	client := simSealClient(local, &object)
	sealObject := client.sealFn
	client.sealFn = func(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
		resp, err := sealObject(ctx, req)
		// From here on the TPM service is a closed one.
		closed, openErr := localtpm.Open(localtpm.Params{
			TPM:       sim.tpm,
			Keys:      sim.keys,
			DataDir:   t.TempDir(),
			OpenStore: func(string) (xkms.StorageBackend, error) { return xkms.NewStorageMemory(), nil },
			Logger:    simQuietLogger,
		})
		require.NoError(t, openErr)
		require.NoError(t, closed.Close())
		policies.SetLocal(closed)
		return resp, err
	}
	seal, _ := newFaultySealService(t)
	seal.SetLocalClient(client)
	seal.SetTPMPolicyService(policies)
	req := validSealRequest()
	req.TPMPolicy = "boot"
	_, err = seal.SealData(req)
	assert.ErrorIs(t, err, ErrSealObjectLeft)
	require.NotEmpty(t, object)
	assert.ErrorContains(t, err, object)

	policies.SetLocal(local)
	id := object[len(sealedObjectPrefix):]
	require.NoError(t, seal.DeleteBlob(id))
	assertNoSimObject(t, local, object)
	assert.ErrorIs(t, seal.DeleteBlob(id), ErrSealBlobNotFound, "nothing is left to delete")
	assert.NoError(t, policies.DeletePolicy("boot", ""))
}

// Shutdown takes the local TPM service away while a deletion looks for an
// object.
func TestSealService_DeleteBlob_TPMServiceGoesAway(t *testing.T) {
	_, local, policies := openSimLocal(t)
	seal, _ := newFaultySealService(t)
	seal.SetTPMPolicyService(policies)

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				policies.SetLocal(nil)
				policies.SetLocal(local)
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	for range 5000 {
		require.ErrorIs(t, seal.DeleteBlob("never-sealed"), ErrSealBlobNotFound)
	}
}

// shutdownBackend shuts the TPM accessor down when a record is stored, and
// fails to store it.
type shutdownBackend struct {
	xkms.StorageBackend
	accessor *TPMAccessor
}

func (b *shutdownBackend) Put(context.Context, string, []byte) error {
	b.accessor.Shutdown()
	return errSealTestStorage
}

func TestSealService_UnsavedBlobReportsAFailedCleanUp(t *testing.T) {
	sim := openSimTPM(t)
	accessor := NewTPMAccessor(func() xkms.TrustedPlatformModule { return sim.tpm })
	local, err := localtpm.Open(localtpm.Params{
		TPM:       sim.tpm,
		Keys:      sim.keys,
		DataDir:   t.TempDir(),
		OpenStore: func(string) (xkms.StorageBackend, error) { return xkms.NewStorageMemory(), nil },
		Lock:      accessor.Lock,
		Logger:    simQuietLogger,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, local.Close()) })
	policies := NewTPMPolicyService()
	policies.SetLocal(local)

	seal := NewSealService(t.TempDir())
	seal.SetContext(context.Background())
	seal.SetBackend(&shutdownBackend{StorageBackend: xkms.NewStorageMemory(), accessor: accessor}, "sealed/")
	seal.SetLocalClient(echoSealClient())
	seal.SetTPMPolicyService(policies)

	_, err = seal.SealData(validSealRequest())
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	assert.ErrorIs(t, err, ErrTPMShuttingDown)
}

func TestSealService_UndecodableRecordIsDeletedWithItsObject(t *testing.T) {
	_, local, policies := openSimLocal(t)
	_, err := policies.CreatePolicy("boot", "", pcrBranches(simPCR), false, "")
	require.NoError(t, err)

	var object string
	seal, backend := newFaultySealService(t)
	seal.SetLocalClient(simSealClient(local, &object))
	seal.SetTPMPolicyService(policies)
	req := validSealRequest()
	req.TPMPolicy = "boot"
	entry, err := seal.SealData(req)
	require.NoError(t, err)
	key := "sealed/" + entry.ID

	// While the record cannot be read, the object stays with it.
	backend.getErr[key] = errSealTestStorage
	assert.ErrorIs(t, seal.DeleteBlob(entry.ID), errSealTestStorage)
	_, err = local.UnsealObject(context.Background(), object)
	require.NoError(t, err)
	delete(backend.getErr, key)

	require.NoError(t, backend.Put(context.Background(), key, []byte("not json")))
	require.NoError(t, seal.DeleteBlob(entry.ID))
	exists, err := backend.Exists(context.Background(), key)
	require.NoError(t, err)
	assert.False(t, exists)
	assertNoSimObject(t, local, object)
	assert.NoError(t, policies.DeletePolicy("boot", ""))
}
