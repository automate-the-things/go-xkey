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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/vaulttoken"
	pkgxkms "github.com/jeremyhahn/go-xkms/sdk/go/xkms"
)

// storedKeyUses opens the audit store of dataDir as the desktop app does,
// after the command that wrote it has ended, and returns its key uses. The
// chain must be valid.
func storedKeyUses(t *testing.T, password, dataDir string) []xkms.QRDBNodeAuditEvent {
	t.Helper()
	barrier, err := openBarrierBackend(password, dataDir, "")
	require.NoError(t, err)
	defer func() { require.NoError(t, barrier.Close()) }()
	sink, err := audit.OpenDataDirSink(t.Context(), barrier, dataDir, 100)
	require.NoError(t, err)
	defer func() { require.NoError(t, sink.Close()) }()
	require.NoError(t, sink.VerifyChain(t.Context()))
	page, err := sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{Action: keyUseAction})
	require.NoError(t, err)
	return page.Events
}

// requireKeyUse checks one stored event.
func requireKeyUse(t *testing.T, ev xkms.QRDBNodeAuditEvent, backend, keyID, operation string) {
	t.Helper()
	assert.Equal(t, "allow", ev.Outcome)
	assert.Equal(t, backend, ev.Attributes["backend"])
	assert.Equal(t, keyID, ev.Attributes["key_id"])
	assert.Equal(t, operation, ev.Attributes["operation"])
	assert.False(t, ev.Timestamp.IsZero())
}

func TestSSH_KeyUseIsInTheAuditStoreAfterTheCommand(t *testing.T) {
	_, dataDir := withBarrierSSHStore(t)
	t.Cleanup(xkms.Reset)
	t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
	_, err := runSSHTestCmd(t, runSSHKeysGenerate, map[string]string{
		"scope": "user", "owner": "alice", "name": "laptop", "type": "ed25519", "backend": "software",
	})
	require.NoError(t, err)
	before := len(storedKeyUses(t, testSSHBarrierPassword, dataDir))

	cmd, _ := sshTestCmd(t)
	client, closer, err := sshClient(cmd)
	require.NoError(t, err)
	signer, err := client.Keys().Signer(t.Context(), sshsdk.GetKeyRequest{Scope: "user", Owner: "alice", Name: "laptop"})
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, []byte("challenge"))
	require.NoError(t, err)
	backend, err := xkms.GetBackend("software")
	require.NoError(t, err)
	keys, err := backend.ListKeys(t.Context())
	require.NoError(t, err)
	require.Len(t, keys, 1)
	closer()

	events := storedKeyUses(t, testSSHBarrierPassword, dataDir)
	require.Len(t, events, before+1)
	requireKeyUse(t, events[before], "software", keys[0].CN, "sign")
}

func TestSoftwarePIV_KeyUsesAreInTheAuditStoreAfterTheCommand(t *testing.T) {
	withFilePIVStorage(t)
	dataDir := backupTestDataDir(os.Getenv("HOME"))

	generatePIVSlotForTest(t, "public-key")
	newPIVProcess()
	assert.Empty(t, storedKeyUses(t, testPIVBarrierPassword, dataDir), "a key made for its public key signs nothing")

	generate, _ := newPIVGenerateTestCmd(t)
	require.NoError(t, setFlagForTest(t, generate.Flags(), "output-format", "csr"))
	require.NoError(t, setFlagForTest(t, generate.Flags(), "force", "true"))
	require.NoError(t, runPivGenerate(generate, []string{string(xkms.PIVSlotAuthentication)}))
	backend, err := xkms.GetBackend(string(PIVBackendSoftware))
	require.NoError(t, err)
	keys, err := backend.ListKeys(t.Context())
	require.NoError(t, err)
	require.Len(t, keys, 1)
	newPIVProcess()
	events := storedKeyUses(t, testPIVBarrierPassword, dataDir)
	require.Len(t, events, 1)
	requireKeyUse(t, events[0], "software", keys[0].CN, "sign")

	// The command fails after the key was used: the use is stored all the same.
	csr, _ := newPIVCSRTestCmd(t, "user@example.com")
	require.NoError(t, csr.Flags().Set("output", filepath.Join(t.TempDir(), "missing", "req.csr")))
	require.ErrorIs(t, runPivCSR(csr, []string{string(xkms.PIVSlotAuthentication)}), ErrPIVCSROutputFailed)
	newPIVProcess()
	events = storedKeyUses(t, testPIVBarrierPassword, dataDir)
	require.Len(t, events, 2)
	requireKeyUse(t, events[1], "software", keys[0].CN, "sign")
}

func TestVaultKeyFactor_KeyUseIsInTheAuditStoreAfterTheCommand(t *testing.T) {
	withFilePIVStorage(t)
	dataDir := backupTestDataDir(os.Getenv("HOME"))
	generate, _ := newPIVGenerateTestCmd(t)
	require.NoError(t, generate.Flags().Set("output-format", "public-key"))
	require.NoError(t, runPivGenerate(generate, []string{string(vaulttoken.PIVSlot)}))
	newPIVProcess()

	enroll := keyEnrollSource(newPIVGenerateCmd(t), "piv", transport.PasswordVaultKeyRef{Backend: "software"}, "test")
	_, err := enroll(t.Context(), nil)
	require.NoError(t, err)
	newPIVProcess()

	events := storedKeyUses(t, testPIVBarrierPassword, dataDir)
	require.NotEmpty(t, events, "the self-test opens a secret with the key")
	requireKeyUse(t, events[0], "software", pkgxkms.PivSlotCN(vaulttoken.PIVSlot), "derive_key")
}

func TestFIDO2_KeyUseIsInTheAuditStoreAfterTheCommand(t *testing.T) {
	initFIDO2TestBarrier(t)
	t.Cleanup(xkms.Reset)
	cfg := &FIDO2Config{StorageType: FIDO2StorageTypeBarrier, BarrierPassword: fido2TestBarrierPassword}
	barrier, err := openFIDO2Barrier(cfg)
	require.NoError(t, err)
	cfg.barrier = barrier
	keys, err := createFIDO2SoftwareKeyBackend(cfg, discardLogger())
	require.NoError(t, err)
	_, _, err = keys.GenerateCredentialKey(keybackend.COSEAlgES256, []byte("credential"))
	require.NoError(t, err)
	handle, err := keys.LoadKey([]byte("credential"), keybackend.COSEAlgES256)
	require.NoError(t, err)
	_, err = keys.Sign(handle, keybackend.COSEAlgES256, []byte("challenge"))
	require.NoError(t, err)
	backend, err := xkms.GetBackend("software")
	require.NoError(t, err)
	listed, err := backend.ListKeys(t.Context())
	require.NoError(t, err)
	require.Len(t, listed, 1)
	xkms.Reset()
	require.NoError(t, barrier.Close())

	events := storedKeyUses(t, fido2TestBarrierPassword, cfg.barrierStoreDir)
	require.Len(t, events, 1, "looking a key up is not a use")
	requireKeyUse(t, events[0], "software", listed[0].CN, "sign")
}

// A daemon that has its barrier open and a command that opens the same barrier
// later record their uses in turn. Each use is in the store or, when a process
// cannot read what the other wrote, in its log; the chain stays valid.
func TestSharedKeyUse_TwoOpenBarriersKeepOneValidChain(t *testing.T) {
	initFIDO2TestBarrier(t)
	dataDir, err := fido2BarrierDataDir()
	require.NoError(t, err)
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	var recorders []keyUseRecorder
	for _, name := range []string{"daemon", "command"} {
		barrier, err := openBarrierBackend(fido2TestBarrierPassword, dataDir, "")
		require.NoError(t, err)
		defer func() { require.NoError(t, barrier.Close()) }()
		recorders = append(recorders, keyUseRecorder{sink: audit.NewSharedKeyUseSink(barrier, dataDir, logger), backend: name})
	}
	const rounds = 3
	for range rounds {
		for _, r := range recorders {
			require.NoError(t, r.record(t.Context(), "key", keyUseSign))
		}
	}

	stored := storedKeyUses(t, fido2TestBarrierPassword, dataDir)
	logged := strings.Count(log.String(), "operation=key_use")
	t.Logf("stored %d, logged %d", len(stored), logged)
	assert.NotEmpty(t, stored)
	assert.Equal(t, 2*rounds, len(stored)+logged, "no use is lost and none is recorded twice")
}

// With passkeys in memory there is no audit store: the log has the event.
func TestFIDO2_KeyUseOfAKeyInMemoryIsLogged(t *testing.T) {
	var log bytes.Buffer
	keys, err := createFIDO2SoftwareKeyBackend(&FIDO2Config{StorageType: FIDO2StorageTypeMemory}, slog.New(slog.NewTextHandler(&log, nil)))
	require.NoError(t, err)
	handle, _, err := keys.GenerateCredentialKey(keybackend.COSEAlgES256, []byte("credential"))
	require.NoError(t, err)
	assert.NotContains(t, log.String(), "operation=key_use")

	_, err = keys.Sign(handle, keybackend.COSEAlgES256, []byte("challenge"))

	require.NoError(t, err)
	assert.Contains(t, log.String(), "level=INFO msg=audit component=audit operation=key_use success=true")
	assert.Contains(t, log.String(), "backend=software")
	assert.Contains(t, log.String(), "key_operation=sign")
}

// A PIV command on a PKCS#11 token opens no audit store: the log has the event.
func TestPIVToken_KeyUseIsLogged(t *testing.T) {
	useTokenForTest(t, &fakePIVToken{listed: []tokenKey{newTokenKeyForTest(t, "auth", "9a")}, hasSlots: true})
	log := captureDefaultLog(t)
	signer, err := pivSlotSigner(t.Context(), PIVBackendPKCS11, xkms.PIVSlotAuthentication)
	require.NoError(t, err)
	assert.NotContains(t, log.String(), "operation=key_use", "reading the public key is not a use")

	digest := sha256.Sum256([]byte("data"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)

	require.NoError(t, err)
	assert.Contains(t, log.String(), "level=INFO msg=audit component=audit operation=key_use success=true")
	assert.Contains(t, log.String(), "backend=pkcs11")
	assert.Contains(t, log.String(), "keyId="+pkgxkms.PivSlotCN(xkms.PIVSlotAuthentication))
}

// The recorder writes the event go-xkms writes for the same use of the same
// key, so one audit view shows both.
func TestKeyUseRecorder_WritesTheEventOfTheService(t *testing.T) {
	t.Setenv("XKMS_DENY_HARDWARE_TPM", "1")
	newPIVProcess()
	t.Cleanup(newPIVProcess)
	events := xkms.NewQRDBAuditRingBuffer(16)
	require.NoError(t, initSoftwareKeyBackend(xkms.NewStorageMemory(), events))
	requireServiceSigns(t, "software")
	backend, err := recordedBackends(events)("software")
	require.NoError(t, err)
	keys, err := backend.ListKeys(t.Context())
	require.NoError(t, err)
	require.Len(t, keys, 1)
	signer, err := backend.KeyProvider().Signer(t.Context(), keys[0])
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("data"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	page, err := events.Query(t.Context(), xkms.QRDBNodeAuditFilter{Action: keyUseAction})
	require.NoError(t, err)
	require.Len(t, page.Events, 2)
	service, recorded := page.Events[0], page.Events[1]
	for _, ev := range []*xkms.QRDBNodeAuditEvent{&service, &recorded} {
		ev.Timestamp = recorded.Timestamp
		delete(ev.Attributes, "version")
	}
	assert.Equal(t, service, recorded)

	_, err = recordedBackends(events)("no-such-backend")
	require.Error(t, err)
}

var errKeyUseRefused = errors.New("sink refuses")

// refusingSink is an audit sink that takes no event.
type refusingSink struct{ xkms.QRDBNodeAuditLogger }

func (refusingSink) Emit(context.Context, xkms.QRDBNodeAuditEvent) error { return errKeyUseRefused }

// keysForTest is a key provider of one RSA key, without key agreement.
type keysForTest struct {
	xkms.KeyProvider
	key *rsa.PrivateKey
	err error
}

func (k keysForTest) Signer(context.Context, *xkms.KeyAttributes) (crypto.Signer, error) {
	return k.key, k.err
}

func (k keysForTest) Decrypter(context.Context, *xkms.KeyAttributes) (crypto.Decrypter, error) {
	return k.key, k.err
}

// agreementKeysForTest adds key agreement, which returns the peer's key.
type agreementKeysForTest struct{ keysForTest }

func (agreementKeysForTest) DeriveKeyECDH(_ context.Context, _ *xkms.KeyAttributes, peer []byte, _ *xkms.KDFParams) ([]byte, error) {
	return peer, nil
}
func (agreementKeysForTest) SupportedCurves() []string { return []string{"P-256"} }

func TestKeyUseRecorder_RecordsEachOperation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sealed, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, []byte("secret"), nil)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("data"))
	attrs := &xkms.KeyAttributes{CN: "key"}

	// use runs the three operations on the keys and returns their errors.
	use := func(t *testing.T, sink xkms.QRDBNodeAuditLogger) (sign, decrypt, derive error) {
		t.Helper()
		keys := keyUseRecorder{sink: sink, backend: "b"}.provider(agreementKeysForTest{keysForTest{key: key}})
		signer, err := keys.Signer(t.Context(), attrs)
		require.NoError(t, err)
		_, sign = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		decrypter, err := keys.Decrypter(t.Context(), attrs)
		require.NoError(t, err)
		plain, decrypt := decrypter.Decrypt(rand.Reader, sealed, &rsa.OAEPOptions{Hash: crypto.SHA256})
		agreement, ok := keys.(xkms.KeyAgreementProvider)
		require.True(t, ok)
		assert.Equal(t, []string{"P-256"}, agreement.SupportedCurves())
		shared, derive := agreement.DeriveKeyECDH(t.Context(), attrs, []byte("peer"), nil)
		if decrypt == nil {
			assert.Equal(t, "secret", string(plain))
			assert.Equal(t, "peer", string(shared))
		}
		return sign, decrypt, derive
	}

	events := xkms.NewQRDBAuditRingBuffer(16)
	sign, decrypt, derive := use(t, events)
	require.NoError(t, errors.Join(sign, decrypt, derive))
	page, err := events.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	require.Len(t, page.Events, 3)
	for i, operation := range []string{"sign", "decrypt", "derive_key"} {
		requireKeyUse(t, page.Events[i], "b", "key", operation)
	}

	// A use that cannot be recorded does not happen.
	sign, decrypt, derive = use(t, refusingSink{})
	require.ErrorIs(t, sign, errKeyUseRefused)
	require.ErrorIs(t, decrypt, errKeyUseRefused)
	require.ErrorIs(t, derive, errKeyUseRefused)
}

func TestKeyUseRecorder_KeepsWhatTheProviderAnswers(t *testing.T) {
	missing := errors.New("no such key")
	keys := keyUseRecorder{sink: refusingSink{}, backend: "b"}.provider(keysForTest{err: missing})

	_, err := keys.Signer(t.Context(), &xkms.KeyAttributes{CN: "key"})
	require.ErrorIs(t, err, missing)
	_, err = keys.Decrypter(t.Context(), &xkms.KeyAttributes{CN: "key"})
	require.ErrorIs(t, err, missing)
	_, ok := keys.(xkms.KeyAgreementProvider)
	assert.False(t, ok, "the provider has no key agreement")
}

// No PIV key is generated for a certificate when its use cannot be recorded.
func TestRunPivGenerate_StopsWhenTheKeyUseIsNotRecorded(t *testing.T) {
	newPIVProcess()
	t.Cleanup(newPIVProcess)
	pivKeyUse = refusingSink{}

	require.ErrorIs(t, recordPIVGenerate(t.Context(), PIVBackendSoftware, xkms.PIVSlotAuthentication, "csr"), errKeyUseRefused)
	require.NoError(t, recordPIVGenerate(t.Context(), PIVBackendSoftware, xkms.PIVSlotAuthentication, "public-key"))
}
