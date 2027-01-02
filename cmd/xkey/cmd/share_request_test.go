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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/sharecustody"
	"github.com/jeremyhahn/go-qrdb/pkg/ceremony"
	"github.com/jeremyhahn/go-qrdb/pkg/ceremony/ceremonytest"
	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
)

// shareTestKeys keeps certificate keys in memory. It stands for a TPM, and for
// the keys of a token.
type shareTestKeys struct {
	keys      map[string]*ecdsa.PrivateKey
	ready     error
	deleteErr error
}

func (k *shareTestKeys) Ready() error { return k.ready }

func (k *shareTestKeys) make(name string) (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if k.keys == nil {
		k.keys = make(map[string]*ecdsa.PrivateKey)
	}
	k.keys[name] = key
	return key, nil
}

func (k *shareTestKeys) MakeKey(context.Context) (string, crypto.Signer, error) {
	ref := rand.Text()
	key, err := k.make(ref)
	return ref, key, err
}

func (k *shareTestKeys) Signer(_ context.Context, ref string) (crypto.Signer, error) {
	if key, ok := k.keys[ref]; ok {
		return key, nil
	}
	return nil, xkms.ErrBackendKeyNotFound
}

func (k *shareTestKeys) DeleteKey(_ context.Context, ref string, _ crypto.PublicKey) error {
	if k.deleteErr != nil {
		return k.deleteErr
	}
	delete(k.keys, ref)
	return nil
}

// Seal hides the secret, which is enough to see that it is not stored plain.
func (k *shareTestKeys) Seal(_ context.Context, secret, _ []byte) ([]byte, error) {
	sealed := bytes.Clone(secret)
	for i := range sealed {
		sealed[i] ^= 0x5a
	}
	return sealed, nil
}

func (k *shareTestKeys) Unseal(ctx context.Context, sealed, about []byte) ([]byte, error) {
	return k.Seal(ctx, sealed, about)
}

// shareTestToken is a PKCS#11 token without PIV slots.
type shareTestToken struct {
	xkms.ServiceBackend
	store shareTestKeys
}

func (f *shareTestToken) KeyProvider() xkms.KeyProvider { return nil }

func (f *shareTestToken) GenerateECDSA(_ context.Context, attrs *xkms.KeyAttributes) (crypto.PrivateKey, error) {
	return f.store.make(attrs.CN)
}

func (f *shareTestToken) Signer(ctx context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	return f.store.Signer(ctx, attrs.CN)
}

func (f *shareTestToken) DeleteKey(ctx context.Context, attrs *xkms.KeyAttributes) error {
	return f.store.DeleteKey(ctx, attrs.CN, nil)
}

func (f *shareTestToken) ListKeys(context.Context) ([]*xkms.KeyAttributes, error) {
	var listed []*xkms.KeyAttributes
	for name := range f.store.keys {
		listed = append(listed, shareTokenKeyAttrs(name))
	}
	return listed, nil
}

// useShareTPM says what a request finds as the TPM of the machine: tpm, or the
// fault. The PIV keys are in software.
func useShareTPM(t *testing.T, tpm *shareTestKeys, fault error) {
	t.Helper()
	previousTPM, previousConfig := openShareTPM, loadedConfig
	openShareTPM = func(string) (shareTPMKeys, io.Closer, error) {
		if fault != nil {
			return nil, nil, fault
		}
		return tpm, io.NopCloser(nil), nil
	}
	loadedConfig = xkeyconfig.DefaultConfig()
	loadedConfig.PIV.Backend = string(PIVBackendSoftware)
	newPIVProcess()
	t.Cleanup(func() {
		openShareTPM, loadedConfig = previousTPM, previousConfig
		newPIVProcess()
	})
}

// noShareTPM makes the machine one without a TPM.
func noShareTPM(t *testing.T) {
	t.Helper()
	t.Setenv("TPM_DEVICE_PATH", "")
	useShareTPM(t, nil, &localtpm.DeviceError{Device: defaultBarrierTPMDevice, Err: fs.ErrNotExist})
}

// useShareToken makes token the configured PKCS#11 token.
func useShareToken(t *testing.T, token xkms.ServiceBackend) {
	t.Helper()
	previous := openShareToken
	openShareToken = func(*PIVConfig) (xkms.ServiceBackend, error) { return token, nil }
	t.Cleanup(func() { openShareToken = previous })
	loadedConfig.PIV.PKCS11Token = "test/token"
}

// shareRequest is one run of xkey share request.
type shareRequest struct {
	csrPath, keyPath string
	out              string
	err              error
}

// requestShare runs the command with the files in a new directory. Each pair of
// flags is a name and its value.
func requestShare(t *testing.T, name string, flags ...string) shareRequest {
	t.Helper()
	dir := t.TempDir()
	r := shareRequest{csrPath: filepath.Join(dir, "holder.csr"), keyPath: filepath.Join(dir, "holder.pub")}
	cmd, out := newShareTestCmd(t, shareRequestCmd, "")
	flags = append([]string{"csr-file", r.csrPath, "encryption-key-file", r.keyPath}, flags...)
	for i := 0; i < len(flags); i += 2 {
		require.NoError(t, cmd.Flags().Set(flags[i], flags[i+1]))
	}
	r.err = runShareRequest(cmd, []string{name})
	r.out = out.String()
	return r
}

// captureShareAudit returns the audit entries of the share commands as text.
func captureShareAudit(t *testing.T) *bytes.Buffer {
	t.Helper()
	log := &bytes.Buffer{}
	previous := newShareAuditLogger
	newShareAuditLogger = func(xkms.StorageBackend, string) shareAuditLogger {
		return audit.NewSlogLogger(slog.New(slog.NewTextHandler(log, nil)))
	}
	t.Cleanup(func() { newShareAuditLogger = previous })
	return log
}

// shareTestStorage is the storage of a barrier that fails on demand.
type shareTestStorage struct {
	xkms.StorageBackend
	putPrefix, getPrefix string
	putErr, getErr       error
	closeErr             error
}

func (s *shareTestStorage) Put(ctx context.Context, key string, value []byte) error {
	if s.putErr != nil && strings.HasPrefix(key, s.putPrefix) {
		return s.putErr
	}
	return s.StorageBackend.Put(ctx, key, value)
}

func (s *shareTestStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if s.getErr != nil && strings.HasPrefix(key, s.getPrefix) {
		return nil, s.getErr
	}
	return s.StorageBackend.Get(ctx, key)
}

func (s *shareTestStorage) Close() error {
	return errors.Join(s.StorageBackend.Close(), s.closeErr)
}

// useShareStorage gives the share commands the faults of storage until the
// returned function is called.
func useShareStorage(t *testing.T, storage shareTestStorage) (restore func()) {
	t.Helper()
	previous := openShareStorage
	openShareStorage = func(password barrierPassword, dataDir, tpmDevice string) (xkms.StorageBackend, error) {
		backend, err := previous(password, dataDir, tpmDevice)
		if err != nil {
			return nil, err
		}
		opened := storage
		opened.StorageBackend = backend
		return &opened, nil
	}
	restore = func() { openShareStorage = previous }
	t.Cleanup(restore)
	return restore
}

// storedShareEvents returns the events of an operation from the audit records,
// after it has verified the chain of the records.
func storedShareEvents(t *testing.T, dataDir string, op audit.OperationType) []xkms.QRDBNodeAuditEvent {
	t.Helper()
	barrier, err := openBarrierBackend(shareTestPassword, dataDir, "")
	require.NoError(t, err)
	defer func() { require.NoError(t, barrier.Close()) }()
	sink, err := audit.OpenDataDirSink(t.Context(), barrier, dataDir, 100)
	require.NoError(t, err)
	defer func() { require.NoError(t, sink.Close()) }()
	require.NoError(t, sink.VerifyChain(t.Context()))
	page, err := sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{Action: string(op)})
	require.NoError(t, err)
	return page.Events
}

// withSharePIVSlots opens the software PIV slots the way the commands do.
func withSharePIVSlots(t *testing.T, use func(keys sharecustody.CertificateKeys)) {
	t.Helper()
	cmd, _ := newShareTestCmd(t, shareRequestCmd, "")
	storage, dataDir, err := openShareBarrier(cmd)
	require.NoError(t, err)
	defer func() { require.NoError(t, storage.Close()) }()
	devices := shareKeyDevices{cmd: cmd, storage: storage, dataDir: dataDir, slot: xkms.PIVSlotAuthentication}
	keys, err := devices.openPIV()
	require.NoError(t, err)
	use(keys)
}

// requireNoFiles checks that a request left no file.
func (r shareRequest) requireNoFiles(t *testing.T) {
	t.Helper()
	assert.NoFileExists(t, r.csrPath)
	assert.NoFileExists(t, r.keyPath)
}

// request returns the certificate request in the file, whose signature is good.
func (r shareRequest) request(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	data, err := os.ReadFile(r.csrPath)
	require.NoError(t, err)
	block, rest := pem.Decode(data)
	require.NotNil(t, block)
	assert.Empty(t, rest)
	assert.Equal(t, "CERTIFICATE REQUEST", block.Type)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	return csr
}

// withShareKeyStore opens the key store in the barrier for use.
func withShareKeyStore(t *testing.T, tpm *shareTestKeys, use func(*sharecustody.KeyStore)) {
	t.Helper()
	cmd, _ := newShareTestCmd(t, shareListCmd, "")
	storage, _, err := openShareBarrier(cmd)
	require.NoError(t, err)
	defer func() { require.NoError(t, storage.Close()) }()
	cfg := sharecustody.KeyStoreConfig{Storage: storage}
	if tpm != nil {
		cfg.Sealer = tpm
		cfg.Devices = map[sharecustody.KeyBackend]sharecustody.CertificateKeys{sharecustody.KeyBackendTPM: tpm}
	}
	store, err := sharecustody.NewKeyStore(cfg)
	require.NoError(t, err)
	use(store)
}

// storedShareKeys returns the keys of name, or nil when it has none.
func storedShareKeys(t *testing.T, name string) (keys *sharecustody.HolderKeys) {
	t.Helper()
	withShareKeyStore(t, nil, func(store *sharecustody.KeyStore) {
		var err error
		if keys, err = store.Keys(t.Context(), name); err != nil {
			require.ErrorIs(t, err, sharecustody.ErrKeysNotFound)
		}
	})
	return keys
}

// TestShareRequest_FilesHoldNoPrivateKey verifies the two files, their mode, and
// that neither they nor the output have a private key.
func TestShareRequest_FilesHoldNoPrivateKey(t *testing.T) {
	for _, backend := range []sharecustody.KeyBackend{sharecustody.KeyBackendSoftware, sharecustody.KeyBackendTPM} {
		t.Run(string(backend), func(t *testing.T) {
			initShareTestBarrier(t)
			tpm := &shareTestKeys{}
			useShareTPM(t, tpm, nil)
			r := requestShare(t, "ops", "key-backend", string(backend))
			require.NoError(t, r.err)

			csr := r.request(t)
			assert.Equal(t, "ops", csr.Subject.CommonName)
			raw, err := os.ReadFile(r.keyPath)
			require.NoError(t, err)
			keys := storedShareKeys(t, "ops")
			require.NotNil(t, keys)
			assert.Equal(t, keys.EnvelopeKey, raw)
			suite, err := qrdb.LookupKEMSuite(keys.Suite)
			require.NoError(t, err)
			_, err = suite.Seal(raw, nil, []byte("share"))
			require.NoError(t, err, "the server can seal to the key in the file")

			var private [][]byte
			withShareKeyStore(t, tpm, func(store *sharecustody.KeyStore) {
				signer, err := store.CertificateSigner(t.Context(), "ops")
				require.NoError(t, err)
				assert.True(t, publicKeysEqual(signer.Public(), csr.PublicKey))
				key, ok := signer.(*ecdsa.PrivateKey)
				require.True(t, ok)
				scalar, err := key.Bytes()
				require.NoError(t, err)
				envelope, err := store.EnvelopeKey(t.Context(), "ops")
				require.NoError(t, err)
				seed, err := envelope.Bytes()
				require.NoError(t, err)
				private = append(private, scalar, seed)
			})
			request, err := os.ReadFile(r.csrPath)
			require.NoError(t, err)
			block, _ := pem.Decode(request)
			for _, place := range [][]byte{request, block.Bytes, raw, []byte(r.out)} {
				assert.NotContains(t, string(place), "PRIVATE KEY")
				for _, secret := range private {
					assert.False(t, bytes.Contains(place, secret))
					assert.NotContains(t, string(place), hex.EncodeToString(secret))
					assert.NotContains(t, string(place), base64.StdEncoding.EncodeToString(secret))
				}
			}
			for _, path := range []string{r.csrPath, r.keyPath} {
				info, err := os.Stat(path)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
				assert.Contains(t, r.out, path)
			}
			assert.Contains(t, r.out, "--encryption-kem "+keys.Suite)
			assert.Contains(t, r.out, keys.Suite+" (hybrid)")
		})
	}
}

// TestShareRequest_KeyBackendFlag verifies where the certificate key is made
// with each backend and without the flag, and that a place that is not there is
// refused and leaves nothing.
func TestShareRequest_KeyBackendFlag(t *testing.T) {
	errBroken := errors.New("the TPM does not answer")
	working := func(t *testing.T) { useShareTPM(t, &shareTestKeys{}, nil) }
	broken := func(t *testing.T) { useShareTPM(t, nil, errBroken) }
	changed := func(t *testing.T) { useShareTPM(t, &shareTestKeys{ready: errBroken}, nil) }

	for _, tc := range []struct {
		name, backend string
		machine       func(*testing.T)
		wantOut       []string
		wantErrs      []error
		wantText      string
	}{
		{name: "default with a TPM", machine: working, wantOut: []string{"in the TPM", "sealed by the TPM"}},
		{name: "default without a TPM", machine: noShareTPM, wantOut: []string{"software, under the barrier"}},
		{name: "default with a TPM that does not open", machine: broken,
			wantErrs: []error{ErrShareTPMUnavailable, errBroken}, wantText: "--key-backend software"},
		{name: "default with a TPM that is not ready", machine: changed,
			wantErrs: []error{ErrShareTPMUnavailable, errBroken}, wantText: "--key-backend software"},
		{name: "tpm", backend: "tpm", machine: working, wantOut: []string{"in the TPM"}},
		{name: "tpm without a TPM", backend: "tpm", machine: noShareTPM,
			wantErrs: []error{ErrShareTPMUnavailable, sharecustody.ErrKeyBackendUnavailable}},
		{name: "software with a TPM", backend: "software", machine: working,
			wantOut: []string{"software, under the barrier", "sealed by the TPM"}},
		{name: "software with a broken TPM", backend: "software", machine: broken,
			wantErrs: []error{ErrShareTPMUnavailable, errBroken}},
		{name: "piv", backend: "piv", machine: noShareTPM, wantOut: []string{"PIV slot 9a in software"}},
		{name: "piv without keys", backend: "piv", machine: func(t *testing.T) {
			noShareTPM(t)
			loadedConfig.PIV.Backend = string(PIVBackendTPM2)
		}, wantErrs: []error{sharecustody.ErrKeyBackendUnavailable, errSharePIVNoKeys}},
		{name: "pkcs11", backend: "pkcs11", machine: func(t *testing.T) {
			noShareTPM(t)
			useShareToken(t, &shareTestToken{})
		}, wantOut: []string{`on the token "test/token", named xkey-share-`}},
		{name: "pkcs11 without a token", backend: "pkcs11", machine: func(t *testing.T) {
			noShareTPM(t)
			loadedConfig.PIV.PKCS11Library = "/usr/lib/a-token.so"
		}, wantErrs: []error{sharecustody.ErrKeyBackendUnavailable, ErrPIVPKCS11TokenRequired}},
		{name: "pkcs11 with PIV slots", backend: "pkcs11", machine: func(t *testing.T) {
			noShareTPM(t)
			useShareToken(t, &fakePIVToken{hasSlots: true})
		}, wantErrs: []error{sharecustody.ErrKeyBackendUnavailable, errShareTokenHasSlots}},
		{name: "unknown", backend: "paper", machine: working, wantErrs: []error{sharecustody.ErrKeyBackendUnknown}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initShareTestBarrier(t)
			tc.machine(t)
			r := requestShare(t, "ops", "key-backend", tc.backend)
			if tc.wantErrs != nil {
				for _, want := range tc.wantErrs {
					require.ErrorIs(t, r.err, want)
				}
				assert.ErrorContains(t, r.err, tc.wantText)
				r.requireNoFiles(t)
				assert.Nil(t, storedShareKeys(t, "ops"))
				return
			}
			require.NoError(t, r.err)
			for _, want := range tc.wantOut {
				assert.Contains(t, r.out, want)
			}
			keys := storedShareKeys(t, "ops")
			require.NotNil(t, keys)
			public, err := x509.ParsePKIXPublicKey(keys.CertificateKey)
			require.NoError(t, err)
			assert.True(t, publicKeysEqual(public, r.request(t).PublicKey))
		})
	}
}

// TestShareRequest_TPMFaultRefusesEveryBackend verifies that no backend goes
// around a TPM that cannot seal the envelope key.
func TestShareRequest_TPMFaultRefusesEveryBackend(t *testing.T) {
	errBroken := errors.New("the TPM does not answer")
	for state, machine := range map[string]func(*testing.T){
		"does not open": func(t *testing.T) { useShareTPM(t, nil, errBroken) },
		"is not ready":  func(t *testing.T) { useShareTPM(t, &shareTestKeys{ready: errBroken}, nil) },
	} {
		for _, backend := range []string{"piv", "pkcs11", "software", ""} {
			t.Run(state+"/"+backend, func(t *testing.T) {
				initShareTestBarrier(t)
				machine(t)
				token := &shareTestToken{}
				if backend == "pkcs11" {
					useShareToken(t, token)
				}
				r := requestShare(t, "ops", "key-backend", backend)
				require.ErrorIs(t, r.err, ErrShareTPMUnavailable)
				require.ErrorIs(t, r.err, errBroken)
				r.requireNoFiles(t)
				assert.Empty(t, r.out)
				assert.Nil(t, storedShareKeys(t, "ops"))
				assert.Empty(t, token.store.keys)
			})
		}
	}
}

// TestFindShareTPM_OnlyAMissingDefaultDeviceIsNoTPM verifies that a configured
// TPM that is missing is a fault.
func TestFindShareTPM_OnlyAMissingDefaultDeviceIsNoTPM(t *testing.T) {
	t.Setenv("TPM_DEVICE_PATH", filepath.Join(t.TempDir(), "no-tpm"))
	tpm := findShareTPM(t.TempDir())
	require.Error(t, tpm.fault)
	assert.NotErrorIs(t, tpm.fault, errShareNoTPM)
	require.NoError(t, tpm.Close())
}

func TestShareRequest_NamedSuiteIsShownWithItsClass(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	const classical = "dhkem-p256"
	r := requestShare(t, "ops", "kem", classical)
	require.NoError(t, r.err)
	assert.Contains(t, r.out, classical+" (classical)")
	assert.Contains(t, r.out, "--encryption-kem "+classical)

	r = requestShare(t, "other", "kem", "no-such-suite")
	require.ErrorIs(t, r.err, ErrShareRequestMake)
	r.requireNoFiles(t)
	assert.Nil(t, storedShareKeys(t, "other"))
}

func TestShareRequest_WithoutABarrierIsRefused(t *testing.T) {
	isolatedBackupHome(t)
	t.Setenv("XKEY_DATA_DIR", "")
	noShareTPM(t)
	r := requestShare(t, "ops")
	require.ErrorIs(t, r.err, sharecustody.ErrShareBarrierRequired)
	r.requireNoFiles(t)
}

// TestShareRequest_SecondRequestIsRefused verifies that the keys of the first
// request stay.
func TestShareRequest_SecondRequestIsRefused(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	require.NoError(t, requestShare(t, "ops").err)
	first := storedShareKeys(t, "ops")

	r := requestShare(t, "ops")
	require.ErrorIs(t, r.err, sharecustody.ErrKeysExist)
	r.requireNoFiles(t)
	assert.Equal(t, first, storedShareKeys(t, "ops"))
}

// TestShareRequest_FailureLeavesNothing verifies the clean-up after a file that
// is there, and after an audit log that fails when all else is done.
func TestShareRequest_FailureLeavesNothing(t *testing.T) {
	initShareTestBarrier(t)
	tpm := &shareTestKeys{}
	useShareTPM(t, tpm, nil)

	taken := filepath.Join(t.TempDir(), "taken")
	require.NoError(t, os.WriteFile(taken, []byte("mine"), 0o600))
	r := requestShare(t, "ops", "encryption-key-file", taken)
	require.ErrorIs(t, r.err, os.ErrExist)
	r.requireNoFiles(t)
	content, err := os.ReadFile(taken)
	require.NoError(t, err)
	assert.Equal(t, "mine", string(content))
	assert.Nil(t, storedShareKeys(t, "ops"))

	errAudit := errors.New("audit log is full")
	previous := newShareAuditLogger
	newShareAuditLogger = func(xkms.StorageBackend, string) shareAuditLogger { return &failingAuditLogger{err: errAudit} }
	t.Cleanup(func() { newShareAuditLogger = previous })
	r = requestShare(t, "ops")
	require.ErrorIs(t, r.err, errAudit)
	r.requireNoFiles(t)
	assert.Empty(t, r.out)
	assert.Nil(t, storedShareKeys(t, "ops"))
	assert.Empty(t, tpm.keys)

	tpm.deleteErr = errors.New("the TPM does not answer")
	r = requestShare(t, "ops")
	require.ErrorIs(t, r.err, ErrShareKeysRemain)
	require.ErrorIs(t, r.err, tpm.deleteErr)
	r.requireNoFiles(t)
}

// TestShareRequest_IsAudited verifies the audit entry of the request and of the
// one use of its certificate key.
func TestShareRequest_IsAudited(t *testing.T) {
	dataDir := initShareTestBarrier(t)
	noShareTPM(t)
	log := captureShareAudit(t)
	require.NoError(t, requestShare(t, "ops").err)
	assert.Contains(t, log.String(), "operation=key_created success=true")
	assert.Contains(t, log.String(), "keyId=ops")
	require.ErrorIs(t, requestShare(t, "ops").err, sharecustody.ErrKeysExist)
	assert.Contains(t, log.String(), "operation=key_created success=false")

	uses := storedKeyUses(t, shareTestPassword, dataDir)
	require.Len(t, uses, 1)
	requireKeyUse(t, uses[0], "software", "share-keys/ops", "sign")
}

// TestShare_EventsAreInTheAuditRecords verifies that a request and a deletion
// are in the records that confirm a write, and not in the log alone.
func TestShare_EventsAreInTheAuditRecords(t *testing.T) {
	dataDir := initShareTestBarrier(t)
	noShareTPM(t)
	require.NoError(t, requestShare(t, "ops").err)
	events := storedShareEvents(t, dataDir, audit.OpKeyCreated)
	require.Len(t, events, 1)
	assert.Equal(t, "success", events[0].Outcome)
	assert.Equal(t, "ops", events[0].Attributes["key_id"])

	cmd, _ := newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.NoError(t, runShareDelete(cmd, []string{"ops"}))
	events = storedShareEvents(t, dataDir, audit.OpKeyDeleted)
	require.Len(t, events, 1)
	assert.Equal(t, sharecustody.KeysPrefix+"ops", events[0].Attributes["key_id"])
}

// TestShareRequest_UnconfirmedEventLeavesNothing makes the storage refuse the
// event at the sink of the audit records, while the log still takes it.
func TestShareRequest_UnconfirmedEventLeavesNothing(t *testing.T) {
	for _, backend := range []string{"tpm", "piv", "pkcs11", "software"} {
		t.Run(backend, func(t *testing.T) {
			initShareTestBarrier(t)
			tpm, token := &shareTestKeys{}, &shareTestToken{}
			useShareTPM(t, tpm, nil)
			if backend == "pkcs11" {
				useShareToken(t, token)
			}
			errFull := errors.New("the storage is full")
			restore := useShareStorage(t, shareTestStorage{putPrefix: audit.BarrierPrefix, putErr: errFull})

			r := requestShare(t, "ops", "key-backend", backend)
			require.ErrorIs(t, r.err, ErrShareRequestMake)
			require.ErrorIs(t, r.err, errFull)
			require.NotErrorIs(t, r.err, ErrShareKeysRemain)
			r.requireNoFiles(t)
			assert.Empty(t, r.out)
			assert.Nil(t, storedShareKeys(t, "ops"))
			assert.Empty(t, tpm.keys)
			assert.Empty(t, token.store.keys)

			restore()
			require.NoError(t, requestShare(t, "ops", "key-backend", backend).err)
		})
	}
}

// closeFunc is a device whose Close is the function.
type closeFunc func() error

func (f closeFunc) Close() error { return f() }

// TestShareRequest_FailedClose verifies that a close that fails is a warning
// once the keys and the files are kept, and part of the error before that.
func TestShareRequest_FailedClose(t *testing.T) {
	errClose := errors.New("the device is gone")
	for _, device := range []string{"the TPM", "the storage"} {
		t.Run(device, func(t *testing.T) {
			initShareTestBarrier(t)
			useShareTPM(t, &shareTestKeys{}, nil)
			restore := func() {}
			if device == "the storage" {
				restore = useShareStorage(t, shareTestStorage{closeErr: errClose})
			} else {
				open := openShareTPM
				openShareTPM = func(dataDir string) (shareTPMKeys, io.Closer, error) {
					keys, _, err := open(dataDir)
					return keys, closeFunc(func() error { return errClose }), err
				}
			}

			dir := t.TempDir()
			r := shareRequest{csrPath: filepath.Join(dir, "holder.csr"), keyPath: filepath.Join(dir, "holder.pub")}
			cmd, out := newShareTestCmd(t, shareRequestCmd, "")
			warnings := &bytes.Buffer{}
			cmd.SetErr(warnings)
			require.NoError(t, cmd.Flags().Set("csr-file", r.csrPath))
			require.NoError(t, cmd.Flags().Set("encryption-key-file", r.keyPath))
			require.NoError(t, runShareRequest(cmd, []string{"ops"}))
			assert.Contains(t, warnings.String(), "Warning:")
			assert.Contains(t, warnings.String(), device)
			assert.Contains(t, warnings.String(), errClose.Error())
			assert.Contains(t, out.String(), "Made the keys")
			assert.NotContains(t, out.String(), "Warning:")
			r.request(t)
			assert.FileExists(t, r.keyPath)

			again := requestShare(t, "ops")
			require.ErrorIs(t, again.err, sharecustody.ErrKeysExist)
			require.ErrorIs(t, again.err, errClose)
			again.requireNoFiles(t)
			assert.Empty(t, again.out)

			restore()
			assert.NotNil(t, storedShareKeys(t, "ops"))
		})
	}
}

// TestShareRequest_PrintedCommandIsQuoted gives the printed command to a shell.
func TestShareRequest_PrintedCommandIsQuoted(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	dir := filepath.Join(t.TempDir(), "the holder's \"files\" $HOME")
	require.NoError(t, os.Mkdir(dir, 0o700))
	csrPath, keyPath := filepath.Join(dir, "holder.csr"), filepath.Join(dir, "holder.pub")
	r := requestShare(t, "ops", "csr-file", csrPath, "encryption-key-file", keyPath)
	require.NoError(t, r.err)

	_, command, found := strings.Cut(r.out, "registers them with:\n")
	require.True(t, found)
	script := "barrier() { printf '%s\\n' \"$@\"; }\n" + command
	args, err := exec.CommandContext(t.Context(), "sh", "-c", script).Output()
	require.NoError(t, err)
	assert.Equal(t, []string{
		"officer", "register", "--csr-file", csrPath, "--encryption-key-file", keyPath,
		"--encryption-kem", storedShareKeys(t, "ops").Suite,
	}, strings.Split(strings.TrimSuffix(string(args), "\n"), "\n"))
}

// TestShareRequest_NameOfInvalidUTF8IsRefused verifies that the refusal keeps no
// key, and that its event does not break the audit records.
func TestShareRequest_NameOfInvalidUTF8IsRefused(t *testing.T) {
	dataDir := initShareTestBarrier(t)
	tpm := &shareTestKeys{}
	useShareTPM(t, tpm, nil)
	r := requestShare(t, "ops\xff")
	require.ErrorIs(t, r.err, sharecustody.ErrInvalidHolding)
	r.requireNoFiles(t)
	assert.Empty(t, tpm.keys)
	assert.Nil(t, storedShareKeys(t, "ops\xff"))

	events := storedShareEvents(t, dataDir, audit.OpKeyCreated)
	require.Len(t, events, 1)
	assert.Equal(t, "ops\uFFFD", events[0].Attributes["key_id"])
}

// TestShareRequest_PIVSlotWithAKeyIsRefused verifies that the key in the slot
// stays, and that another slot can be named.
func TestShareRequest_PIVSlotWithAKeyIsRefused(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	first := requestShare(t, "ops", "key-backend", "piv")
	require.NoError(t, first.err)

	r := requestShare(t, "other", "key-backend", "piv")
	require.ErrorIs(t, r.err, ErrSharePIVSlotTaken)
	r.requireNoFiles(t)
	assert.Nil(t, storedShareKeys(t, "other"))

	r = requestShare(t, "other", "key-backend", "piv", "piv-slot", "9c")
	require.NoError(t, r.err)
	assert.Contains(t, r.out, "PIV slot 9c")
	withSharePIVSlots(t, func(keys sharecustody.CertificateKeys) {
		signer, err := keys.Signer(t.Context(), "/9a")
		require.NoError(t, err)
		assert.True(t, publicKeysEqual(signer.Public(), first.request(t).PublicKey))
	})
}

// changingPIVToken is a token with PIV slots on which another program works:
// beforeList runs before each list of the keys, with the number of the list.
type changingPIVToken struct {
	*fakePIVToken
	lists      int
	beforeList func(list int)
}

func (c *changingPIVToken) ListKeys(ctx context.Context) ([]*xkms.KeyAttributes, error) {
	c.lists++
	if c.beforeList != nil {
		c.beforeList(c.lists)
	}
	return c.fakePIVToken.ListKeys(ctx)
}

func (c *changingPIVToken) DeleteKey(_ context.Context, attrs *xkms.KeyAttributes) error {
	c.listed = slices.DeleteFunc(c.listed, func(key tokenKey) bool { return key.slot == attrs.PIVSlot })
	return nil
}

// TestSharePIVKeys_DeleteKeyOnAToken verifies that only the key of the share is
// deleted, and that a slot without it is not taken for the token of the key.
func TestSharePIVKeys_DeleteKeyOnAToken(t *testing.T) {
	ours, other := newTokenKeyForTest(t, "ours", "9a"), newTokenKeyForTest(t, "other", "9a")
	for name, tc := range map[string]struct {
		before, between, want []tokenKey
		wantErr               error
	}{
		"the key of the share": {before: []tokenKey{ours}},
		"an empty slot":        {wantErr: sharecustody.ErrTokenUnconfirmed},
		"another key":          {before: []tokenKey{other}, want: []tokenKey{other}, wantErr: sharecustody.ErrTokenUnconfirmed},
		"another key since the first look": {before: []tokenKey{ours}, between: []tokenKey{other},
			want: []tokenKey{other}, wantErr: sharecustody.ErrTokenUnconfirmed},
	} {
		t.Run(name, func(t *testing.T) {
			token := &changingPIVToken{fakePIVToken: &fakePIVToken{listed: tc.before, hasSlots: true}}
			token.beforeList = func(list int) {
				if list == 2 && tc.between != nil {
					token.listed = tc.between
				}
			}
			t.Cleanup(newPIVProcess)
			require.NoError(t, startLocalKeyStore(nil, nil, logKeyUse(discardLogger())))
			require.NoError(t, xkms.RegisterServiceBackend(string(PIVBackendPKCS11), token))

			keys := sharePIVKeys{backend: string(PIVBackendPKCS11), token: "test/token"}
			ref := shareKeyRef{token: keys.token, key: "9a"}.String()
			err := keys.DeleteKey(t.Context(), ref, ours.signer.Public())
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}
			require.Len(t, token.listed, len(tc.want))
			for i, key := range tc.want {
				assert.True(t, publicKeysEqual(key.signer.Public(), token.listed[i].signer.Public()))
			}
			if tc.between != nil {
				assert.GreaterOrEqual(t, token.lists, 2, "the key did not change during the deletion")
			}
		})
	}
}

// TestShareRequest_CertificateAuthorityAcceptsTheRequest verifies that the
// authority of go-qrdb signs a request with the default key type.
func TestShareRequest_CertificateAuthorityAcceptsTheRequest(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	r := requestShare(t, "ops")
	require.NoError(t, r.err)
	request, err := os.ReadFile(r.csrPath)
	require.NoError(t, err)

	authority, _ := ceremonytest.NewCA(t, "share-test-ca")
	certificate, err := authority.SignCSR(t.Context(), request, &ceremony.SignCSROptions{
		TenantID:     "system",
		Username:     "alice",
		TrustDomain:  "cluster.test",
		Profile:      "security-officer",
		ValidityDays: 1,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)
	assert.True(t, publicKeysEqual(certificate.PublicKey, r.request(t).PublicKey))
}
