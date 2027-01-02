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

package sharecustody

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func newTestKeyStore(t *testing.T, cfg KeyStoreConfig) *KeyStore {
	t.Helper()
	if cfg.Storage == nil {
		cfg.Storage = xkms.NewStorageMemory()
	}
	store, err := NewKeyStore(cfg)
	if err != nil {
		t.Fatalf("NewKeyStore: %v", err)
	}
	return store
}

// requireSigns proves that the certificate key of name is an ECDSA P-256 key
// that signs.
func requireSigns(t *testing.T, store *KeyStore, name string) crypto.Signer {
	t.Helper()
	signer, err := store.CertificateSigner(context.Background(), name)
	if err != nil {
		t.Fatalf("CertificateSigner: %v", err)
	}
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		t.Fatalf("certificate key is %T, want ECDSA P-256", signer.Public())
	}
	digest := sha256.Sum256([]byte("challenge"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil || !ecdsa.VerifyASN1(public, digest[:], signature) {
		t.Fatalf("signature does not verify: %v", err)
	}
	return signer
}

// requireOpens proves that the envelope key of keys opens what was sealed to
// its public form, and returns its private bytes.
func requireOpens(t *testing.T, store *KeyStore, keys *HolderKeys) []byte {
	t.Helper()
	suite, err := qrdb.LookupKEMSuite(keys.Suite)
	if err != nil {
		t.Fatalf("LookupKEMSuite: %v", err)
	}
	sealed, err := suite.Seal(keys.EnvelopeKey, []byte("info"), []byte("share"))
	if err != nil {
		t.Fatalf("Seal to the public envelope key: %v", err)
	}
	private, err := store.EnvelopeKey(context.Background(), keys.Name)
	if err != nil {
		t.Fatalf("EnvelopeKey: %v", err)
	}
	opened, err := suite.Open(private, []byte("info"), sealed)
	if err != nil || string(opened) != "share" {
		t.Fatalf("Open = %q, %v", opened, err)
	}
	raw, err := private.Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	return raw
}

func TestKeys_WithoutATPMAreUnderTheBarrier(t *testing.T) {
	ctx := context.Background()
	storage := xkms.NewStorageMemory()
	store := newTestKeyStore(t, KeyStoreConfig{Storage: storage})
	keys, err := store.Make(ctx, "ops", "", "")
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	if keys.KeyBackend != KeyBackendSoftware || keys.EnvelopeSealed {
		t.Fatalf("keys = %+v, want both under the barrier", keys)
	}
	requireSigns(t, store, "ops")
	private := requireOpens(t, store, keys)

	shown, err := json.Marshal(keys)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	encoded, err := json.Marshal(private)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if bytes.Contains(shown, bytes.Trim(encoded, `"`)) || strings.Contains(fmt.Sprintf("%+v", keys), fmt.Sprintf("%v", private)) {
		t.Fatal("the shown form of the keys has the private envelope key")
	}

	// The keys are not holdings: the list of the holdings stays clean.
	holdings, err := NewBackendShareStore(storage, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	if list, err := holdings.List(ctx); err != nil || len(list) != 0 {
		t.Fatalf("List() = %v, %v, want none", list, err)
	}
}

func TestKeys_SecondRequestForANameIsRefused(t *testing.T) {
	ctx := context.Background()
	store := newTestKeyStore(t, KeyStoreConfig{})
	if _, err := store.Make(ctx, "ops", KeyBackendSoftware, ""); err != nil {
		t.Fatalf("Make: %v", err)
	}
	first := requireSigns(t, store, "ops").Public().(*ecdsa.PublicKey)
	if _, err := store.Make(ctx, "ops", KeyBackendSoftware, ""); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("second Make = %v, want ErrKeysExist", err)
	}
	if !first.Equal(requireSigns(t, store, "ops").Public()) {
		t.Fatal("the refused request changed the certificate key")
	}
	if err := store.Delete(ctx, "ops"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.CertificateSigner(ctx, "ops"); !errors.Is(err, ErrKeysNotFound) {
		t.Fatalf("CertificateSigner after Delete = %v, want ErrKeysNotFound", err)
	}
}

// TestKeys_NameOfInvalidUTF8IsRefused verifies that no key is made for a name
// that a stored record cannot hold.
func TestKeys_NameOfInvalidUTF8IsRefused(t *testing.T) {
	ctx := context.Background()
	storage := xkms.NewStorageMemory()
	store := newTestKeyStore(t, KeyStoreConfig{Storage: storage})
	var field *HoldingFieldError
	if _, err := store.Make(ctx, "ops\xff", KeyBackendSoftware, ""); !errors.As(err, &field) || field.Field != "name" {
		t.Fatalf("Make = %v, want an error about the name", err)
	}
	stored, err := storage.List(ctx, "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(stored) != 0 {
		t.Fatalf("a refused request left %d entries", len(stored))
	}
}

// caselessStorage takes keys that differ only in case for the same key, as a
// file system can do.
type caselessStorage struct{ xkms.StorageBackend }

func (s caselessStorage) Get(ctx context.Context, key string) ([]byte, error) {
	return s.StorageBackend.Get(ctx, strings.ToLower(key))
}

func (s caselessStorage) Exists(ctx context.Context, key string) (bool, error) {
	return s.StorageBackend.Exists(ctx, strings.ToLower(key))
}

func (s caselessStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	return s.StorageBackend.PutIfAbsent(ctx, strings.ToLower(key), value)
}

func (s caselessStorage) Delete(ctx context.Context, key string) error {
	return s.StorageBackend.Delete(ctx, strings.ToLower(key))
}

// TestKeys_NamesThatDifferInCaseKeepSeparateKeys verifies that neither name uses
// or deletes the keys of the other. Storage that cannot keep two names apart
// refuses the second one.
func TestKeys_NamesThatDifferInCaseKeepSeparateKeys(t *testing.T) {
	ctx := context.Background()
	files, err := xkms.NewFileStorageBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStorageBackend: %v", err)
	}
	for name, storage := range map[string]xkms.StorageBackend{
		"memory":   xkms.NewStorageMemory(),
		"files":    files,
		"caseless": caselessStorage{xkms.NewStorageMemory()},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestKeyStore(t, KeyStoreConfig{Storage: storage})
			lower, err := store.Make(ctx, "ops", KeyBackendSoftware, "")
			if err != nil {
				t.Fatalf("Make(ops): %v", err)
			}
			upper, err := store.Make(ctx, "OPS", KeyBackendSoftware, "")
			if err != nil {
				t.Fatalf("Make(OPS): %v", err)
			}
			if bytes.Equal(lower.CertificateKey, upper.CertificateKey) || bytes.Equal(lower.EnvelopeKey, upper.EnvelopeKey) {
				t.Fatal("the two names share a key")
			}
			if err := store.Delete(ctx, "OPS"); err != nil {
				t.Fatalf("Delete(OPS): %v", err)
			}
			requireSigns(t, store, "ops")
			requireOpens(t, store, lower)
		})
	}

	// The stored keys of these two names differ in case alone.
	store := newTestKeyStore(t, KeyStoreConfig{Storage: caselessStorage{xkms.NewStorageMemory()}})
	first, err := store.Make(ctx, "opf", KeyBackendSoftware, "")
	if err != nil {
		t.Fatalf("Make(opf): %v", err)
	}
	if !strings.EqualFold(keysKey("opf"), keysKey("opL")) {
		t.Fatal("the stored keys do not differ in case alone")
	}
	if _, err := store.Make(ctx, "opL", KeyBackendSoftware, ""); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("Make(opL) = %v, want ErrKeysExist", err)
	}
	if err := store.Delete(ctx, "opL"); !errors.Is(err, ErrKeysUnreadable) {
		t.Fatalf("Delete(opL) = %v, want ErrKeysUnreadable", err)
	}
	requireOpens(t, store, first)
}

func TestKeys_NamedBackendThatIsNotThereIsRefused(t *testing.T) {
	ctx := context.Background()
	store := newTestKeyStore(t, KeyStoreConfig{})
	for _, backend := range []KeyBackend{KeyBackendTPM, KeyBackendPIV, KeyBackendPKCS11} {
		if _, err := store.Make(ctx, "ops", backend, ""); !errors.Is(err, ErrKeyBackendUnavailable) {
			t.Fatalf("Make in %s = %v, want ErrKeyBackendUnavailable", backend, err)
		}
	}
	if _, err := store.CertificateSigner(ctx, "ops"); !errors.Is(err, ErrKeysNotFound) {
		t.Fatalf("a refused request left keys: %v", err)
	}
}

// oneKeyToken holds one certificate key, and answers a deletion with deleteErr.
type oneKeyToken struct {
	key       *ecdsa.PrivateKey
	deleteErr error
}

func (o *oneKeyToken) MakeKey(ctx context.Context) (string, crypto.Signer, error) {
	signer, err := o.Signer(ctx, "")
	return "token/key", signer, err
}

func (o *oneKeyToken) Signer(context.Context, string) (crypto.Signer, error) { return o.key, nil }

func (o *oneKeyToken) DeleteKey(context.Context, string, crypto.PublicKey) error { return o.deleteErr }

// TestKeys_UnconfirmedTokenKeepsTheRecord verifies that the record of a key is
// there until the token that holds the key has deleted it.
func TestKeys_UnconfirmedTokenKeepsTheRecord(t *testing.T) {
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	token := &oneKeyToken{key: key, deleteErr: ErrTokenUnconfirmed}
	store := newTestKeyStore(t, KeyStoreConfig{Devices: map[KeyBackend]CertificateKeys{KeyBackendPKCS11: token}})
	if _, err := store.Make(ctx, "ops", KeyBackendPKCS11, ""); err != nil {
		t.Fatalf("Make: %v", err)
	}
	if err := store.Delete(ctx, "ops"); !errors.Is(err, ErrTokenUnconfirmed) {
		t.Fatalf("Delete = %v, want ErrTokenUnconfirmed", err)
	}
	requireSigns(t, store, "ops")

	token.deleteErr = nil
	if err := store.Delete(ctx, "ops"); err != nil {
		t.Fatalf("Delete on the token of the key: %v", err)
	}
	if _, err := store.Keys(ctx, "ops"); !errors.Is(err, ErrKeysNotFound) {
		t.Fatalf("Keys after Delete = %v, want ErrKeysNotFound", err)
	}
}

func TestKeys_DefaultSuiteIsHybrid(t *testing.T) {
	keys, err := newTestKeyStore(t, KeyStoreConfig{}).Make(context.Background(), "ops", "", "")
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	if !IsHybridSuite(keys.Suite) || !slices.Contains(qrdb.KEMSuiteNames(), keys.Suite) {
		t.Fatalf("default suite %q is not a hybrid suite of go-qrdb", keys.Suite)
	}
}

func TestKeys_EachSuiteOpensItsEnvelope(t *testing.T) {
	store := newTestKeyStore(t, KeyStoreConfig{})
	for _, suite := range EnvelopeSuites() {
		keys, err := store.Make(context.Background(), suite, "", suite)
		if err != nil {
			t.Fatalf("Make with %s: %v", suite, err)
		}
		requireOpens(t, store, keys)
	}
}

// fipsChildEnv marks the process that TestKeys_FIPSBuildUsesAListedSuite
// starts in FIPS mode.
const fipsChildEnv = "XKEY_SHARECUSTODY_FIPS_CHILD"

func TestKeys_FIPSBuildUsesAListedSuite(t *testing.T) {
	if os.Getenv(fipsChildEnv) == "" {
		child := exec.Command(os.Args[0], "-test.run=^TestKeys_FIPSBuildUsesAListedSuite$", "-test.count=1")
		child.Env = append(os.Environ(), "GODEBUG=fips140=on", fipsChildEnv+"=1")
		if out, err := child.CombinedOutput(); err != nil {
			t.Fatalf("in FIPS mode: %v\n%s", err, out)
		}
		return
	}

	ctx := context.Background()
	store := newTestKeyStore(t, KeyStoreConfig{})
	keys, err := store.Make(ctx, "ops", "", "")
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	if keys.Suite != qrdb.KEMP256 || IsHybridSuite(keys.Suite) || !slices.Contains(EnvelopeSuites(), keys.Suite) {
		t.Fatalf("default suite = %q of %v, want %s", keys.Suite, EnvelopeSuites(), qrdb.KEMP256)
	}
	requireOpens(t, store, keys)
	if slices.Contains(EnvelopeSuites(), qrdb.KEMMLKEM768X25519) {
		t.Fatal("a suite that is not approved is offered")
	}
	if _, err := store.Make(ctx, "other", "", qrdb.KEMMLKEM768X25519); err == nil {
		t.Fatal("a suite that is not approved was accepted")
	}
}
