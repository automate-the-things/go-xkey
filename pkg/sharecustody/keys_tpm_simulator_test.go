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

package sharecustody

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-tpm/tpm2"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// newBareTestTPM opens a new simulator without a Platform SRK. The process can
// have one simulator at a time: a second one waits until the test that opened
// the first has ended.
func newBareTestTPM(t *testing.T) (*TPMKeys, *localtpm.Device, string) {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	device, err := localtpm.OpenDevice(localtpm.DeviceParams{DataDir: dir, UseSimulator: true, Logger: logger})
	if err != nil {
		t.Fatalf("OpenDevice: %v", err)
	}
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := device.TPM().Provision(nil); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	return NewTPMKeys(device, logger), device, dir
}

func newTestTPM(t *testing.T) (*TPMKeys, *localtpm.Device, string) {
	t.Helper()
	keys, device, dir := newBareTestTPM(t)
	cfg := xkms.DefaultTPMConfig
	if err := xkmstest.EnrollPlatformSRK(device.TPM(), &cfg); err != nil {
		t.Fatalf("EnrollPlatformSRK: %v", err)
	}
	if err := keys.Ready(); err != nil {
		t.Fatalf("Ready: %v", err)
	}
	return keys, device, dir
}

func filesUnder(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}
	return files
}

func newTPMKeyStore(t *testing.T, keys *TPMKeys) (*KeyStore, xkms.StorageBackend) {
	t.Helper()
	storage := xkms.NewStorageMemory()
	return newTestKeyStore(t, KeyStoreConfig{
		Storage: storage,
		Devices: map[KeyBackend]CertificateKeys{KeyBackendTPM: keys},
		Sealer:  keys,
	}), storage
}

func TestKeys_CertificateKeyStaysInTheTPM(t *testing.T) {
	ctx := context.Background()
	keys, device, dir := newTestTPM(t)
	store, _ := newTPMKeyStore(t, keys)
	before := filesUnder(t, dir)

	made, err := store.Make(ctx, "alice", "", "")
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	if made.KeyBackend != KeyBackendTPM || made.KeyRef == "" {
		t.Fatalf("the certificate key is in %q as %q, want the TPM", made.KeyBackend, made.KeyRef)
	}
	requireSigns(t, store, "alice")
	record, err := store.load(ctx, "alice")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(record.CertificatePrivate) != 0 {
		t.Fatal("the record has a private certificate key")
	}

	blob, err := device.Keys().Get(tpmKeyAttrs(made.KeyRef), xkms.FSExtension(".pub"))
	if err != nil {
		t.Fatalf("public area: %v", err)
	}
	public, err := tpm2.Unmarshal[tpm2.TPMTPublic](blob)
	if err != nil {
		t.Fatalf("public area: %v", err)
	}
	attributes := public.ObjectAttributes
	if !attributes.FixedTPM || !attributes.FixedParent || !attributes.SensitiveDataOrigin {
		t.Errorf("the key can leave the TPM: %+v", attributes)
	}
	if !attributes.SignEncrypt || attributes.Decrypt {
		t.Errorf("the key is not for signatures only: %+v", attributes)
	}

	if err := store.Delete(ctx, "alice"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if after := filesUnder(t, dir); !slices.Equal(before, after) {
		t.Errorf("the key store of the TPM keeps %v after the delete, had %v", after, before)
	}
}

func TestKeys_EnvelopeKeyIsSealedByTheTPM(t *testing.T) {
	ctx := context.Background()
	var sealed []byte
	var binding []byte

	t.Run("this TPM", func(t *testing.T) {
		keys, _, dir := newTestTPM(t)
		store, _ := newTPMKeyStore(t, keys)
		before := filesUnder(t, dir)

		for _, suite := range EnvelopeSuites() {
			// The certificate key is not in the TPM, so a new file in the key
			// store would be a sealed key.
			made, err := store.Make(ctx, suite, KeyBackendSoftware, suite)
			if err != nil {
				t.Fatalf("Make with %s: %v", suite, err)
			}
			raw := requireOpens(t, store, made)
			record, err := store.load(ctx, suite)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if !record.EnvelopeSealed {
				t.Fatalf("the envelope key of %s is not sealed", suite)
			}
			var object xkms.SealedData
			if err := json.Unmarshal(record.EnvelopePrivate, &object); err != nil {
				t.Fatalf("the sealed form of %s: %v", suite, err)
			}
			if len(object.TPMPublic) == 0 || len(object.TPMPrivate) == 0 {
				t.Fatalf("the sealed form of %s is not an object of the TPM", suite)
			}
			for _, part := range [][]byte{object.TPMPublic, object.TPMPrivate, object.Ciphertext} {
				if bytes.Contains(part, raw) {
					t.Errorf("the record of %s has the private envelope key in the clear", suite)
				}
			}
			sealed, binding = record.EnvelopePrivate, sealContext(&record.HolderKeys)
		}
		if after := filesUnder(t, dir); !slices.Equal(before, after) {
			t.Errorf("the key store of the TPM has %v, had %v before the seal", after, before)
		}
		if _, err := keys.Unseal(ctx, sealed, []byte("another holding")); !errors.Is(err, xkms.ErrSealedDataAuthentication) {
			t.Errorf("Unseal for another holding = %v", err)
		}
	})

	t.Run("another TPM", func(t *testing.T) {
		keys, _, _ := newTestTPM(t)
		if _, err := keys.Unseal(ctx, sealed, binding); err == nil {
			t.Error("another TPM opens the sealed envelope key")
		}
	})
}

func TestKeys_TPMWithoutAPlatformSRKIsRefused(t *testing.T) {
	keys, _, _ := newBareTestTPM(t)
	if err := keys.Ready(); !errors.Is(err, ErrTPMNoPlatformSRK) {
		t.Errorf("Ready = %v", err)
	}
	store, storage := newTPMKeyStore(t, keys)
	if _, err := store.Make(context.Background(), "alice", KeyBackendTPM, ""); !errors.Is(err, ErrTPMNoPlatformSRK) {
		t.Errorf("Make = %v", err)
	}
	if exists, err := storage.Exists(context.Background(), keysKey("alice")); exists || err != nil {
		t.Errorf("a record stays: %v, %v", exists, err)
	}
	if err := keys.DeleteKey(context.Background(), tpmKeyPrefix+"gone", nil); err != nil {
		t.Errorf("DeleteKey of a key that is not there: %v", err)
	}
}
