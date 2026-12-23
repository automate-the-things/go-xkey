// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0)
// for non-commercial use. Commercial licenses are available.
// See LICENSE and LICENSE-COMMERCIAL for details.

package attesttest

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
)

// This file lets a phone survive a restart: its state lives in a directory
// the caller names, written after every change, so a phone stopped at any
// point — even mid-session — starts again as the same device.
//
// Everything saved is a test key made in the test. The point is not to
// protect it but to prove that the desktop reconnects to the SAME phone: same
// Noise identity, same attested key, same pairing record, same credentials.

const (
	// phoneStateFile is the one file the state is written to.
	phoneStateFile = "phone.json"
	phoneDirMode   = 0o700
)

// storedPhone is the on-disk form of a phone.
type storedPhone struct {
	Name string `json:"name"`
	// NoiseKey is the static Noise private key, hex.
	NoiseKey    string                      `json:"noiseKey"`
	DAK         storedKey                   `json:"dak"`
	UVK         *storedKey                  `json:"uvk,omitempty"`
	Paired      *storedPairing              `json:"paired,omitempty"`
	Credentials map[string]storedCredential `json:"credentials,omitempty"`
}

// storedKey is an attested key: PKCS#8 private key and its certificate chain.
type storedKey struct {
	PKCS8 []byte   `json:"pkcs8"`
	Chain [][]byte `json:"chain"`
}

type storedPairing struct {
	Desktop     []byte `json:"desktop"`
	Fingerprint []byte `json:"fingerprint"`
}

type storedCredential struct {
	Algorithm int    `json:"algorithm"`
	PKCS8     []byte `json:"pkcs8"`
}

// NewStoredPhone is NewPhone for a phone whose state lives in dir: a fresh
// Noise identity and the given DAK, written to dir now and again after every
// pairing and every credential change. dir must not already hold a phone.
func NewStoredPhone(t *testing.T, dir string, dak *DAK) *Phone {
	t.Helper()

	_, err := os.Stat(filepath.Join(dir, phoneStateFile))
	require.Truef(t, errors.Is(err, os.ErrNotExist), "%s already holds a phone: start it with LoadPhone", dir)

	p := NewPhone(t, dak)
	p.dir = dir
	require.NoError(t, p.persist())
	return p
}

// LoadPhone starts a phone from the state saved in dir by NewStoredPhone or
// an earlier LoadPhone: the same Noise identity, DAK, UVK, paired desktop and
// credential keys. It keeps saving to dir.
func LoadPhone(t *testing.T, dir string) *Phone {
	t.Helper()

	p, err := loadPhone(dir)
	require.NoError(t, err)
	t.Cleanup(p.staticKey.Destroy)
	return p
}

// Dir is where the phone saves its state, or "" for a phone kept in memory.
func (p *Phone) Dir() string { return p.dir }

func loadPhone(dir string) (*Phone, error) {
	raw, err := os.ReadFile(filepath.Join(dir, phoneStateFile))
	if err != nil {
		return nil, err
	}
	var st storedPhone
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("phone state: %w", err)
	}

	dak, err := st.DAK.load()
	if err != nil {
		return nil, fmt.Errorf("DAK: %w", err)
	}
	var uvk *DAK
	if st.UVK != nil {
		if uvk, err = st.UVK.load(); err != nil {
			return nil, fmt.Errorf("UVK: %w", err)
		}
	}

	creds := make(map[string]*credentialKey, len(st.Credentials))
	for id, c := range st.Credentials {
		key, err := parseECKey(c.PKCS8)
		if err != nil {
			return nil, fmt.Errorf("credential %s: %w", id, err)
		}
		creds[id] = &credentialKey{key: key, algorithm: c.Algorithm}
	}

	noiseKey, err := bootstrap.DecodeNoiseStaticKey([]byte(st.NoiseKey))
	if err != nil {
		return nil, fmt.Errorf("noise key: %w", err)
	}

	p := &Phone{
		DAK:         dak,
		UVK:         uvk,
		Name:        st.Name,
		staticKey:   noiseKey,
		staticPub:   noiseKey.PublicBytes(),
		credentials: creds,
		dir:         dir,
	}
	if st.Paired != nil {
		p.paired = &pairingRecord{desktopPub: st.Paired.Desktop, fingerprint: st.Paired.Fingerprint}
	}
	return p, nil
}

// persist writes the phone's state to its directory, if it has one. The file
// is replaced by rename, so a phone stopped mid-write still has the last
// complete state.
func (p *Phone) persist() error {
	if p.dir == "" {
		return nil
	}

	noiseHex := make([]byte, bootstrap.NoiseHexKeySize)
	if err := bootstrap.EncodeNoiseStaticKey(noiseHex, p.staticKey); err != nil {
		return err
	}
	st := storedPhone{Name: p.Name, NoiseKey: string(noiseHex)}
	clear(noiseHex)

	var err error
	if st.DAK, err = storeKey(p.DAK); err != nil {
		return fmt.Errorf("DAK: %w", err)
	}
	if p.UVK != nil {
		uvk, err := storeKey(p.UVK)
		if err != nil {
			return fmt.Errorf("UVK: %w", err)
		}
		st.UVK = &uvk
	}

	p.mu.Lock()
	if p.paired != nil {
		st.Paired = &storedPairing{Desktop: p.paired.desktopPub, Fingerprint: p.paired.fingerprint}
	}
	st.Credentials = make(map[string]storedCredential, len(p.credentials))
	for id, c := range p.credentials {
		der, err := x509.MarshalPKCS8PrivateKey(c.key)
		if err != nil {
			p.mu.Unlock()
			return err
		}
		st.Credentials[id] = storedCredential{Algorithm: c.algorithm, PKCS8: der}
	}
	p.mu.Unlock()

	raw, err := json.Marshal(&st)
	if err != nil {
		return err
	}
	return writeState(p.dir, raw)
}

// writeState writes the state file, mode 0600, in a directory of mode 0700.
func writeState(dir string, raw []byte) error {
	if err := os.MkdirAll(dir, phoneDirMode); err != nil {
		return err
	}
	if err := os.Chmod(dir, phoneDirMode); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, phoneStateFile+".*") // created 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, phoneStateFile))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func storeKey(d *DAK) (storedKey, error) {
	if d == nil || d.Key == nil {
		return storedKey{}, errors.New("no key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(d.Key)
	if err != nil {
		return storedKey{}, err
	}
	return storedKey{PKCS8: der, Chain: d.Chain}, nil
}

// load rebuilds a DAK, deriving its fingerprint again the way NewDAK does and
// checking the chain's leaf certifies this key.
func (s storedKey) load() (*DAK, error) {
	key, err := parseECKey(s.PKCS8)
	if err != nil {
		return nil, err
	}
	if len(s.Chain) == 0 {
		return nil, errors.New("no certificate chain")
	}
	leaf, err := x509.ParseCertificate(s.Chain[0])
	if err != nil {
		return nil, err
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		return nil, errors.New("leaf certificate does not certify the key")
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki)
	return &DAK{Key: key, Leaf: leaf, Chain: s.Chain, FP: sum[:]}, nil
}

func parseECKey(der []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not an EC key: %T", k)
	}
	return key, nil
}
