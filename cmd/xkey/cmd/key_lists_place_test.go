package cmd

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// lineWith returns the only line of out that contains part.
func lineWith(t *testing.T, out, part string) string {
	t.Helper()
	var found []string
	for line := range strings.Lines(out) {
		if strings.Contains(line, part) {
			found = append(found, strings.TrimSpace(line))
		}
	}
	require.Len(t, found, 1, "lines with %q in:\n%s", part, out)
	return found[0]
}

// TestKeyLists_ShowThePlaceOfEachKey checks that a list of keys shows the place
// the record of each key names, whatever the configured default is, and that a
// record without a place is shown as unknown.
func TestKeyLists_ShowThePlaceOfEachKey(t *testing.T) {
	t.Run("SSH, each record names its own place", func(t *testing.T) {
		var out bytes.Buffer
		printSSHKeyList(&out, []*sshsdk.Key{
			{Scope: "user", Owner: "alice", Name: "chip", Algorithm: "ecdsa-p256", Fingerprint: "SHA256:a", Backend: "tpm2"},
			{Scope: "user", Owner: "alice", Name: "token", Algorithm: "rsa", Fingerprint: "SHA256:b", Backend: "pkcs11"},
			{Scope: "user", Owner: "alice", Name: "old", Algorithm: "ed25519", Fingerprint: "SHA256:c"},
		})
		assert.Equal(t, "user/alice/chip  ecdsa-p256  SHA256:a  place: tpm2", lineWith(t, out.String(), "/chip"))
		assert.Equal(t, "user/alice/token  rsa  SHA256:b  place: pkcs11", lineWith(t, out.String(), "/token"))
		assert.Equal(t, "user/alice/old  ed25519  SHA256:c  place: unknown", lineWith(t, out.String(), "/old"))
	})

	t.Run("SSH, the default changed after the key was made", func(t *testing.T) {
		withBarrierSSHStore(t)
		t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
		_, err := runSSHTestCmd(t, runSSHKeysGenerate, map[string]string{
			"scope": "user", "owner": "alice", "name": "laptop", "backend": "software",
		})
		require.NoError(t, err)
		loadedConfig.Backend.Default = "tpm2"

		out, err := runSSHTestCmd(t, runSSHKeysList, nil)
		require.NoError(t, err)
		assert.True(t, strings.HasSuffix(lineWith(t, out, "user/alice/laptop"), "  place: software"), out)
	})

	t.Run("PIV, the record names no place", func(t *testing.T) {
		withFilePIVStorage(t)
		storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
		require.NoError(t, err)
		require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, pivTestCert(t, "auth-cert")))
		require.NoError(t, storage.Close())

		for _, backend := range []PIVBackendType{PIVBackendSoftware, PIVBackendTPM2} {
			loadedConfig.PIV.Backend = string(backend)
			out, err := runDetached(t, runPIVList)
			require.NoError(t, err)
			assert.Equal(t, "Key Place:   unknown", lineWith(t, out, "Key Place:"),
				"the default %q is not the place of the key", backend)
		}
	})
}
