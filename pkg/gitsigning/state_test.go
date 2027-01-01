package gitsigning

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestState_RoundTrip(t *testing.T) {
	home := t.TempDir()
	st, err := loadState(home)
	require.NoError(t, err)
	assert.Empty(t, st.Entries)

	global := &Entry{
		Scope: ScopeGlobal, Key: KeyRef{Scope: "user", Owner: "a", Name: "k", Server: "https://xkms", TLSCAFile: "/ca"},
		PublicKey: "ssh-ed25519 AAAA", Principal: "a@b", AllowedSignersSum: "00",
		Values: []Value{{Name: "commit.gpgsign", Set: "true", Before: []string{"", "false"}}, {Name: "gpg.format", Set: "ssh"}},
	}
	local := &Entry{Scope: ScopeLocal, Repository: "/r/.git", Values: []Value{}}
	require.NoError(t, st.with(global).with(local).save(home))
	info, err := os.Stat(filepath.Join(home, StateFile))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	st, err = loadState(home)
	require.NoError(t, err)
	assert.Equal(t, global, st.entry(ScopeGlobal, ""))
	assert.Equal(t, local, st.entry(ScopeLocal, "/r/.git"))
	assert.Nil(t, st.entry(ScopeLocal, "/other/.git"))

	require.NoError(t, st.without(global).without(local).save(home))
	assert.NoFileExists(t, filepath.Join(home, StateFile))
}

func TestState_AFileThatCannotBeReadIsATypedError(t *testing.T) {
	for name, content := range map[string]string{
		"not yaml":        "\t{",
		"another version": "version: 99\n",
		"an empty entry":  "version: 1\nentries: [null]\n",
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, StateFile)
			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			_, err := loadState(home)
			var bad *FileError
			require.ErrorAs(t, err, &bad)
			assert.Equal(t, path, bad.Path)
		})
	}
}
