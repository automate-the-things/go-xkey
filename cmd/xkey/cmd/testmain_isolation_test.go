package cmd

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
)

// envProbeFile names the file in which a test process started by runEnvProbe
// reports its environment. It has no XKEY_ prefix, because TestMain removes
// those.
const envProbeFile = "CMD_TEST_ENV_PROBE_FILE"

// envProbe is what a test process sees after its TestMain. Env holds only HOME
// and the variables TestMain removes, so no other value gets into a file or a
// test log.
type envProbe struct {
	Env       map[string]string
	DataDir   string
	ConfigDir string
}

// reportEnvProbe reports the environment of this process if runEnvProbe started
// it, and returns whether it did. It resolves the data directory as a command
// that writes does, which creates it.
func reportEnvProbe(t *testing.T) bool {
	t.Helper()
	file := os.Getenv(envProbeFile)
	if file == "" {
		return false
	}
	dataDir, err := resolveDataDir("")
	require.NoError(t, err)
	probe := envProbe{Env: map[string]string{}, DataDir: dataDir, ConfigDir: config.ConfigDir()}
	for _, variable := range os.Environ() {
		name, value, _ := strings.Cut(variable, "=")
		if name == "HOME" || isUserEnv(name) {
			probe.Env[name] = value
		}
	}
	data, err := json.Marshal(probe)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, data, 0o600))
	return true
}

// runEnvProbe runs the calling test again in a new process with env, and returns
// what that process reports.
func runEnvProbe(t *testing.T, env []string) envProbe {
	t.Helper()
	file := filepath.Join(t.TempDir(), "probe.json")
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	child.Env = append(env, envProbeFile+"="+file)
	out, err := child.CombinedOutput()
	require.NoError(t, err, "test process:\n%s", out)
	data, err := os.ReadFile(file)
	require.NoError(t, err, "the test process reported nothing:\n%s", out)
	var probe envProbe
	require.NoError(t, json.Unmarshal(data, &probe))
	return probe
}

func TestMain_VariablesOfTheUserDoNotApply(t *testing.T) {
	if reportEnvProbe(t) {
		return
	}

	marked := t.TempDir()
	var env []string
	for _, variable := range os.Environ() {
		// Without this variable the process counts as started by a person.
		if !strings.HasPrefix(variable, testParentEnv+"=") {
			env = append(env, variable)
		}
	}
	removed := []string{"XKEY_DATA_DIR", "XKEY_HOME", "XDG_CONFIG_HOME", "XKMSD_TLS_KEY"}
	env = append(env, "HOME="+marked)
	for _, name := range removed {
		env = append(env, name+"="+marked)
	}

	probe := runEnvProbe(t, env)

	for _, name := range removed {
		_, set := probe.Env[name]
		assert.False(t, set, "%s is still set", name)
	}
	assert.NotEqual(t, marked, probe.Env["HOME"])
	for _, dir := range []string{probe.DataDir, probe.ConfigDir} {
		assert.True(t, filepath.IsAbs(dir), "%q is not absolute", dir)
		assert.False(t, dir == marked || strings.HasPrefix(dir, marked+string(filepath.Separator)),
			"%s is in the directory of the user, %s", dir, marked)
	}
	entries, err := os.ReadDir(marked)
	require.NoError(t, err)
	assert.Empty(t, entries, "the test process wrote into the directory of the user")
	assert.NoDirExists(t, probe.Env["HOME"], "the temporary home was not removed")
}

func TestMain_ChildKeepsVariablesOfItsParentTest(t *testing.T) {
	if reportEnvProbe(t) {
		return
	}

	given := map[string]string{
		"HOME":          t.TempDir(),
		"XKEY_HOME":     t.TempDir(),
		"XKEY_DATA_DIR": filepath.Join(t.TempDir(), "data"),
		"XKEY_TEST_ANY": "from the parent",
		"XKMSD_URL":     "https://xkmsd.invalid",
	}
	env := os.Environ()
	for name, value := range given {
		env = append(env, name+"="+value)
	}

	probe := runEnvProbe(t, env)

	for name, value := range given {
		assert.Equal(t, value, probe.Env[name], name)
	}
	assert.Equal(t, given["XKEY_DATA_DIR"], probe.DataDir)
}

func TestWithoutUserEnv_RestoresTheEnvironment(t *testing.T) {
	home := t.TempDir()
	t.Setenv(testParentEnv, "")
	t.Setenv("HOME", home)
	t.Setenv("XKEY_DATA_DIR", home)
	t.Setenv("XKMSD_URL", "")

	code := withoutUserEnv(func() int {
		assert.NotEqual(t, home, os.Getenv("HOME"))
		for _, name := range []string{"XKEY_DATA_DIR", "XKMSD_URL"} {
			_, set := os.LookupEnv(name)
			assert.False(t, set, "%s is still set", name)
		}
		return 7
	})

	assert.Equal(t, 7, code)
	assert.Equal(t, home, os.Getenv("HOME"))
	assert.Equal(t, home, os.Getenv("XKEY_DATA_DIR"))
	value, set := os.LookupEnv("XKMSD_URL")
	assert.True(t, set, "XKMSD_URL was not restored")
	assert.Empty(t, value)
	assert.Empty(t, os.Getenv(testParentEnv))
}
