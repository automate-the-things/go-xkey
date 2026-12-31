package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
)

// envProbeFile names the file in which a test process started by runEnvProbe
// reports its environment. It has no XKEY_ prefix, because TestMain removes
// those before a test runs. TestMain takes this one with takeEnvProbeFile.
const envProbeFile = "CMD_TEST_ENV_PROBE_FILE"

// envProbeLauncher is the file that runEnvProbe puts beside the report. It
// holds the process ID of the test process that made the directory.
const envProbeLauncher = "launcher.pid"

// envComparedLog is what a test logs after its last assertion on an envProbe.
const envComparedLog = "compared the environment of the test process"

// envProbeReport is the file in which this process reports its environment. It
// is empty unless runEnvProbe started this process.
var envProbeReport string

// takeEnvProbeFile removes envProbeFile from the environment and returns its
// value if runEnvProbe of the parent process made the directory of that file.
// The value a person has set is dropped.
func takeEnvProbeFile() string {
	file := os.Getenv(envProbeFile)
	if err := os.Unsetenv(envProbeFile); err != nil {
		fmt.Fprintf(os.Stderr, "takeEnvProbeFile: removing %s: %v\n", envProbeFile, err)
		return ""
	}
	if file == "" {
		return ""
	}
	launcher, err := os.ReadFile(filepath.Join(filepath.Dir(file), envProbeLauncher))
	if err != nil || string(launcher) != strconv.Itoa(os.Getppid()) {
		return ""
	}
	return file
}

// envProbe is what a test process sees after its TestMain. Env holds only HOME,
// the variables of sudo and the variables TestMain removes, so no other value gets into a file or a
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
	if envProbeReport == "" {
		return false
	}
	dataDir, err := resolveDataDir("")
	require.NoError(t, err)
	probe := envProbe{Env: map[string]string{}, DataDir: dataDir, ConfigDir: config.ConfigDir()}
	for _, variable := range os.Environ() {
		name, value, _ := strings.Cut(variable, "=")
		if name == "HOME" || strings.HasPrefix(name, "SUDO_") || isUserEnv(name) {
			probe.Env[name] = value
		}
	}
	data, err := json.Marshal(probe)
	require.NoError(t, err)
	report, err := os.OpenFile(envProbeReport, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	require.NoError(t, err)
	_, err = report.Write(data)
	require.NoError(t, err)
	require.NoError(t, report.Close())
	return true
}

// runEnvProbe runs the calling test again in a new process of the test binary
// with env, and returns what that process reports.
func runEnvProbe(t *testing.T, binary string, env []string) envProbe {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, envProbeLauncher), []byte(strconv.Itoa(os.Getpid())), 0o600))
	file := filepath.Join(dir, "probe.json")
	child := exec.CommandContext(t.Context(), binary, "-test.run=^"+t.Name()+"$", "-test.count=1")
	child.Env = append(env, envProbeFile+"="+file)
	out, err := child.CombinedOutput()
	require.NoError(t, err, "test process:\n%s", out)
	data, err := os.ReadFile(file)
	require.NoError(t, err, "the test process reported nothing:\n%s", out)
	var probe envProbe
	require.NoError(t, json.Unmarshal(data, &probe))
	return probe
}

// copyTestBinary copies the test binary into a new directory and returns the
// path of the copy. A .xkey-home marker beside the binary comes before HOME, and
// the new directory has none.
func copyTestBinary(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	require.NoError(t, err)
	source, err := os.Open(path)
	require.NoError(t, err)
	defer func() { assert.NoError(t, source.Close()) }()
	binary := filepath.Join(t.TempDir(), filepath.Base(path))
	target, err := os.OpenFile(binary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	require.NoError(t, err)
	_, err = io.Copy(target, source)
	require.NoError(t, errors.Join(err, target.Close()))
	return binary
}

// envOfAPerson returns the environment of this process without the variable that
// marks a process as started by a test.
func envOfAPerson() []string {
	return slices.DeleteFunc(os.Environ(), func(variable string) bool {
		return strings.HasPrefix(variable, testParentEnv+"=")
	})
}

func TestMain_VariablesOfTheUserDoNotApply(t *testing.T) {
	if reportEnvProbe(t) {
		return
	}

	marked := t.TempDir()
	removed := []string{"XKEY_DATA_DIR", "XKEY_HOME", "XDG_CONFIG_HOME", "XKMSD_TLS_KEY"}
	env := append(envOfAPerson(), "HOME="+marked)
	for _, name := range removed {
		env = append(env, name+"="+marked)
	}
	for _, name := range []string{"SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND"} {
		removed = append(removed, name)
		env = append(env, name+"=no-such-account")
	}

	probe := runEnvProbe(t, copyTestBinary(t), env)

	for _, name := range removed {
		_, set := probe.Env[name]
		assert.False(t, set, "%s is still set", name)
	}
	home := probe.Env["HOME"]
	require.True(t, filepath.IsAbs(home), "the home %q is not absolute", home)
	assert.NotEqual(t, marked, home)
	for _, dir := range []string{probe.DataDir, probe.ConfigDir} {
		assert.True(t, strings.HasPrefix(dir, home+string(filepath.Separator)),
			"%q is not in the temporary home %s", dir, home)
	}
	entries, err := os.ReadDir(marked)
	require.NoError(t, err)
	assert.Empty(t, entries, "the test process wrote into the directory of the user")
	assert.NoDirExists(t, home, "the temporary home was not removed")
	t.Log(envComparedLog)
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
		"SUDO_USER":     "no-such-account",
	}
	env := os.Environ()
	for name, value := range given {
		env = append(env, name+"="+value)
	}

	probe := runEnvProbe(t, os.Args[0], env)

	for name, value := range given {
		assert.Equal(t, value, probe.Env[name], name)
	}
	assert.Equal(t, given["XKEY_DATA_DIR"], probe.DataDir)
	t.Log(envComparedLog)
}

func TestMain_ProbeVariableOfTheUserStartsNoProbe(t *testing.T) {
	const content = "a file of the user"
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, []byte(content), 0o600))

	for _, name := range []string{
		"TestMain_VariablesOfTheUserDoNotApply",
		"TestMain_ChildKeepsVariablesOfItsParentTest",
	} {
		t.Run(name, func(t *testing.T) {
			child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+name+"$", "-test.count=1", "-test.v")
			child.Env = append(envOfAPerson(), envProbeFile+"="+file)
			out, err := child.CombinedOutput()
			require.NoError(t, err, "test process:\n%s", out)
			assert.Contains(t, string(out), envComparedLog, "the test skipped its assertions")
			data, err := os.ReadFile(file)
			require.NoError(t, err)
			assert.Equal(t, content, string(data), "the test process wrote to the file of the user")
		})
	}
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
