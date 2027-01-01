package cmd

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestMain keeps t.TempDir() short so unix socket paths fit in sun_path on
// runners with a deep TMPDIR (#2248), and keeps the tests out of the home and
// the data directory of the person who runs them (#97).
func TestMain(m *testing.M) {
	envProbeReport = takeEnvProbeFile()
	code := shortTMPDIR(func() int { return withoutUserEnv(m.Run) })
	if code == 0 {
		code = childExitCode
	}
	os.Exit(code)
}

// childExitCode is the exit status of a test process that a test started as its
// subprocess, if that status is what the test checks. It is used when the tests
// of the subprocess pass.
var childExitCode int

// testParentEnv holds the process ID of the test process that set it. A test
// process whose parent has that ID was started by a test. The name has no XKEY_
// prefix, so clearXKEYEnv leaves it alone.
const testParentEnv = "CMD_TEST_PARENT_PID"

// withoutUserEnv calls run with a new, empty HOME and without the variables
// that lead to the files or the server of the person who runs the tests: every
// XKEY_ and XKMSD_ variable, the XDG base directories, which come before HOME,
// and the variables of sudo, which lead to the home of the account that called
// it. It restores the environment afterwards and returns run's exit code.
//
// No XKEY_ variable from outside is kept, because no test of this package reads
// one: XKEY_BINARY, XKEY_CLI_BIN and XKEY_CLI_BUILD_TAGS steer test/integration.
// XKEY_TEST_SIGPIPE_CHILD, XKEY_TEST_SIGNALLED_SEAL and XKEY_LIVE_PAIRING_* are
// set by a test for the test process it starts. Such a process keeps its whole
// environment: its parent has already removed what came from outside.
//
// GOCACHE, GOMODCACHE and GOPATH need no value here, because no test of this
// package runs the go tool.
func withoutUserEnv(run func() int) int {
	pid := strconv.Itoa(os.Getpid())
	if os.Getenv(testParentEnv) == strconv.Itoa(os.Getppid()) {
		defer setShortEnv(map[string]string{testParentEnv: pid})()
		return run()
	}

	home, err := os.MkdirTemp("", "home")
	if err != nil {
		// Without a home of their own the tests would use the real one.
		fmt.Fprintf(os.Stderr, "withoutUserEnv: creating a home directory: %v\n", err)
		return 1
	}
	defer func() {
		if err := os.RemoveAll(home); err != nil {
			fmt.Fprintf(os.Stderr, "withoutUserEnv: removing %s: %v\n", home, err)
		}
	}()

	vars := map[string]string{"HOME": home, testParentEnv: pid}
	var unset []string
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if isUserEnv(name) {
			vars[name] = ""
			unset = append(unset, name)
		}
	}
	defer setShortEnv(vars)()
	for _, name := range unset {
		if err := os.Unsetenv(name); err != nil {
			fmt.Fprintf(os.Stderr, "withoutUserEnv: removing %s: %v\n", name, err)
			return 1
		}
	}

	return run()
}

// isUserEnv reports whether withoutUserEnv removes the variable name.
func isUserEnv(name string) bool {
	switch name {
	case "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
		"SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND":
		return true
	}
	return strings.HasPrefix(name, "XKEY_") || strings.HasPrefix(name, "XKMSD_")
}

// shortTMPDIR is internal/testtmp.Short for this module, which requires a
// go-xkms release without that package. It makes one short directory
// (/tmp/xkNNNN, or under os.TempDir() when /tmp is unusable), sets TMPDIR to
// it and GOTMPDIR to the runner's temp dir while run executes, then restores both and removes the
// directory. It
// returns run's exit code.
func shortTMPDIR(run func() int) int {
	// t.TempDir() makes its directories under GOTMPDIR when it is set
	// (testing.go: os.MkdirTemp(os.Getenv("GOTMPDIR"), ...)). Pin it to the
	// runner's own temp dir, taken before TMPDIR changes, so test fixtures
	// that must execute never land on /tmp, which may be mounted noexec.
	runnerTmp := os.Getenv("GOTMPDIR")
	if runnerTmp == "" {
		runnerTmp = os.TempDir()
	}

	dir, err := mkdirShortTMPDIR("/tmp")
	if err != nil {
		dir, err = os.MkdirTemp(os.TempDir(), "xk")
		if err != nil {
			fmt.Fprintf(os.Stderr, "shortTMPDIR: creating a short temporary directory: %v\n", err)
			return run()
		}
	}

	// Only TMPDIR (os.TempDir(), used for sockets) points at the short
	// directory.
	restore := setShortEnv(map[string]string{"TMPDIR": dir, "GOTMPDIR": runnerTmp})
	defer func() {
		restore()
		if err := os.RemoveAll(dir); err != nil {
			fmt.Fprintf(os.Stderr, "shortTMPDIR: removing %s: %v\n", dir, err)
		}
	}()

	return run()
}

// setShortEnv sets each variable in vars and returns a func that restores the
// previous values (unsetting those that were unset).
func setShortEnv(vars map[string]string) func() {
	type saved struct {
		val string
		had bool
	}
	prev := make(map[string]saved, len(vars))
	for k, v := range vars {
		old, had := os.LookupEnv(k)
		prev[k] = saved{old, had}
		if err := os.Setenv(k, v); err != nil {
			fmt.Fprintf(os.Stderr, "shortTMPDIR: setting %s: %v\n", k, err)
		}
	}
	return func() {
		for k, s := range prev {
			if s.had {
				_ = os.Setenv(k, s.val)
			} else {
				_ = os.Unsetenv(k)
			}
		}
	}
}

// mkdirShortTMPDIR creates root/xkNNNN with 4 random base-36 characters: 6
// bytes shorter than os.MkdirTemp's suffix, which some socket paths need.
func mkdirShortTMPDIR(root string) (string, error) {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	var lastErr error
	for range 1000 {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		name := []byte("xk")
		for _, c := range b {
			name = append(name, alphabet[int(c)%len(alphabet)])
		}
		dir := filepath.Join(root, string(name))
		err := os.Mkdir(dir, 0o700)
		if err == nil {
			return dir, nil
		}
		lastErr = err
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return "", lastErr
}
