package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestShortTMPDIR_socket_path_fits_under_a_deep_TMPDIR mirrors
// internal/testtmp's test for this module, which cannot import it (#2248).
func TestShortTMPDIR_socket_path_fits_under_a_deep_TMPDIR(t *testing.T) {
	deep := deepRunnerTempDir(t)
	t.Setenv("TMPDIR", deep)

	var short, sock string
	code := shortTMPDIR(func() int {
		short = os.TempDir()
		sock = filepath.Join(short, "x/agent.sock")
		return 0
	})

	if code != 0 {
		t.Fatalf("shortTMPDIR returned %d, want 0", code)
	}
	if len(sock) >= 104 {
		t.Fatalf("socket path %q is %d bytes, want under 104", sock, len(sock))
	}
	if got := os.Getenv("TMPDIR"); got != deep {
		t.Fatalf("TMPDIR after shortTMPDIR = %q, want %q restored", got, deep)
	}
	if short == deep {
		t.Fatalf("shortTMPDIR kept the deep TMPDIR %q for the run", deep)
	}
	if _, err := os.Stat(short); !os.IsNotExist(err) {
		t.Fatalf("short directory %q still exists after shortTMPDIR (stat err %v)", short, err)
	}
}

// t.TempDir() uses GOTMPDIR before TMPDIR. The short directory is for
// sockets only, so GOTMPDIR keeps t.TempDir() on the runner's temp dir.
func TestShortTMPDIR_t_TempDir_stays_on_the_runners_temp_dir(t *testing.T) {
	for _, gotmpdirSet := range []bool{true, false} {
		t.Run(fmt.Sprintf("GOTMPDIR set=%v", gotmpdirSet), func(t *testing.T) {
			deep := deepRunnerTempDir(t)
			t.Setenv("TMPDIR", deep)
			if gotmpdirSet {
				t.Setenv("GOTMPDIR", deep)
			} else {
				t.Setenv("GOTMPDIR", "")
				require.NoError(t, os.Unsetenv("GOTMPDIR"))
			}

			// Executable fixtures (a runuser stand-in on PATH) live under
			// t.TempDir(): it must stay on the runner's temp dir, which may
			// be the only one not mounted noexec. Socket fixtures still fit.
			var exe, sock string
			shortTMPDIR(func() int {
				exe = t.TempDir()
				sock = filepath.Join(privateTempDir(t), "test-barrier-serve.sock")
				return 0
			})

			if !strings.HasPrefix(exe, deep+string(filepath.Separator)) {
				t.Errorf("t.TempDir() under shortTMPDIR = %q, want it under the runner's %q", exe, deep)
			}
			if len(sock) > maxTestSocketPathLen {
				t.Errorf("socket path %q is %d bytes, want at most %d", sock, len(sock), maxTestSocketPathLen)
			}
			if got := os.Getenv("TMPDIR"); got != deep {
				t.Errorf("TMPDIR after shortTMPDIR = %q, want %q restored", got, deep)
			}
			if got, had := os.LookupEnv("GOTMPDIR"); had != gotmpdirSet || (gotmpdirSet && got != deep) {
				t.Errorf("GOTMPDIR after shortTMPDIR = %q (set %v), want it restored", got, had)
			}
		})
	}
}

// deepRunnerTempDir makes this test's own long directory under
// os.TempDir(), standing in for a CI runner's temp dir, and removes only it.
func deepRunnerTempDir(t *testing.T) string {
	t.Helper()
	deep, err := os.MkdirTemp(os.TempDir(), "a-deep-runner-work-directory-like-home-runner-_work-_temp-"+strings.Repeat("x", 40))
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(deep) })
	if len(deep) <= 90 {
		t.Fatalf("deep directory %q is only %d bytes", deep, len(deep))
	}
	return deep
}

func TestShortTMPDIR_returns_the_run_exit_code(t *testing.T) {
	if got := shortTMPDIR(func() int { return 3 }); got != 3 {
		t.Fatalf("shortTMPDIR returned %d, want 3", got)
	}
}
