package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// fakeAWSKeyHolder stands in for the hardware that holds one key.
type fakeAWSKeyHolder struct {
	key *oidc.DPoPKey
	ref string
}

// heldAWSProofKey signs with a key whose type does not show that it is a
// software key.
type heldAWSProofKey struct{ aws.ProofKey }

func newFakeAWSKeyHolder(t *testing.T) *fakeAWSKeyHolder {
	t.Helper()
	key, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	return &fakeAWSKeyHolder{key: key, ref: "held-key-1"}
}

func (h *fakeAWSKeyHolder) Kind() aws.KeyKind { return aws.KeyKindTPM }

func (h *fakeAWSKeyHolder) held() *aws.HeldKey {
	return &aws.HeldKey{Key: heldAWSProofKey{h.key}, PublicKey: &h.key.PrivateKey.PublicKey}
}

func (h *fakeAWSKeyHolder) LoginKey(context.Context) (*aws.HeldKey, string, error) {
	return h.held(), h.ref, nil
}

func (h *fakeAWSKeyHolder) RefreshKey(_ context.Context, ref string) (*aws.HeldKey, error) {
	if ref != h.ref {
		return nil, &aws.KeyUnavailableError{Kind: h.Kind()}
	}
	return h.held(), nil
}

// putRawAWSSession writes session to a new store without the checks of Save,
// as another program could, and returns the store's directory.
func putRawAWSSession(t *testing.T, session AWSStoredSession) string {
	t.Helper()
	raw, err := json.Marshal(session)
	require.NoError(t, err)
	store := filepath.Join(t.TempDir(), "session")
	backend, err := xkms.NewFileStorageBackend(store)
	require.NoError(t, err)
	require.NoError(t, backend.Put(context.Background(), awsSessionStoreKey, raw))
	return store
}

// errWorkerRefreshes is the error of a worker that took the session it should
// refuse.
var errWorkerRefreshes = errors.New("the worker went into its refresh loop instead of refusing the session, and was stopped")

// runRefusedAWSWorker runs the background worker on the session in store and
// returns the error it stops with. A worker that starts to refresh instead
// fails the test.
func runRefusedAWSWorker(t *testing.T, store string) error {
	t.Helper()
	refusal, err := refusedAWSWorker(t, store)
	require.NoError(t, err, "waiting for the worker to refuse the session")
	return refusal
}

// refusedAWSWorker is runRefusedAWSWorker, but returns as err why there is no
// refusal.
func refusedAWSWorker(t *testing.T, store string) (refusal, err error) {
	t.Helper()
	dir := t.TempDir()
	cmd, _ := awsTestCmd(t)
	cmd.Flags().String("provider-name", "", "")
	for flag, value := range map[string]string{
		"region":           "us-east-1",
		"profile":          "dev",
		"output":           "aws-credentials",
		"credentials-file": filepath.Join(dir, "credentials"),
		"session-store":    store,
		"log-file":         filepath.Join(dir, "worker.log"),
		"auto-refresh":     "1",
	} {
		require.NoError(t, cmd.Flags().Set(flag, value), "--%s", flag)
	}

	stop := make(chan struct{})
	previous := refreshLoopStop
	refreshLoopStop = stop
	defer func() { refreshLoopStop = previous }()

	done := make(chan error, 1)
	go func() { done <- runAWSBackgroundWorker(cmd, nil) }()
	defer close(stop) // for a worker that reaches the loop after the limit
	return refusalWithin(waitLimitOf(t), stop, done)
}

// refusalWithin waits for the result of a worker that should end before its
// refresh loop. Only that loop receives from stop, so a send that succeeds
// shows that the worker is in the loop, and stops it there. refusalWithin then
// waits for the end of the worker before it returns errWorkerRefreshes.
func refusalWithin(limit time.Duration, stop chan<- struct{}, done <-chan error) (refusal, err error) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case refusal = <-done:
		return refusal, nil
	case stop <- struct{}{}:
		result, ended := receiveBefore(timer.C, done)
		if !ended {
			result = fmt.Errorf("the end of the stopped worker: %w (%s)", errWaitLimit, limit)
		}
		return nil, errors.Join(errWorkerRefreshes, result)
	case <-timer.C:
		// On a busy machine the result can be there as well.
		select {
		case refusal = <-done:
			return refusal, nil
		default:
			return nil, fmt.Errorf("%w (%s)", errWaitLimit, limit)
		}
	}
}

func TestRefusalWithin_WaitsForTheEndOfAWorkerThatRefreshes(t *testing.T) {
	errWorker := errors.New("made-up failure at the end of the worker")
	stop, done := make(chan struct{}), make(chan error, 1)
	ended := false // no lock: the race detector sees a return before the end
	go func() {
		<-stop
		time.Sleep(30 * time.Millisecond)
		ended = true
		done <- errWorker
	}()
	_, err := refusalWithin(waitWithoutDeadline, stop, done)
	assert.True(t, ended, "the worker has ended")
	require.ErrorIs(t, err, errWorkerRefreshes)
	require.ErrorIs(t, err, errWorker)
}

func TestRefusalWithin_FailsClearlyAtItsLimit(t *testing.T) {
	_, err := refusalWithin(30*time.Millisecond, make(chan struct{}), make(chan error))
	require.ErrorIs(t, err, errWaitLimit)
	require.NotErrorIs(t, err, errWorkerRefreshes)

	stop := make(chan struct{}, 1) // takes the stop, but no worker ends
	_, err = refusalWithin(30*time.Millisecond, stop, make(chan error))
	require.ErrorIs(t, err, errWorkerRefreshes)
	require.ErrorIs(t, err, errWaitLimit)
}

// TestRefusedAWSWorker_StopsAWorkerThatRefreshes runs the real worker on a
// session that it takes.
func TestRefusedAWSWorker_StopsAWorkerThatRefreshes(t *testing.T) {
	provider := awstest.NewProvider(t)
	withAWSTokenEndpoint(t, provider.TokenEndpoint())

	refusal, err := refusedAWSWorker(t, putRawAWSSession(t, newAWSProviderSession(t, provider)))

	require.NoError(t, refusal)
	require.ErrorIs(t, err, errWorkerRefreshes)
	require.NotErrorIs(t, err, errWaitLimit)
}

// TestRunAWSBackgroundWorker_HardwareSessionWithoutItsHolderIsRefused also
// gives each session a usable software key, which the worker must not use.
func TestRunAWSBackgroundWorker_HardwareSessionWithoutItsHolderIsRefused(t *testing.T) {
	for _, kind := range []aws.KeyKind{aws.KeyKindTPM, aws.KeyKindPhone} {
		for _, withPEM := range []bool{false, true} {
			name := string(kind)
			if withPEM {
				name += " with a software key"
			}
			t.Run(name, func(t *testing.T) {
				provider := awstest.NewProvider(t)
				withAWSTokenEndpoint(t, provider.TokenEndpoint())
				session := newAWSProviderSession(t, provider)
				session.DPoPKeyKind = string(kind)
				session.DPoPKeyRef = "held-key-1"
				if !withPEM {
					session.DPoPKeyPEM = ""
				}

				err := runRefusedAWSWorker(t, putRawAWSSession(t, session))

				var unavailable *aws.KeyUnavailableError
				require.ErrorAs(t, err, &unavailable)
				assert.Equal(t, kind, unavailable.Kind)
				assert.Empty(t, provider.Requests())
			})
		}
	}
}

func TestRunAWSBackgroundWorker_UnknownKeyKindRefused(t *testing.T) {
	for _, kind := range []string{"yubikey", "Software", " software", "TPM"} {
		t.Run(kind, func(t *testing.T) {
			provider := awstest.NewProvider(t)
			withAWSTokenEndpoint(t, provider.TokenEndpoint())
			session := newAWSProviderSession(t, provider)
			session.DPoPKeyKind = kind

			err := runRefusedAWSWorker(t, putRawAWSSession(t, session))

			require.ErrorIs(t, err, aws.ErrUnknownDPoPKeyKind)
			assert.Empty(t, provider.Requests())
		})
	}
}

func TestAWSSessionStore_RefusesKeyMaterialInAHardwareSession(t *testing.T) {
	keyPEM := newAWSProviderSession(t, awstest.NewProvider(t)).DPoPKeyPEM
	dir := filepath.Join(t.TempDir(), "session")
	store, err := openAWSSessionStore(&cobra.Command{}, dir)
	require.NoError(t, err)
	earlier := AWSStoredSession{Region: "us-east-1", RefreshToken: "earlier", DPoPKeyKind: "software", DPoPKeyPEM: keyPEM}
	require.NoError(t, store.Save(earlier))

	for _, kind := range []string{"tpm", "phone"} {
		for name, session := range map[string]AWSStoredSession{
			"private key and reference": {DPoPKeyPEM: keyPEM, DPoPKeyRef: "held-key-1"},
			"private key":               {DPoPKeyPEM: keyPEM},
			"no reference":              {DPoPKeyThumbprint: "thumbprint"},
		} {
			session.DPoPKeyKind = kind
			require.ErrorIs(t, store.Save(session), ErrAWSSessionKeyMaterial, "%s: %s", kind, name)
		}
	}
	for _, kind := range []string{"", "software"} {
		for name, session := range map[string]AWSStoredSession{
			"reference":  {DPoPKeyRef: "held-key-1"},
			"thumbprint": {DPoPKeyThumbprint: "thumbprint"},
			"both":       {DPoPKeyRef: "held-key-1", DPoPKeyThumbprint: "thumbprint"},
		} {
			session.DPoPKeyKind, session.DPoPKeyPEM = kind, keyPEM
			require.ErrorIs(t, store.Save(session), ErrAWSSessionKeyMaterial, "%q: %s", kind, name)
		}
	}
	require.ErrorIs(t, store.Save(AWSStoredSession{DPoPKeyKind: "yubikey", DPoPKeyPEM: keyPEM}), aws.ErrUnknownDPoPKeyKind)

	stored, err := store.Load()
	require.NoError(t, err)
	assert.Equal(t, earlier, *stored, "a refused session replaces nothing")

	for _, kind := range []string{"tpm", "phone"} {
		held := AWSStoredSession{Region: "us-east-1", DPoPKeyKind: kind, DPoPKeyRef: "held-key-1", DPoPKeyThumbprint: "thumbprint"}
		require.NoError(t, store.Save(held))
		stored, err := store.Load()
		require.NoError(t, err)
		assert.Equal(t, held, *stored)
	}
}

// loginWithAWSKeyHolder runs runAWSLogin and returns the stored session as raw
// JSON members. The login's result names the key of holder, unless holder is
// nil: aws.Login takes a hardware kind only from a holder of its own package.
func loginWithAWSKeyHolder(t *testing.T, holder aws.KeyHolder) map[string]any {
	t.Helper()
	h := newAWSLoginHarness(t, awsTokenHandler("test-access-key", "refresh-1"))
	login := awsLogin // the harness restores the original
	awsLogin = func(ctx context.Context, opts aws.LoginOptions, onAuthURL func(string)) (*aws.LoginResult, error) {
		result, err := login(ctx, opts, onAuthURL)
		if err != nil || holder == nil {
			return result, err
		}
		held, ref, err := holder.LoginKey(ctx)
		if err != nil {
			return nil, err
		}
		thumbprint, err := aws.Thumbprint(held.PublicKey)
		if err != nil {
			return nil, err
		}
		result.Key, result.DPoPKey = held.Key, nil
		result.KeyKind, result.KeyRef, result.KeyThumbprint = holder.Kind(), ref, thumbprint
		return result, nil
	}

	dir := filepath.Join(t.TempDir(), "session")
	var out bytes.Buffer
	run := awsLoginFunc(t, h, &out, filepath.Join(t.TempDir(), "credentials"), awsLoginArgs{output: "none", sessionStore: dir})
	require.NoError(t, completeAWSLogin(t, h, run, url.Values{"code": {"auth-code"}}))

	backend, err := xkms.NewFileStorageBackend(dir)
	require.NoError(t, err)
	raw, err := backend.Get(context.Background(), awsSessionStoreKey)
	require.NoError(t, err)
	var members map[string]any
	require.NoError(t, json.Unmarshal(raw, &members))
	return members
}

func TestRunAWSLogin_StoresTheReferenceOfAHeldKey(t *testing.T) {
	holder := newFakeAWSKeyHolder(t)
	thumbprint, err := aws.Thumbprint(&holder.key.PrivateKey.PublicKey)
	require.NoError(t, err)

	session := loginWithAWSKeyHolder(t, holder)

	assert.Equal(t, "tpm", session["dpop_key_kind"])
	assert.Equal(t, holder.ref, session["dpop_key_ref"])
	assert.Equal(t, thumbprint, session["dpop_key_thumbprint"])
	assert.NotContains(t, session, "dpop_key_pem")
}

func TestRunAWSLogin_SoftwareSessionKeepsItsForm(t *testing.T) {
	session := loginWithAWSKeyHolder(t, nil)

	assert.Contains(t, session, "dpop_key_pem")
	for _, member := range []string{"dpop_key_kind", "dpop_key_ref", "dpop_key_thumbprint"} {
		assert.NotContains(t, session, member)
	}
}

// testAWSTPMKeyName has the form of the name of a login key in the TPM.
const testAWSTPMKeyName = "oidc-aws-dpop-ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// countAWSTPMOpenings puts a host without a TPM in the place of this one, and
// returns the number of attempts to open its TPM.
func countAWSTPMOpenings(t *testing.T) *atomic.Int32 {
	t.Helper()
	require.True(t, aws.IsTPMKeyName(testAWSTPMKeyName))
	openings := &atomic.Int32{}
	previous := openAWSTPMDevice
	openAWSTPMDevice = func(*slog.Logger, string) (awsTPMDevice, error) {
		openings.Add(1)
		return nil, errTestNoTPM
	}
	t.Cleanup(func() { openAWSTPMDevice = previous })
	return openings
}

// putAWSTPMNote writes a note of testAWSTPMKeyName in dataDir and returns its
// path.
func putAWSTPMNote(t *testing.T, dataDir, content string) string {
	t.Helper()
	dir := filepath.Join(dataDir, awsTPMLoginsDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	note := filepath.Join(dir, testAWSTPMKeyName)
	require.NoError(t, os.WriteFile(note, []byte(content), 0o600))
	return note
}

// requireSoftwareAWSLogin prepares a software login, whose session has no key
// in hardware, and returns what the login printed.
func requireSoftwareAWSLogin(t *testing.T) string {
	t.Helper()
	cmd, out := awsTestCmd(t)
	login, err := newAWSLoginKey(cmd, aws.KeyKindSoftware)
	require.NoError(t, err)
	assert.False(t, login.isHardware())
	assert.Nil(t, login.keys)
	login.close()
	return out.String()
}

func TestNewAWSLoginKey_SoftwareWithoutADueNoteLeavesTheTPMAlone(t *testing.T) {
	for name, prepare := range map[string]func(t *testing.T, dataDir string){
		"no data directory": func(*testing.T, string) {},
		"no notes":          func(t *testing.T, dataDir string) { require.NoError(t, os.Mkdir(dataDir, 0o700)) },
		"note of a login that runs": func(t *testing.T, dataDir string) {
			note := putAWSTPMNote(t, dataDir, strconv.Itoa(os.Getpid()))
			t.Cleanup(func() { assert.FileExists(t, note) })
		},
		// Process 1 always runs, and takes no signal from another user.
		"note of a process of another user": func(t *testing.T, dataDir string) {
			note := putAWSTPMNote(t, dataDir, "1")
			t.Cleanup(func() { assert.FileExists(t, note) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			dataDir := filepath.Join(t.TempDir(), "data")
			t.Setenv("XKEY_DATA_DIR", dataDir)
			openings := countAWSTPMOpenings(t)
			prepare(t, dataDir)

			assert.Empty(t, requireSoftwareAWSLogin(t))
			assert.Zero(t, openings.Load())
		})
	}
}

// TestNewAWSLoginKey_UnclearNoteKeepsTheKey has notes that do not show whether
// the login that made the key has ended.
func TestNewAWSLoginKey_UnclearNoteKeepsTheKey(t *testing.T) {
	content := func(content string) func(t *testing.T, dataDir string) string {
		return func(t *testing.T, dataDir string) string { return putAWSTPMNote(t, dataDir, content) }
	}
	type unclearNote struct {
		prepare func(t *testing.T, dataDir string) string
		reason  string
	}
	tests := map[string]unclearNote{
		// Also root cannot read a directory as a file.
		"cannot be read": {func(t *testing.T, dataDir string) string {
			note := filepath.Join(dataDir, awsTPMLoginsDir, testAWSTPMKeyName)
			require.NoError(t, os.MkdirAll(note, 0o700))
			return note
		}, "directory"},
		"link to nothing": {func(t *testing.T, dataDir string) string {
			note := putAWSTPMNote(t, dataDir, "")
			require.NoError(t, os.Remove(note))
			require.NoError(t, os.Symlink(filepath.Join(dataDir, "missing"), note))
			return note
		}, "no such file"},
		"empty":                {content(""), "process ID"},
		"other text":           {content("another note"), "process ID"},
		"process ID 0":         {content("0"), "process ID"},
		"negative process ID":  {content("-1"), "process ID"},
		"process ID too large": {content("4294967297"), "process ID"},
	}
	if runtime.GOOS == "linux" {
		// Both cases also hold on a 32-bit kernel. Its own limit is lower, at
		// most 32768, but isAWSTPMNoteDue compares with linuxPIDLimit, the limit
		// of a 64-bit kernel, on every Linux and before it asks the system.
		tests["first number that Linux gives to no process"] = unclearNote{content("4194304"), "no valid process ID"}
		tests["largest signed number of 32 bits"] = unclearNote{content("2147483647"), "no valid process ID"}
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			t.Setenv("XKEY_DATA_DIR", dataDir)
			openings := countAWSTPMOpenings(t)
			note := test.prepare(t, dataDir)

			printed := requireSoftwareAWSLogin(t)
			assert.Zero(t, openings.Load(), "the TPM was opened to delete the key")
			assert.Contains(t, printed, "Warning: kept the DPoP key "+testAWSTPMKeyName)
			assert.Contains(t, printed, note)
			assert.Contains(t, printed, test.reason)
			_, err := os.Lstat(note)
			assert.NoError(t, err)
		})
	}
}

// TestIsAWSTPMNoteDue_LargestProcessIDIsProbed has the largest number that
// Linux gives to a process. The system answers for it, so the note is not
// unclear. A process can have that number, so the test asks the system too.
func TestIsAWSTPMNoteDue_LargestProcessIDIsProbed(t *testing.T) {
	const largest = 4194303
	note := putAWSTPMNote(t, t.TempDir(), strconv.Itoa(largest))

	due, err := isAWSTPMNoteDue(note)
	require.NoError(t, err)
	assert.Equal(t, errors.Is(syscall.Kill(largest, 0), syscall.ESRCH), due)
}

// TestAWSTPMLoginEnded has the answers of the system that a test cannot cause.
func TestAWSTPMLoginEnded(t *testing.T) {
	for name, test := range map[string]struct {
		probe, err error
		ended      bool
	}{
		"runs":                    {probe: nil},
		"runs, of another user":   {probe: syscall.EPERM},
		"ended":                   {probe: os.ErrProcessDone, ended: true},
		"ended, as errno":         {probe: syscall.ESRCH, ended: true},
		"failed for other reason": {probe: syscall.EINVAL, err: syscall.EINVAL},
	} {
		t.Run(name, func(t *testing.T) {
			ended, err := awsTPMLoginEnded(test.probe)
			assert.Equal(t, test.ended, ended)
			assert.ErrorIs(t, err, test.err)
		})
	}
}

// TestNewAWSLoginKey_DueNote has a TPM that does not open, so the attempt to
// delete the key is what shows that the note is due.
func TestNewAWSLoginKey_DueNote(t *testing.T) {
	ended := exec.Command("true")
	require.NoError(t, ended.Run())
	for name, content := range map[string]string{
		"retired key":        awsTPMRetiredNote,
		"process that ended": strconv.Itoa(ended.Process.Pid),
	} {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			t.Setenv("XKEY_DATA_DIR", dataDir)
			openings := countAWSTPMOpenings(t)
			note := putAWSTPMNote(t, dataDir, content)

			assert.Contains(t, requireSoftwareAWSLogin(t), "Warning: failed to delete the DPoP key "+testAWSTPMKeyName)
			assert.EqualValues(t, 1, openings.Load())
			assert.FileExists(t, note)
		})
	}
}

// TestNewAWSLoginKey_SoftwareLeavesTheLoginStoreSetAside has the login store
// where the setup of the storage puts it while it runs.
func TestNewAWSLoginKey_SoftwareLeavesTheLoginStoreSetAside(t *testing.T) {
	for name, source := range map[string]func(t *testing.T, home string){
		"configured data directory":  func(t *testing.T, home string) { t.Setenv("XKEY_DATA_DIR", filepath.Join(home, "data")) },
		"data directory of the home": func(t *testing.T, home string) { t.Setenv(xhome.EnvHome, home) },
	} {
		t.Run(name, func(t *testing.T) {
			isolateDataDirSources(t)
			home := t.TempDir()
			source(t, home)
			openings := countAWSTPMOpenings(t)
			dataDir := filepath.Join(home, "data")
			putAWSTPMNote(t, dataDir, awsTPMRetiredNote)
			aside := dataDir + ".login-store"
			require.NoError(t, os.Mkdir(aside, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(aside, "token"), []byte("test"), 0o600))
			store := filepath.Join(dataDir, xhome.AuthDirName)

			requireSoftwareAWSLogin(t)
			assert.EqualValues(t, 1, openings.Load(), "the notes were not found")
			assert.FileExists(t, filepath.Join(aside, "token"))
			assert.NoDirExists(t, store)

			got, err := resolveDataDirExisting("")
			require.NoError(t, err)
			assert.Equal(t, dataDir, got)
			assert.FileExists(t, filepath.Join(store, "token"))
			assert.NoDirExists(t, aside)
		})
	}
}

// TestAWSTPMKeys_ANoteIsReplacedInOneStep opens a note before it is written
// again. A write in place would change, and first empty, what the reader sees.
func TestAWSTPMKeys_ANoteIsReplacedInOneStep(t *testing.T) {
	const earlier = "earlier note"
	for name, test := range map[string]struct {
		want  string
		write func(t *testing.T, keys *awsTPMKeys)
	}{
		"login that runs": {strconv.Itoa(os.Getpid()), func(t *testing.T, keys *awsTPMKeys) {
			require.NoError(t, keys.recordLogin(testAWSTPMKeyName))
		}},
		"retired key": {awsTPMRetiredNote, func(_ *testing.T, keys *awsTPMKeys) {
			keys.deleteRetiredKey(context.Background(), testAWSTPMKeyName, io.Discard)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			countAWSTPMOpenings(t) // no key is deleted, so the note stays
			dataDir := t.TempDir()
			note := putAWSTPMNote(t, dataDir, earlier)
			reader, err := os.Open(note)
			require.NoError(t, err)
			defer func() { require.NoError(t, reader.Close()) }()

			test.write(t, awsTPMKeysIn(dataDir))

			seen, err := io.ReadAll(reader)
			require.NoError(t, err)
			assert.Equal(t, earlier, string(seen))
			written, err := os.ReadFile(note)
			require.NoError(t, err)
			assert.Equal(t, test.want, string(written))
			entries, err := os.ReadDir(filepath.Dir(note))
			require.NoError(t, err)
			assert.Len(t, entries, 1)
		})
	}
}

// TestAWSTPMKeys_TheTemporaryFileOfANoteIsNoNote has the file that
// fsutil.WriteFileAtomic makes beside a note. It is empty at first.
func TestAWSTPMKeys_TheTemporaryFileOfANoteIsNoNote(t *testing.T) {
	for name, test := range map[string]struct {
		age  time.Duration
		kept bool
	}{
		"of a write that runs":     {age: 0, kept: true},
		"left by a killed process": {age: 2 * awsTPMNoteWriteLimit, kept: false},
	} {
		t.Run(name, func(t *testing.T) {
			openings := countAWSTPMOpenings(t)
			dataDir := t.TempDir()
			t.Setenv("XKEY_DATA_DIR", dataDir)
			dir := filepath.Join(dataDir, awsTPMLoginsDir)
			require.NoError(t, os.Mkdir(dir, 0o700))
			temporary := filepath.Join(dir, "."+testAWSTPMKeyName+".123456789.tmp")
			require.NoError(t, os.WriteFile(temporary, nil, 0o600))
			written := time.Now().Add(-test.age)
			require.NoError(t, os.Chtimes(temporary, written, written))

			assert.Empty(t, requireSoftwareAWSLogin(t))
			assert.Zero(t, openings.Load())
			if test.kept {
				assert.FileExists(t, temporary)
			} else {
				assert.NoDirExists(t, dir)
			}
		})
	}
}

// TestAWSTPMKeys_KeyWhoseNoteIsGoneIsLeftAlone lets a login store its session,
// and so remove its note, after deleteAbandoned listed the notes.
func TestAWSTPMKeys_KeyWhoseNoteIsGoneIsLeftAlone(t *testing.T) {
	dataDir := t.TempDir()
	keys := awsTPMKeysIn(dataDir)
	putAWSTPMNote(t, dataDir, awsTPMRetiredNote)
	const stored = "oidc-aws-dpop-ZZZZZZZZZZZZZZZZZZZZZZZZZZ" // listed after the retired key
	require.True(t, aws.IsTPMKeyName(stored))
	require.NoError(t, keys.recordLogin(stored))
	countAWSTPMOpenings(t) // restores openAWSTPMDevice after the test
	openAWSTPMDevice = func(*slog.Logger, string) (awsTPMDevice, error) {
		return nil, errors.Join(errTestNoTPM, awsTPMKeysIn(dataDir).forgetLogin(stored))
	}

	var warnings bytes.Buffer
	keys.deleteAbandoned(context.Background(), &warnings)
	assert.Contains(t, warnings.String(), testAWSTPMKeyName)
	assert.NotContains(t, warnings.String(), stored)
}

// TestNewAWSLoginKey_SoftwareMakesNoHome has no xkey home, which has no notes.
func TestNewAWSLoginKey_SoftwareMakesNoHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("XKEY_DATA_DIR", "")
	t.Setenv("XKEY_HOME", home)
	openings := countAWSTPMOpenings(t)

	assert.Empty(t, requireSoftwareAWSLogin(t))
	assert.Zero(t, openings.Load())
	assert.NoDirExists(t, home)
}

// TestRunAWSLogin_SoftwareLoginSucceedsWithoutTheTPM has a note that is due on
// a host whose TPM does not open.
func TestRunAWSLogin_SoftwareLoginSucceedsWithoutTheTPM(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	t.Setenv("XKEY_DATA_DIR", dataDir)
	openings := countAWSTPMOpenings(t)
	note := putAWSTPMNote(t, dataDir, awsTPMRetiredNote)
	h := useAWSProvider(t, awstest.NewProvider(t))
	store := filepath.Join(t.TempDir(), "session")
	cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "software", "session-store": store})

	require.NoError(t, finishAWSLogin(t, h, cmd))
	assert.Contains(t, out.String(), "Warning: failed to delete the DPoP key "+testAWSTPMKeyName)
	assert.EqualValues(t, 1, openings.Load())
	assert.FileExists(t, note)
	stored, err := loadAWSSession(&cobra.Command{}, store)
	require.NoError(t, err)
	assert.Empty(t, stored.DPoPKeyKind)
	assert.NotEmpty(t, stored.DPoPKeyPEM)
}

// TestAWSLoginProofKey_HardwareLoginWithoutAKey also gives the result a software
// key, which must not take the place of the hardware key.
func TestAWSLoginProofKey_HardwareLoginWithoutAKey(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)

	key, err := awsLoginProofKey(&aws.LoginResult{KeyKind: aws.KeyKindTPM, DPoPKey: software})

	var unavailable *aws.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, aws.KeyKindTPM, unavailable.Kind)
	require.ErrorIs(t, err, aws.ErrMissingDPoPKey)
	assert.Nil(t, key)
}

func TestAWSHeldSessionKey(t *testing.T) {
	holder := newFakeAWSKeyHolder(t)
	thumbprint, err := aws.Thumbprint(&holder.key.PrivateKey.PublicKey)
	require.NoError(t, err)
	ctx := context.Background()

	key, err := awsHeldSessionKey(ctx, holder, &AWSStoredSession{DPoPKeyRef: holder.ref, DPoPKeyThumbprint: thumbprint})
	require.NoError(t, err)
	assert.Equal(t, holder.held().Key, key)

	for name, stored := range map[string]string{"another key": "other", "no thumbprint": ""} {
		key, err := awsHeldSessionKey(ctx, holder, &AWSStoredSession{DPoPKeyRef: holder.ref, DPoPKeyThumbprint: stored})
		assert.ErrorIs(t, err, ErrAWSSessionKeyMismatch, name)
		assert.ErrorIs(t, err, aws.ErrDPoPKeyUnavailable, name)
		assert.Nil(t, key, name)
	}

	key, err = awsHeldSessionKey(ctx, holder, &AWSStoredSession{DPoPKeyRef: "other", DPoPKeyThumbprint: thumbprint})
	assert.ErrorIs(t, err, aws.ErrDPoPKeyUnavailable)
	assert.Nil(t, key)
}

// TestNewAWSRefreshClient_SignsWithAHeldKey refreshes with a key that is not
// an *oidc.DPoPKey.
func TestNewAWSRefreshClient_SignsWithAHeldKey(t *testing.T) {
	provider := awstest.NewProvider(t)
	holder := newFakeAWSKeyHolder(t)
	refreshToken, err := provider.IssueRefreshToken(&holder.key.PrivateKey.PublicKey)
	require.NoError(t, err)

	client, err := newAWSRefreshClient(&aws.ClientConfig{
		Region:                "us-east-1",
		TokenEndpointOverride: provider.TokenEndpoint(),
	}, holder.held().Key)
	require.NoError(t, err)
	_, _, err = aws.RefreshCredentials(context.Background(), client, refreshToken)
	require.NoError(t, err)
	assert.Equal(t, 1, acceptedRequests(provider))
}
