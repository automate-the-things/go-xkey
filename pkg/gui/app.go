// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build !nogui

package gui

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	tpm2lib "github.com/google/go-tpm/tpm2"
	tpmtransport "github.com/google/go-tpm/tpm2/transport"
	tcptpm "github.com/google/go-tpm/tpm2/transport/tcp"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"

	"github.com/automate-the-things/go-xkey/internal/tpmparams"
	"github.com/automate-the-things/go-xkey/pkg/agent"
	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/gui/icon"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/nativemsg"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	pkcs11svc "github.com/automate-the-things/go-xkey/pkg/pkcs11"
	"github.com/automate-the-things/go-xkey/pkg/presence"
	"github.com/automate-the-things/go-xkey/pkg/serverregistry"
	"github.com/automate-the-things/go-xkey/pkg/sshstore"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	xkeytrust "github.com/automate-the-things/go-xkey/pkg/truststore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// Assets is the embedded filesystem containing the compiled frontend.
// It must be set by the cmd/xkey main package before calling Run().
//
// Example (in cmd/xkey/main.go):
//
//	//go:embed all:frontend/dist
//	var assets embed.FS
//	func init() { gui.Assets = assets }
var Assets fs.FS

// FirmwareVersion is the CTAP2 firmware version reported in GetInfo (key 0x0E).
// Set by the cmd/xkey main package before calling Run() using ParseFirmwareVersion.
var FirmwareVersion uint32

// ParseFirmwareVersion converts a semver string (e.g., "1.2.3") to the
// CTAP2 firmware version encoding: major*10000 + minor*100 + patch.
// Returns 0 for unparseable versions (e.g., "dev").
func ParseFirmwareVersion(version string) uint32 {
	var major, minor, patch uint32
	if _, err := fmt.Sscanf(version, "%d.%d.%d", &major, &minor, &patch); err != nil {
		return 0
	}
	return major*10000 + minor*100 + patch
}

// App is the central Wails v2 application. It wires the config, services,
// tray manager, and Wails lifecycle hooks together.
// auditBarrierPrefix is where the audit records live in the barrier backend.
const auditBarrierPrefix = audit.BarrierPrefix

// auditWriterLockFile, in the data dir, is the barrier audit sink's
// exclusive writer lock.
const auditWriterLockFile = audit.WriterLockFile

// auditRingCapacity is the number of audit events held in process for
// queries, both before the barrier opens and after.
const auditRingCapacity = 10000

type App struct {
	ctx    context.Context
	config *GUIConfig
	log    *slog.Logger

	// auditIdentity is the go-qrdb identity audit reads decide with, set by
	// BindAuditIdentity. nil until bound: the read is refused ("no identity").
	auditIdentity atomic.Pointer[xkmssdk.QRDBIdentity]

	// Services bound to Wails.
	appService               *services.AppService
	phoneService             *services.PhoneService
	fido2Service             *services.FIDO2Service
	fido2DeviceService       *services.FIDO2DeviceService
	oathService              *services.OATHService
	staticPWService          *services.StaticPasswordService
	pivService               *services.PIVService
	tpmService               *services.TPMService
	auditService             *services.AuditService
	auditStore               *audit.QRDBStore
	adminService             *services.AdminService
	connectionService        *services.ConnectionService
	keyService               *services.KeyService
	sshService               *services.SSHService
	sshProfileService        *services.SSHProfileService
	sshConnectService        *services.SSHConnectService
	sshConsoleService        *services.SSHConsoleService
	sshLocalService          *services.SSHLocalService
	sshHostKeyService        services.SSHHostKeyService       // ready as its zero value
	sshAuthorizedKeyService  services.SSHAuthorizedKeyService // ready as its zero value
	storageService           *services.StorageService
	notificationService      *services.NotificationService
	sealService              *services.SealService
	passwordProtectionSvc    *services.PasswordProtectionService
	tpmPolicyService         *services.TPMPolicyService
	acmeService              *services.ACMEService
	autoUnsealService        *services.AutoUnsealService
	barrierAutoUnsealService *services.BarrierAutoUnsealService
	oidcService              *services.OIDCService
	oidcServerService        *services.OIDCServerService
	clipboardService         *services.ClipboardService
	trustService             *services.TrustService
	setupWizardService       *services.SetupWizardService
	pinService               *services.PINService
	barrierService           *services.BarrierService
	authService              *services.AuthService
	browserService           *services.BrowserService
	secureBrowserService     *services.SecureBrowserService
	apiExplorerService       *services.APIExplorerService
	loginTokens              *loginStore
	tenantService            *services.TenantService
	agentService             *services.AgentService
	autofillService          *services.AutoFillService
	pairingService           *services.PairingService
	sealProtectionSvc        *services.SealProtectionService
	appLockService           *services.AppLockService
	pkcs11Service            *services.PKCS11Service
	tokenCerts               *tokenCertificates
	teamService              *services.TeamService
	certificateService       *services.CertificateService
	securityFactorService    *services.SecurityFactorService

	// backendRegistry tracks all registered cryptographic backends
	// (local and remote) and their operational state.
	backendRegistry backendregistry.Registry

	// authenticatorInstance is always available after barrier unseal.
	// Shared between FIDO2 device service (USB HID) and autofill service (CTAP2 auth).
	authenticatorInstance *authenticator.Authenticator

	// fido2KeyBackend is the composite FIDO2 key backend that routes credential
	// key operations to the appropriate backend (software, TPM2, PKCS#11, etc.).
	// Backends are registered/unregistered dynamically as they become available.
	fido2KeyBackend   *keybackend.CompositeBackend
	screenLockMonitor *notify.ScreenLockMonitor

	// Expiry checker for static password entries.
	expiryChecker *staticpw.ExpiryChecker

	// Storage backends (closed on shutdown).
	oathStore     oath.Store
	fido2Storage  authenticator.StatefulCredentialStorage
	staticpwStore staticpw.Store

	// staticpwBackend is the file backend the static password store was
	// opened over when no barrier is in use. The store does not own it, so
	// closeStaticPWStore releases it after the store. Nil on the barrier
	// path, whose backend the barrier service owns.
	staticpwBackend xkmssdk.StorageBackend

	// staticpwBackendKind records which storage backend the static password
	// store was opened on ("barrier" or "file"), so the live-state IPC
	// surface can name where the store actually lives instead of leaving
	// the caller to guess.
	staticpwBackendKind string
	trustStore          truststore.TrustStore
	pivFileStore        xkmssdk.PIVCertificateStorage
	pivStorageBE        xkmssdk.StorageBackend // underlying storage for creating namespaced PIV stores

	// pkcs11Mu serializes the PKCS#11 connect and disconnect hooks and guards
	// the two owners below.
	pkcs11Mu sync.Mutex
	// pkcs11BackendOwner is the token whose connection registered the "pkcs11"
	// xkms backend. It is nil when no connected token did.
	pkcs11BackendOwner *pkcs11Token
	// pkcs11PIVOwners holds, for each PIV store name, the token whose
	// connection registered that store last.
	pkcs11PIVOwners map[string]pkcs11Token
	// autoConnectPending is set while the connection of the startup is still
	// to be made; the mutex keeps a second attempt from overlapping the first.
	autoConnectMu      sync.Mutex
	autoConnectPending bool

	// TPM instance (lazy-initialized, closed on shutdown).
	tpmMu             sync.Mutex
	tpmInstance       xkmssdk.TrustedPlatformModule
	tpmStorageFactory *xkmssdk.TPMStorageFactory
	tpmUnavailable    bool              // true after first probe found no TPM device
	tpmConfigOnce     sync.Once         // ensures config is loaded and logged once
	tpmCachedConfig   xkmssdk.TPMConfig // config loaded by tpmConfigOnce
	tpmConfigErr      error             // refusal from tpmConfigOnce's load

	// tpmAccessor serializes cross-service TPM access and coordinates
	// shutdown to prevent use-after-close panics.
	tpmAccessor *services.TPMAccessor

	// deviceNotifier is stored for runtime FIDO2 start/stop toggling.
	deviceNotifier notify.Notifier

	// ipcServer exposes autofill + PKCS#11 services to the native messaging
	// host and PKCS#11 module via Unix domain socket. It runs only while
	// ipcServerWanted holds; syncIPCServer starts and stops it. ipcMu guards
	// ipcServer, ipcCancel and ipcShutdown.
	ipcServer   *ipc.Server
	ipcCancel   context.CancelFunc
	ipcShutdown bool
	ipcMu       sync.Mutex

	// ipcDrains counts stopped IPC servers whose in-flight handlers are still
	// draining, so shutdown can wait for them before closing what they use.
	ipcDrains sync.WaitGroup

	// dataReady records that postDataDirStartup has run: the stores the IPC
	// handlers serve from are open.
	dataReady atomic.Bool

	// startupError is what stopped the last start of the data directory
	// services, "" when they run. It can occur before the window listens for
	// events, so GetStatus carries it too.
	startupError atomic.Value

	tray    *TrayManager
	running atomic.Bool

	// trayQuit is set to true when the tray quit menu item initiates
	// shutdown. This allows beforeClose to permit the quit instead
	// of hiding the window when AutoTray is enabled.
	trayQuit atomic.Bool

	// shutdownOnce ensures the shutdown sequence runs exactly once,
	// whether triggered by Wails' OnShutdown callback or by Quit().
	shutdownOnce sync.Once

	// shutdownDone is closed when the shutdown sequence completes.
	shutdownDone chan struct{}

	// ui, runWails and exit are the Wails runtime, the Wails event loop and
	// process exit. NewApp sets them to the real implementations; tests
	// substitute recorders so the window lifecycle runs without a display.
	ui       windowRuntime
	runWails func(*options.App) error
	exit     func(code int)

	// newTPM opens the TPM for getTPM; NewApp sets it to xkmssdk.NewTPM2.
	newTPM func(*xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error)

	// dataDir stores the initialized data directory path for getTPM and shutdown.
	dataDir string

	// dataDirInit records that initializeDataDir has fully opened the
	// data-directory stores. The pre-unseal startup path resolves and sets
	// dataDir (so the PIN service can find data/pin/) WITHOUT opening the
	// barrier-backed stores, so dataDir alone must not be used as the
	// already-initialized guard.
	dataDirInit bool

	// homeDataChecked records that warnDataLeftInHome has its answer.
	homeDataChecked bool

	// oidcOnBarrier is set once the OIDC service stores its tokens behind the
	// barrier. oidcStoreMu orders the changes of that store that follow the
	// barrier's seal state.
	oidcOnBarrier atomic.Bool
	oidcStoreMu   sync.Mutex

	// auditAuthorizerSource is the embedded service whose authorizer decides
	// the audit reads, nil until the local key store has started and after
	// shutdown. auditBehindBarrier is set when that key store lies behind the
	// barrier. auditAuthorizerMu guards both and orders syncAuditAuthorizer.
	auditAuthorizerSource auditAuthorizerSource
	auditBehindBarrier    bool
	auditAuthorizerMu     sync.Mutex

	// configDirPath caches the resolved config directory (~/.config/xkey/).
	configDirPath string

	// storageEngine is the resolved go-qrdb storage engine kind ("file",
	// "pebble", or "memory") backing all local persistence. It is empty
	// until storageEngineKind has loaded the config, and guarded by
	// storageEngineMu.
	storageEngine   string
	storageEngineMu sync.Mutex

	// backendsErr is the config error that kept populateBackendRegistry from
	// registering the configured backends; nil once they are registered.
	backendsErr error
}

// windowRuntime is the part of the Wails runtime the App drives: frontend
// events and the main window.
type windowRuntime interface {
	EventsEmit(ctx context.Context, eventName string, data ...any)
	WindowShow(ctx context.Context)
	WindowHide(ctx context.Context)
	WindowUnminimise(ctx context.Context)
	WindowCenter(ctx context.Context)
	WindowSetAlwaysOnTop(ctx context.Context, onTop bool)
}

// wailsWindowRuntime is the windowRuntime backed by the Wails runtime.
type wailsWindowRuntime struct{}

func (wailsWindowRuntime) EventsEmit(ctx context.Context, eventName string, data ...any) {
	wailsruntime.EventsEmit(ctx, eventName, data...)
}

func (wailsWindowRuntime) WindowShow(ctx context.Context) { wailsruntime.WindowShow(ctx) }

func (wailsWindowRuntime) WindowHide(ctx context.Context) { wailsruntime.WindowHide(ctx) }

func (wailsWindowRuntime) WindowUnminimise(ctx context.Context) { wailsruntime.WindowUnminimise(ctx) }

func (wailsWindowRuntime) WindowCenter(ctx context.Context) { wailsruntime.WindowCenter(ctx) }

func (wailsWindowRuntime) WindowSetAlwaysOnTop(ctx context.Context, onTop bool) {
	wailsruntime.WindowSetAlwaysOnTop(ctx, onTop)
}

// configToData converts gui.GUIConfig to services.GUIConfigData to avoid
// import cycles between the gui and services packages.
func configToData(cfg *GUIConfig) *services.GUIConfigData {
	return &services.GUIConfigData{
		AutoTray:                  cfg.AutoTray,
		Theme:                     cfg.Theme,
		StartMinimized:            cfg.StartMinimized,
		Notifications:             cfg.Notifications,
		WindowWidth:               cfg.WindowWidth,
		WindowHeight:              cfg.WindowHeight,
		RememberPosition:          cfg.RememberPosition,
		WindowX:                   cfg.WindowX,
		WindowY:                   cfg.WindowY,
		ServerAddress:             cfg.ServerAddress,
		ServerProtocol:            cfg.ServerProtocol,
		ServerTLSEnabled:          cfg.ServerTLSEnabled,
		ServerTLSSkipVerify:       cfg.ServerTLSSkipVerify,
		ServerTLSCAFile:           cfg.ServerTLSCAFile,
		ServerAutoConnect:         cfg.ServerAutoConnect,
		AutoUnsealEnabled:         cfg.AutoUnsealEnabled,
		AutoUnsealBlobID:          cfg.AutoUnsealBlobID,
		AutoUnsealTPMPolicy:       cfg.AutoUnsealTPMPolicy,
		AutoUnsealBackend:         cfg.AutoUnsealBackend,
		FIDO2AuthenticatorEnabled: cfg.FIDO2AuthenticatorEnabled,
		ClipboardTimeout:          cfg.ClipboardTimeout,
		RequireAuth:               cfg.RequireAuth,
		AppAutoLockMinutes:        cfg.AppAutoLockMinutes,
		AppLockOnScreenLock:       cfg.AppLockOnScreenLock,
		SetupComplete:             cfg.SetupComplete,
		StorageType:               cfg.StorageType,
		BarrierInitialized:        cfg.BarrierInitialized,
		BarrierStrategy:           cfg.BarrierStrategy,
		BarrierAutoUnsealEnabled:  cfg.BarrierAutoUnsealEnabled,
		SealerBackend:             cfg.SealerBackend,
		APIExplorerSandboxPolicy:  cfg.APIExplorerSandboxPolicy,
		LocalAppAccessEnabled:     cfg.LocalAppAccessEnabled,
		DeveloperTools:            cfg.DeveloperTools,
		FIDO2RequireUserPresence:  cfg.FIDO2RequireUserPresence,
		FIDO2UserIntentCheck:      cfg.FIDO2UserIntentCheck,
		AutoFillPolicy:            cfg.AutoFillPolicy,
	}
}

// applyDataToConfig merges services.GUIConfigData onto a copy of base and
// returns the result. Only the fields GUIConfigData carries are overwritten;
// every other gui.GUIConfig field (e.g. ServerSPKIPin, FIDO2FirmwareVersion --
// neither is editable from the GUI, see GUIConfigData's doc comment) is
// preserved unchanged from base. This guarantees a save of one setting can
// never silently wipe a field the DTO does not know about (go-xkms#1122).
// See configToData for the inverse direction.
func applyDataToConfig(base *GUIConfig, d *services.GUIConfigData) *GUIConfig {
	cfg := *base
	cfg.AutoTray = d.AutoTray
	cfg.Theme = d.Theme
	cfg.StartMinimized = d.StartMinimized
	cfg.Notifications = d.Notifications
	cfg.WindowWidth = d.WindowWidth
	cfg.WindowHeight = d.WindowHeight
	cfg.RememberPosition = d.RememberPosition
	cfg.WindowX = d.WindowX
	cfg.WindowY = d.WindowY
	cfg.ServerAddress = d.ServerAddress
	cfg.ServerProtocol = d.ServerProtocol
	cfg.ServerTLSEnabled = d.ServerTLSEnabled
	cfg.ServerTLSSkipVerify = d.ServerTLSSkipVerify
	cfg.ServerTLSCAFile = d.ServerTLSCAFile
	cfg.ServerAutoConnect = d.ServerAutoConnect
	cfg.AutoUnsealEnabled = d.AutoUnsealEnabled
	cfg.AutoUnsealBlobID = d.AutoUnsealBlobID
	cfg.AutoUnsealTPMPolicy = d.AutoUnsealTPMPolicy
	cfg.AutoUnsealBackend = d.AutoUnsealBackend
	cfg.FIDO2AuthenticatorEnabled = d.FIDO2AuthenticatorEnabled
	cfg.ClipboardTimeout = d.ClipboardTimeout
	cfg.RequireAuth = d.RequireAuth
	cfg.AppAutoLockMinutes = d.AppAutoLockMinutes
	cfg.AppLockOnScreenLock = d.AppLockOnScreenLock
	cfg.SetupComplete = d.SetupComplete
	cfg.StorageType = d.StorageType
	cfg.BarrierInitialized = d.BarrierInitialized
	cfg.BarrierStrategy = d.BarrierStrategy
	cfg.SealerBackend = d.SealerBackend
	cfg.BarrierAutoUnsealEnabled = d.BarrierAutoUnsealEnabled
	cfg.APIExplorerSandboxPolicy = d.APIExplorerSandboxPolicy
	cfg.LocalAppAccessEnabled = d.LocalAppAccessEnabled
	cfg.DeveloperTools = d.DeveloperTools
	cfg.FIDO2RequireUserPresence = d.FIDO2RequireUserPresence
	cfg.FIDO2UserIntentCheck = d.FIDO2UserIntentCheck
	cfg.AutoFillPolicy = d.AutoFillPolicy
	return &cfg
}

// plannedDataDir returns the path to the xKey data directory: XKEY_DATA_DIR
// when it is set, as for the CLI, and else the one in the xKey home. The path
// is absolute. It creates nothing.
func plannedDataDir() (string, error) {
	if env := os.Getenv("XKEY_DATA_DIR"); env != "" {
		return filepath.Abs(env)
	}
	h, err := xhome.ResolvePlanned()
	if err != nil {
		return "", err
	}
	return h.DataDir(), nil
}

// dataDir returns the path of plannedDataDir. The directory is created with
// 0700 permissions if it does not exist, but not outside the encrypted volume.
// Every store is opened below the path it returns, so a login store that a
// stopped setup left beside the directory is put back here.
func dataDir() (string, error) {
	dir, err := plannedDataDir()
	if err == nil {
		err = makeDataDir(dir)
	}
	if err == nil {
		err = xhome.RestoreLoginStore(dir)
	}
	if err != nil {
		return "", err
	}
	return dir, nil
}

// makeDataDir creates dir if it does not exist, and returns an error when it
// cannot be the data directory.
func makeDataDir(dir string) error {
	if err := requireDataDirOnVolume(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return &xhome.ResolveError{Strategy: "ensure_data", Path: dir, Err: err}
	}
	if err := dirWritable(dir); err != nil {
		return &xhome.ResolveError{Strategy: "write_data", Path: dir, Err: err}
	}
	return nil
}

// unlockedDataDir returns the data directory once the encrypted volume, if
// there is one, is unlocked. While it is locked nothing is created below its
// mount point: the volume would hide it. A directory outside the volume is
// refused in both states.
func unlockedDataDir(storage *services.StorageService) (string, error) {
	dir, err := plannedDataDir()
	if err != nil {
		return "", err
	}
	if err := requireDataDirOnVolume(dir); err != nil {
		return "", err
	}
	if storage != nil {
		if err := storage.RequireUnlocked(); err != nil {
			return "", err
		}
	}
	return dataDir()
}

// errDataDirOffVolume refuses a data directory outside the encrypted volume:
// the unlock check covers only the volume, which is mounted at the xKey home.
var errDataDirOffVolume = errors.New("gui: data directory is not on the encrypted volume")

// volumeOpen and volumeMounted report the state of the encrypted volume,
// deviceOf the file system a path is on, and dirWritable whether the user can
// use a directory; they are variables so that tests need no real mount and can
// make a fault that root gets too.
var (
	volumeOpen    = luks.IsLUKSOpen
	volumeMounted = luks.IsMounted
	deviceOf      = fileDevice
	dirWritable   = requireWritable
)

// requireDataDirOnVolume returns errDataDirOffVolume when the xKey home is an
// encrypted volume and dir, with symlinks resolved, does not lie in it. With
// plain storage every directory is accepted, and with no home too; a home that
// cannot be looked up is an error. It creates nothing.
func requireDataDirOnVolume(dir string) error {
	home, err := xhome.ResolvePlanned()
	if errors.Is(err, xhome.ErrHomeNotResolved) {
		return services.CheckHomeMissing(err) // no home, so no volume
	}
	if err != nil {
		return err
	}
	encrypted, err := homeEncrypted(home)
	if err != nil {
		return &xhome.ResolveError{Strategy: "volume", Path: home.MountPoint(), Err: err}
	}
	if !encrypted {
		return nil
	}
	return requireDataDirBelow(home, dir)
}

// requireMigratableDataDir returns errDataDirOffVolume when the data directory
// in use lies outside the xKey home: a migration to the encrypted volume moves
// only the home, and would leave the data where it is.
func requireMigratableDataDir() error {
	dir, err := plannedDataDir()
	if err != nil {
		return err
	}
	home, err := xhome.ResolvePlanned()
	if err != nil {
		return err
	}
	return requireDataDirBelow(home, dir)
}

// requireDataDirBelow returns errDataDirOffVolume when dir, with symlinks
// resolved, does not lie in home, or lies on another file system mounted
// below it.
func requireDataDirBelow(home *xhome.Home, dir string) error {
	root, err := resolvePlannedPath(home.MountPoint())
	if err != nil {
		return err
	}
	resolved, err := resolvePlannedPath(dir)
	if err != nil {
		return &SentinelCauseError{Sentinel: errDataDirOffVolume, Cause: err}
	}
	if rel, err := filepath.Rel(root, resolved); err != nil || !filepath.IsLocal(rel) {
		return &DetailError{Err: errDataDirOffVolume, Detail: fmt.Sprintf(": %s is outside %s", dir, home.MountPoint())}
	}
	rootDevice, err := deviceOf(nearestExisting(root))
	if err != nil {
		return err
	}
	device, err := deviceOf(nearestExisting(resolved))
	if err != nil {
		return err
	}
	if device != rootDevice {
		return &DetailError{Err: errDataDirOffVolume, Detail: fmt.Sprintf(": %s is on a file system mounted below %s", dir, home.MountPoint())}
	}
	return nil
}

// nearestExisting returns path, or its nearest parent that exists.
func nearestExisting(path string) string {
	for {
		_, err := os.Lstat(path)
		parent := filepath.Dir(path)
		if !errors.Is(err, fs.ErrNotExist) || parent == path {
			return path
		}
		path = parent
	}
}

// homeEncrypted reports whether home is an encrypted volume, locked or
// unlocked. A mounted volume can hide its own container file, which lies in
// the directory it is mounted on.
func homeEncrypted(home *xhome.Home) (bool, error) {
	vol := luks.NewVolumeFromHome(home)
	exists, err := vol.Lookup()
	if err != nil || exists {
		return exists, err
	}
	if !volumeOpen(vol.MapperName) {
		return false, nil
	}
	return volumeMounted(vol.MountPoint)
}

// resolvePlannedPath resolves the symlinks of path. For a path that does not
// exist yet it resolves the nearest existing parent; a symlink without a
// target is an error.
func resolvePlannedPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return resolved, err
	}
	if _, lerr := os.Lstat(path); !errors.Is(lerr, fs.ErrNotExist) {
		return "", err
	}
	parent, err := resolvePlannedPath(filepath.Dir(path))
	return filepath.Join(parent, filepath.Base(path)), err
}

// warnDataLeftInHome warns once when dir, the data directory in use, or else
// its login store is empty and the one in the xKey home holds data:
// XKEY_DATA_DIR moves no data. A directory that is not on the encrypted volume
// is not looked into and gives no answer. It runs until every comparison gave one
// or it warned, and not while the home is a locked volume, whose data cannot be
// seen.
func (a *App) warnDataLeftInHome(dir string) {
	if a.homeDataChecked || a.storageService != nil && a.storageService.RequireUnlocked() != nil {
		return
	}
	home, err := xhome.ResolvePlanned()
	if err != nil || dir == home.DataDir() {
		return
	}
	answered := true
	for _, check := range []struct {
		sub   string
		holds func(dir string) (bool, error)
	}{{"", hasFiles}, {xhome.AuthDirName, holdsLogin}} {
		holds := func(dir string) (bool, error) {
			// As before a store is opened: each directory can lie elsewhere
			// than the one it is in.
			if err := requireDataDirOnVolume(dir); err != nil {
				return false, err
			}
			return check.holds(dir)
		}
		used, old := filepath.Join(dir, check.sub), filepath.Join(home.DataDir(), check.sub)
		path := old
		left, err := holds(old)
		if left {
			var present bool
			path = used
			present, err = holds(used)
			left = !present
		}
		if err != nil {
			a.log.Error("cannot tell whether the xKey home holds data that is not in use", "path", path, "error", err)
			answered = false
			continue
		}
		if left {
			a.log.Warn("data directory is empty, but the one in the xKey home holds data; nothing is copied",
				"data_dir", used, "home_data_dir", old)
			answered = true
			break
		}
	}
	a.homeDataChecked = answered
}

// hasFiles reports whether dir holds a file at any depth. Directories and the
// marker files of a file store do not count: opening the login store creates
// them before anything is saved. Only a missing directory is empty: one that
// cannot be read is an error, unless a file is found next to it.
func hasFiles(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	for _, e := range entries {
		found := !e.IsDir() && !strings.HasPrefix(e.Name(), ".qrdb-file-")
		if e.IsDir() {
			var subErr error
			found, subErr = hasFiles(filepath.Join(dir, e.Name()))
			err = errors.Join(err, subErr)
		}
		if found {
			return true, nil
		}
	}
	return false, err
}

// holdsLogin reports whether the login store in dir holds a login token; the
// directory also holds server registrations. It makes no store in an empty
// directory.
func holdsLogin(dir string) (found bool, err error) {
	if found, err := hasFiles(dir); err != nil || !found {
		return false, err
	}
	store, err := tokenstore.Open(dir)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	entries, err := store.List(context.Background())
	return len(entries) > 0, err
}

// BackendRegistry returns the application's backend registry. It is safe
// for concurrent use and never returns nil after NewApp.
func (a *App) BackendRegistry() backendregistry.Registry {
	return a.backendRegistry
}

// populateBackendRegistry loads the unified config and registers backends
// in the registry. A fresh config's Backends section is pre-populated by
// config.DefaultConfig(); an existing config with an empty Backends section
// registers no local/remote entries here, but the software backend below is
// always registered regardless, so the registry is never empty. After a load
// that failed it can run again: the configured backends then take the place of
// the software backend that stood in for them.
func (a *App) populateBackendRegistry() {
	ucfg, err := config.Load()
	standIn := a.backendsErr != nil
	a.backendsErr = err
	if err != nil {
		// Unified config may not exist (first run). Register a minimal
		// software backend so the registry is never empty.
		a.log.Debug("unified config not available, registering software backend", "error", err)
		a.registerDefaultSoftwareBackend()
		return
	}

	if standIn {
		if unregErr := a.backendRegistry.Unregister("software"); unregErr != nil {
			a.log.Warn("failed to unregister the stand-in software backend", "error", unregErr)
		}
	}

	registered := 0

	for _, lb := range ucfg.Backends.Local {
		cat := backendregistry.BackendCategory(lb.Category)
		caps := defaultCapabilities(cat)

		backend := &backendregistry.RegisteredBackend{
			ID:           lb.ID,
			Location:     backendregistry.LocationLocal,
			Category:     cat,
			DisplayName:  lb.Name,
			Capabilities: caps,
			Metadata:     make(map[string]string),
		}
		if lb.PKCS11 != nil && lb.PKCS11.LibraryPath != "" {
			backend.Metadata["library_path"] = lb.PKCS11.LibraryPath
			if lb.PKCS11.SlotID != 0 {
				backend.Metadata[services.SlotBackendMetadataKey] = strconv.Itoa(lb.PKCS11.SlotID)
			}
		}

		// PKCS#11 backends require PIN authentication before they are usable,
		// so they start offline. Other local backends (software) are ready
		// immediately.
		if cat == backendregistry.CategoryPKCS11 {
			backend.SetState(backendregistry.StateOffline)
		} else {
			backend.SetState(backendregistry.StateReady)
		}

		if regErr := a.backendRegistry.Register(backend); regErr != nil {
			a.log.Warn("failed to register local backend", "id", lb.ID, "error", regErr)
			continue
		}
		registered++
	}

	for _, rb := range ucfg.Backends.Remote {
		backend := &backendregistry.RegisteredBackend{
			ID:          rb.ID,
			Location:    backendregistry.LocationRemote,
			Category:    backendregistry.CategoryXKMS,
			DisplayName: rb.Name,
			Capabilities: map[backendregistry.Capability]bool{
				backendregistry.CapSigning:    true,
				backendregistry.CapEncryption: true,
				backendregistry.CapPasswords:  true,
				backendregistry.CapPIV:        true,
				backendregistry.CapSSH:        true,
			},
			Metadata: map[string]string{
				"address":  rb.Address,
				"protocol": rb.Protocol,
			},
		}
		backend.SetState(backendregistry.StateOffline)

		if regErr := a.backendRegistry.Register(backend); regErr != nil {
			a.log.Warn("failed to register remote backend", "id", rb.ID, "error", regErr)
			continue
		}
		registered++
	}

	// Apply configured defaults.
	for cap, backendID := range ucfg.Backends.Defaults {
		if setErr := a.backendRegistry.SetDefault(
			backendregistry.Capability(cap), backendID,
		); setErr != nil {
			a.log.Warn("failed to set default backend", "capability", cap, "backend", backendID, "error", setErr)
		}
	}

	// Always register the software backend. It provides local key generation,
	// PIV certificates, FIDO2, passwords, and other core features that must
	// be available regardless of which hardware backends are configured.
	a.registerDefaultSoftwareBackend()

	a.log.Info("backend registry populated", "configured", registered, "software_always", true)
}

// registerDefaultSoftwareBackend ensures the software backend is always
// present in the registry. Software provides core features (local key
// generation, PIV, FIDO2, passwords) that must always be available.
func (a *App) registerDefaultSoftwareBackend() {
	// Check if already registered (e.g., from unified config).
	if _, err := a.backendRegistry.Get("software"); err == nil {
		return // already registered
	}

	backend := &backendregistry.RegisteredBackend{
		ID:           "software",
		Location:     backendregistry.LocationLocal,
		Category:     backendregistry.CategorySoftware,
		DisplayName:  "Local Software",
		Capabilities: defaultCapabilities(backendregistry.CategorySoftware),
		Metadata:     make(map[string]string),
	}
	backend.SetState(backendregistry.StateReady)

	if err := a.backendRegistry.Register(backend); err != nil {
		a.log.Error("failed to register default software backend", "error", err)
	}
}

// defaultCapabilities returns a default capability set for the given
// backend category. Additional capabilities can be discovered at runtime
// (e.g., after PKCS#11 token enumeration). The table is
// backendregistry.DefaultCapabilities, shared with the CLI.
func defaultCapabilities(cat backendregistry.BackendCategory) map[backendregistry.Capability]bool {
	return backendregistry.DefaultCapabilities(cat)
}

// restorePKCS11Modules re-registers PKCS#11 modules from the persisted
// config with the PKCS#11 service manager so they are available after restart.
func (a *App) restorePKCS11Modules() {
	ucfg, err := config.Load()
	if err != nil {
		a.log.Debug("restorePKCS11Modules: config not available", "error", err)
		return
	}

	restored := 0
	for _, lb := range ucfg.Backends.Local {
		if lb.Category != "pkcs11" || lb.PKCS11 == nil || lb.PKCS11.LibraryPath == "" {
			continue
		}
		// RegisterModule handles SoftHSM2 auto-config and idempotent re-registration.
		// We call the manager directly (not PKCS11Service.RegisterModule) to avoid
		// re-persisting to config on startup.
		if a.pkcs11Service != nil {
			if _, regErr := a.pkcs11Service.RegisterModuleFromConfig(lb.ID, lb.PKCS11.LibraryPath, lb.Name); regErr != nil {
				a.log.Warn("failed to restore PKCS#11 module from config",
					"id", lb.ID, "library", lb.PKCS11.LibraryPath, "error", regErr)
				continue
			}
			restored++
		}
	}

	if restored > 0 {
		a.log.Info("PKCS#11 modules restored from config", "count", restored)
	}
}

// initLocalPIV initializes the local PIV manager. When barrierBackend
// is non-nil, PIV certificates are stored through the barrier with a
// "piv/" prefix for transparent AES-256-GCM encryption. When
// barrierBackend is nil, a plain backend from openStore (the configured
// go-qrdb engine) is created under the given data directory.
//
// Each backend gets its own namespaced PIV certificate store so that
// certificates from one backend (e.g., "software") do not appear when
// listing another (e.g., "tpm2"). The "software" backend uses the root
// storage path for backward compatibility with existing certificates.
// All other backends store certificates under "backends/{category}/".
//
// Stores are registered under both the registry ID and the category
// name so that lookups from the GUI (registry IDs) and from xkms
// (category names) both succeed.
func initLocalPIV(log *slog.Logger, dir string, barrierBackend xkmssdk.StorageBackend,
	backendIDs []string, registry backendregistry.Registry,
	openStore func(string) (xkmssdk.StorageBackend, error)) (xkmssdk.PIVCertificateStorage, xkmssdk.StorageBackend, bool) {
	if dir == "" {
		return nil, nil, false
	}

	var pivBackend xkmssdk.StorageBackend
	if barrierBackend != nil {
		pivBackend = barrierBackend
	} else {
		pivDir := filepath.Join(dir, "piv")
		if err := os.MkdirAll(pivDir, 0700); err != nil {
			log.Warn("failed to create PIV data directory", "error", err)
			return nil, nil, false
		}

		fb, err := openStore(pivDir)
		if err != nil {
			log.Warn("failed to create PIV storage backend", "error", err)
			return nil, nil, false
		}
		pivBackend = fb
	}

	// The software backend uses the root path (no prefix).
	pivFileStore, err := newPIVFileStore(pivBackend)
	if err != nil {
		log.Warn("failed to create PIV file store", "error", err)
		if barrierBackend == nil {
			closeBackend(log, pivBackend)
		}
		return nil, nil, false
	}

	// Create per-backend PIV stores with namespaced storage paths.
	// The software backend reuses the root-level store. Other backends (tpm2, pkcs11, etc.) get isolated
	// namespaces under "backends/{category}/" so certificates from one
	// backend never appear when listing another.
	stores := make(map[string]xkmssdk.PIVCertificateStorage, len(backendIDs)*2)
	for _, id := range backendIDs {
		cat := id
		if registry != nil {
			if rb, regErr := registry.Get(id); regErr == nil {
				cat = string(rb.Category)
			}
		}

		// Software backend uses the root path.
		if cat == "software" {
			stores[id] = pivFileStore
			if cat != id {
				stores[cat] = pivFileStore
			}
			continue
		}

		// PKCS#11 backends get on-device cert storage when the user
		// connects the token (via the connect hook). At init time we
		// use file storage as a placeholder.

		// Other backends get a namespaced store.
		nsStore, nsStoreErr := newNamespacedPIVStore(pivBackend, cat)
		if nsStoreErr != nil {
			log.Warn("failed to create namespaced PIV store, using shared store",
				"backend", id, "category", cat, "error", nsStoreErr)
			stores[id] = pivFileStore
			if cat != id {
				stores[cat] = pivFileStore
			}
			continue
		}

		stores[id] = nsStore
		if cat != id {
			stores[cat] = nsStore
		}
	}

	// Always ensure "software" is registered as a fallback.
	if _, ok := stores["software"]; !ok {
		stores["software"] = pivFileStore
	}

	// Factory for creating PIV stores on demand when a backend is requested
	// that wasn't pre-registered (e.g., PKCS#11 modules added via admin area).
	storeFactory := func(backendName string) (xkmssdk.PIVCertificateStorage, error) {
		if backendName == "software" || backendName == "" {
			return pivFileStore, nil
		}

		// PKCS#11 backends get on-device cert storage when the connect
		// hook fires; the store factory returns file storage as a fallback.

		return newNamespacedPIVStore(pivBackend, backendName)
	}

	if err := xkmssdk.InitializePIV(&xkmssdk.PIVManagerConfig{
		Stores:       stores,
		StoreFactory: storeFactory,
	}); err != nil {
		log.Warn("failed to initialize PIV manager", "error", err)
		return nil, nil, false
	}

	log.Info("local PIV storage initialized", "dir", dir,
		"barrier_active", barrierBackend != nil, "backends", len(stores))
	return pivFileStore, pivBackend, true
}

// newPIVFileStore returns a software PIV certificate store persisting through
// a DAO factory over backend. The caller keeps ownership of backend.
func newPIVFileStore(backend xkmssdk.StorageBackend) (xkmssdk.PIVCertificateStorage, error) {
	daos, err := xkmssdk.NewBackendDAOFactory(backend)
	if err != nil {
		return nil, err
	}
	store, err := xkmssdk.NewPIVFileBackend(&xkmssdk.PIVFileStorageConfig{DAOs: daos})
	if err != nil {
		return nil, err
	}
	return store, nil
}

// newNamespacedPIVStore returns a PIV certificate store isolated under
// "backends/{name}/" of backend, so one backend's certificates never appear
// when listing another's.
func newNamespacedPIVStore(backend xkmssdk.StorageBackend, name string) (xkmssdk.PIVCertificateStorage, error) {
	ns, err := xkmssdk.NewStoragePrefixBackend(backend, "backends/"+name+"/")
	if err != nil {
		return nil, err
	}
	return newPIVFileStore(ns)
}

// closeBackend is a helper that closes a xkmssdk.StorageBackend and logs any error.
func closeBackend(log *slog.Logger, b xkmssdk.StorageBackend) {
	if err := b.Close(); err != nil {
		log.Warn("failed to close storage backend", "error", err)
	}
}

// storageEngineKind resolves the go-qrdb storage engine backing all local
// persistence. It reads State.StorageEngine from the unified config and
// defaults to the file engine, whose flat <dir>/<key> layout matches xkey's
// historical on-disk format (no data migration). The engine is kept for the
// life of the App only after a load that succeeded: a config that cannot be
// loaded is an ErrConfigLoad error, and the next call loads it again.
func (a *App) storageEngineKind() (xkmssdk.StorageEngineKind, error) {
	a.storageEngineMu.Lock()
	defer a.storageEngineMu.Unlock()
	if a.storageEngine == "" {
		ucfg, err := config.Load()
		if err != nil {
			return "", &SentinelCauseError{Sentinel: ErrConfigLoad, Cause: err}
		}
		a.storageEngine = "file"
		if ucfg.State.StorageEngine != "" {
			a.storageEngine = ucfg.State.StorageEngine
		}
	}
	return xkmssdk.StorageEngineKind(a.storageEngine), nil
}

// openStore creates a xkmssdk.StorageBackend rooted at dir using the configured
// storage engine. It is the single construction point for xkey's local file
// stores, so flipping State.StorageEngine switches the underlying engine
// (file, pebble, memory) without changing any call site.
func (a *App) openStore(dir string) (xkmssdk.StorageBackend, error) {
	kind, err := a.storageEngineKind()
	if err != nil {
		return nil, err
	}
	return xkmssdk.StorageOpenEngine(xkmssdk.StorageEngineConfig{Kind: kind, Path: dir})
}

// closeStaticPWStore closes the static password store and then the file
// backend it was opened over, if this App owns one.
func (a *App) closeStaticPWStore() error {
	var err error
	if a.staticpwStore != nil {
		err = a.staticpwStore.Close()
	}
	if a.staticpwBackend != nil {
		err = errors.Join(err, a.staticpwBackend.Close())
	}
	return err
}

// closeAuditStore closes the audit store and with it the sink it owns,
// releasing the durable sink's writer lock so the next launch can open it.
func (a *App) closeAuditStore() error {
	if a.auditStore == nil {
		return nil
	}
	return a.auditStore.Close()
}

// openDataDir is initializeDataDir behind the storage engine: when the config
// that names the engine cannot be loaded, it returns that error and opens no
// store.
func (a *App) openDataDir() error {
	if _, err := a.storageEngineKind(); err != nil {
		// The app can be unlocked once the config is repaired: the attempts
		// must count against the stored budget by then.
		return errors.Join(err, a.resolveDataDir())
	}
	if err := a.recoverBackends(); err != nil {
		return err
	}
	return a.initializeDataDir()
}

// recoverBackends registers the configured backends and PKCS#11 modules that
// NewApp left out because the config could not be loaded then. The stores of
// the data directory are opened for the registered backends, so this comes
// before them.
func (a *App) recoverBackends() error {
	if a.backendsErr == nil {
		return nil
	}
	a.populateBackendRegistry()
	if a.backendsErr != nil {
		return &SentinelCauseError{Sentinel: ErrConfigLoad, Cause: a.backendsErr}
	}
	a.restorePKCS11Modules()
	return nil
}

// resolveDataDir finds the data directory and connects the app lock to the
// unlock-attempt budget stored in it. It opens no store. A configured but
// locked LUKS volume is an error, because the directory found then would lie
// beneath the unmounted mount point. A directory that cannot be used is an
// ErrDataDirInit error.
func (a *App) resolveDataDir() error {
	if a.storageService != nil {
		if err := a.storageService.RequireUnlocked(); err != nil {
			return err
		}
	}
	if a.dataDir == "" {
		dir, err := dataDir()
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrDataDirInit, Cause: err}
		}
		a.dataDir = dir
	}
	if a.appLockService != nil {
		a.appLockService.SetDataDir(a.dataDir)
	}
	return nil
}

// prepareUnlock makes sure that an unlock can be judged before its PIN is
// checked. A startup that stopped early leaves the attempt budget in memory
// and the PIN service without a backend, and without the storage engine the
// barrier looks as if it did not exist. All of that is put right here once
// the cause is gone; until then the error refuses the unlock.
func (a *App) prepareUnlock() error {
	if err := a.resolveDataDir(); err != nil {
		return &SentinelCauseError{Sentinel: services.ErrAppLockAttemptsUnavailable, Cause: err}
	}
	return a.preparePINService()
}

// initializeDataDir creates the data directory structure and opens all
// file-backed stores, wiring them to the services that were constructed
// with nil stores. This must be called AFTER the LUKS/storage decision
// so that ~/.xkey/data/ is created on the correct filesystem. Callers go
// through openDataDir.
func (a *App) initializeDataDir() error {
	if a.dataDirInit {
		return ErrDataDirAlreadyInit
	}

	// Fail closed on a configured-but-locked LUKS volume: refuse to open any
	// store rather than silently writing to the plain, unencrypted directory
	// beneath an unmounted mount point. This is a defense-in-depth backstop
	// behind startupReturningUser's own LUKS check (which normally keeps
	// initializeDataDir from being called at all while locked, instead
	// emitting EventStorageLUKSLocked for the frontend's unlock dialog) —
	// it also covers callers added later, and the setup wizard and
	// PostUnlockInitialize paths that call initializeDataDir directly once
	// they believe the volume is mounted. No-LUKS configurations are
	// unaffected: RequireUnlocked returns nil immediately.
	err := a.resolveDataDir()
	dir := a.dataDir
	if err == nil {
		// Also for a directory resolved earlier: the volume can be newer, and
		// only the unlocked volume shows the symlinks on it.
		if dirErr := makeDataDir(dir); dirErr != nil {
			err = &SentinelCauseError{Sentinel: ErrDataDirInit, Cause: dirErr}
		}
	}
	if err != nil {
		if errors.Is(err, ErrDataDirInit) {
			services.EndImportDir(a.storageService)
		}
		return err
	}
	a.warnDataLeftInHome(dir) // before the stores below put files in dir
	if err := services.BindImportDir(a.storageService, dir); err != nil {
		a.log.Warn("password imports are off", "error", err)
	}

	// Get barrier backend (nil if barrier not active). Without one the stores
	// below open their file fallback, so it must be known that no root key
	// exists or that its barrier is only sealed: a failed lookup stops here.
	barrierBackend := a.barrierService.GetBackend()
	if barrierBackend == nil {
		if err := a.barrierService.GetSealInfo().ProbeErr; err != nil {
			return &SentinelCauseError{Sentinel: ErrDataDirInit, Cause: err}
		}
	}
	if a.autofillService != nil {
		// A file that cannot be read is left as it is; it must not keep the
		// stores from opening.
		path := filepath.Join(dir, "extension", "autofill", "ignored.json")
		if err := services.OpenIgnoredDomains(a.autofillService, path); err != nil {
			a.log.Error("ignored sites not loaded", "path", path, "error", err)
		}
	}

	// Audit store, before any store or service is wired: with the barrier
	// unsealed, move from the start-up ring to a sink that persists each
	// hash-chained record through the barrier, so the audit trail is
	// encrypted at rest; what was logged so far is replayed into it. With no
	// barrier nothing is persisted: the events stay in the in-process ring,
	// never in a plaintext file. A barrier whose audit sink cannot open fails
	// initialisation with ErrAuditSinkUnavailable before any store opens:
	// security operations must not run with their audit records silently
	// downgraded to memory.
	if err := a.moveAuditStoreBehindBarrier(dir, barrierBackend); err != nil {
		return &SentinelCauseError{Sentinel: ErrAuditSinkUnavailable, Cause: err}
	}

	// OATH store — one partition per OATH-capable backend
	// (backendregistry.ConfiguredFor),
	// encrypted via barrier or plain file fallback; the same construction
	// as the CLI's openOATHStore.
	var oathCfg *config.Config
	if ucfg, cfgErr := config.Load(); cfgErr == nil {
		oathCfg = ucfg
	} else {
		a.log.Debug("unified config not available, OATH uses the default backend only", "error", cfgErr)
	}
	oathIDs, oathDefault := backendregistry.ConfiguredFor(oathCfg, backendregistry.CapOATH)
	oathStore, oathErr := oath.OpenStores(barrierBackend, filepath.Join(dir, "oath.json"), oathIDs, oathDefault)
	if oathErr != nil {
		a.log.Warn("failed to open OATH store", "error", oathErr)
	} else {
		a.oathStore = oathStore
		a.oathService.SetStore(oathStore)
		services.SetImportAccountStore(a.staticPWService, oathStore)
	}

	// FIDO2 credential storage — encrypted via barrier or plain file fallback.
	if barrierBackend != nil {
		fido2Storage, fErr := authenticator.NewBackendStorage(barrierBackend, "fido2/xkey/")
		if fErr != nil {
			a.log.Warn("failed to open FIDO2 storage", "error", fErr)
		} else {
			a.fido2Storage = fido2Storage
			a.fido2Service.SetStorage(fido2Storage)
		}
	} else {
		fido2Dir := filepath.Join(dir, "fido2")
		fido2Backend, fErr := a.openStore(fido2Dir)
		if fErr != nil {
			a.log.Warn("failed to create FIDO2 storage backend", "error", fErr)
		} else {
			fido2Storage, f2Err := authenticator.NewBackendStorage(fido2Backend, "xkey/")
			if f2Err != nil {
				a.log.Warn("failed to open FIDO2 storage", "error", f2Err)
			} else {
				a.fido2Storage = fido2Storage
				a.fido2Service.SetStorage(fido2Storage)

				// go-qrdb's barrier is the only at-rest encryption in this
				// stack; without one this store has none. Warn once per
				// store open rather than refusing or silently falling back.
				a.log.Warn("passkey store is unencrypted at rest: private keys are stored in plaintext",
					"path", fido2Dir,
					"remedy", "run 'xkey barrier init' to encrypt the passkey store")
			}
		}
	}

	// FIDO2 RP policy store — encrypted via barrier or plain file fallback.
	if barrierBackend != nil {
		rpPolicyStore, rpErr := authenticator.NewBackendRPPolicyStore(barrierBackend, "fido2/authenticator/rp-policies/")
		if rpErr != nil {
			a.log.Warn("failed to create FIDO2 RP policy store", "error", rpErr)
		} else {
			a.fido2Service.SetRPPolicyStore(rpPolicyStore)
		}
	} else {
		rpBackend, rpErr := a.openStore(filepath.Join(dir, "fido2"))
		if rpErr != nil {
			a.log.Warn("failed to create FIDO2 RP policy backend", "error", rpErr)
		} else {
			rpPolicyStore, rp2Err := authenticator.NewBackendRPPolicyStore(rpBackend, "xkey/rp-policies/")
			if rp2Err != nil {
				a.log.Warn("failed to create FIDO2 RP policy store", "error", rp2Err)
			} else {
				a.fido2Service.SetRPPolicyStore(rpPolicyStore)
			}
		}
	}

	// Static password storage — encrypted via barrier or plain file fallback.
	if barrierBackend != nil {
		spwStore, spwErr := staticpw.NewBackendStore(barrierBackend)
		if spwErr != nil {
			a.log.Warn("failed to create barrier password store", "error", spwErr)
		} else {
			a.staticpwStore = spwStore
			a.staticpwBackendKind = staticPWBackendBarrier
			a.staticPWService.SetStore(spwStore)
			a.log.Info("static password store using barrier backend")
		}
	} else {
		spwBackend, spwErr := a.openStore(filepath.Join(dir, "passwords"))
		if spwErr != nil {
			a.log.Warn("failed to create password file store", "error", spwErr)
		} else if spwStore, storeErr := staticpw.NewBackendStore(spwBackend); storeErr != nil {
			a.log.Warn("failed to create password store", "error", errors.Join(storeErr, spwBackend.Close()))
		} else {
			a.staticpwStore = spwStore
			a.staticpwBackend = spwBackend
			a.staticpwBackendKind = staticPWBackendFile
			a.staticPWService.SetStore(spwStore)
			a.log.Info("static password store using file backend (no barrier)")
		}
	}

	// Team store for password sharing — uses barrier backend when available,
	// falls back to file backend otherwise.
	{
		var teamBackend xkmssdk.StorageBackend
		if barrierBackend != nil {
			teamBackend = barrierBackend
		} else {
			fb, fbErr := a.openStore(filepath.Join(dir, "teams"))
			if fbErr != nil {
				a.log.Warn("failed to create team file store", "error", fbErr)
			} else {
				teamBackend = fb
			}
		}
		if teamBackend != nil {
			teamDAOs, daoErr := xkmssdk.NewBackendDAOFactory(teamBackend)
			if daoErr != nil {
				a.log.Warn("failed to create team DAO factory", "error", daoErr)
			} else {
				teamStore, tsErr := staticpw.NewDAOTeamStore(teamDAOs)
				if tsErr != nil {
					a.log.Warn("failed to create team store", "error", tsErr)
				} else {
					a.teamService.SetStore(teamStore)
					a.log.Info("team store initialized")
				}
			}
		}
	}

	// Trust store for trusted CA certificates -- encrypted via barrier or plain file fallback.
	if barrierBackend != nil {
		ts, tsErr := truststore.NewBackendStore(barrierBackend, "trust/")
		if tsErr != nil {
			a.log.Warn("failed to create trust backend store", "error", tsErr)
		} else {
			a.trustStore = ts
			a.trustService.SetStore(ts)
			a.tpmService.SetTrustStore(ts)
			a.phoneService.SetTrustStore(ts)
			a.log.Info("trust store using barrier backend")
		}
	} else {
		trustStorePath := filepath.Join(dir, "trust")
		ts, tsErr := xkeytrust.Open(trustStorePath)
		if tsErr != nil {
			a.log.Warn("failed to open trust store", "error", tsErr)
		} else {
			a.trustStore = ts
			a.trustService.SetStore(ts)
			a.tpmService.SetTrustStore(ts)
			a.phoneService.SetTrustStore(ts)
		}
	}

	// Export browser trust bundle from the trust store. Bootstrap CA
	// certificates and any certs tagged "browser-export" are written as a
	// PEM bundle to ~/.xkey/data/browser/trust-bundle.pem. The browser
	// service uses this bundle to set SSL_CERT_FILE when launching browsers.
	browserBundlePath := filepath.Join(dir, "browser", "trust-bundle.pem")
	if a.browserService != nil {
		a.browserService.SetTrustBundlePath(browserBundlePath)

		// Only generate the bundle on startup if the user has opted in.
		browserCfg := a.browserService.GetConfig()
		if browserCfg.IncludeTrustBundle {
			if count, bundleErr := a.trustService.ExportBrowserTrustBundle(browserBundlePath); bundleErr != nil {
				a.log.Warn("failed to export browser trust bundle", "error", bundleErr)
			} else if count > 0 {
				a.log.Info("exported browser trust bundle", "certs", count, "path", browserBundlePath)
			}
		}
	}

	// Wire TPM data directory for handle descriptions and CA storage.
	a.tpmService.SetDataDir(dir)

	// Local TPM policy service -- normally already open, since startup opens
	// it before the barrier for auto-unseal; opened here on first run.
	a.ensureLocalTPMPolicies()

	// OIDC callback listener — the oidc section of the unified config, so
	// the GUI login binds the same host and port the CLI does. Load returns
	// the defaults when no file exists, so an error means the operator's
	// configuration is broken; the login then fails closed rather than
	// binding the built-in callback in its place.
	if ucfg, cfgErr := config.Load(); cfgErr == nil {
		a.oidcService.SetCallback(ucfg.OIDC.CallbackHost, ucfg.OIDC.CallbackPort)
	} else {
		a.log.Error("unified config failed to load; OIDC login is disabled until it is fixed", "error", cfgErr)
		a.oidcService.SetCallbackUnavailable(cfgErr)
	}

	// OIDC provider config — encrypted via barrier when available; OIDC
	// tokens themselves are barrier-encrypted or, with no barrier, held in
	// memory only for the session (SetDataDir warns once; go-xkms#1203).
	if barrierBackend != nil {
		if oidcErr := a.oidcService.SetBackend(barrierBackend, "oidc/"); oidcErr != nil {
			a.log.Warn("failed to set OIDC barrier backend", "error", oidcErr)
		}
		a.oidcOnBarrier.Store(true)
	} else {
		oidcDataDir := filepath.Join(dir, "oidc")
		if mkErr := os.MkdirAll(oidcDataDir, 0700); mkErr != nil {
			a.log.Warn("failed to create OIDC data directory", "error", mkErr)
		} else {
			a.oidcService.SetDataDir(oidcDataDir)
		}
	}

	// PIV storage — encrypted via barrier or plain file fallback.
	// Collect all local backend IDs with PIV capability so the cert
	// store is registered for each, enabling backend switching.
	var pivBackendIDs []string
	for _, b := range a.backendRegistry.ListByCapability(backendregistry.CapPIV) {
		if b.Location == backendregistry.LocationLocal {
			pivBackendIDs = append(pivBackendIDs, b.ID)
		}
	}
	pivFileStore, pivStorageBE, pivOK := initLocalPIV(a.log, dir, barrierBackend, pivBackendIDs, a.backendRegistry, a.openStore)
	if pivOK {
		a.pivService.SetLocalEnabled(true)
		a.pivFileStore = pivFileStore
		a.pivStorageBE = pivStorageBE
	}

	// Sealed blob storage lives under the data directory.
	newSealDir := filepath.Join(dir, "sealed")
	if err := services.OpenSealStorage(a.sealService, newSealDir); err != nil {
		a.log.Warn("failed to set seal storage directory", "dir", newSealDir, "error", err)
	}
	// Route sealed blob storage through the barrier when active.
	if barrierBackend != nil {
		a.sealService.SetBackend(barrierBackend, "sealed/")
		a.log.Info("sealed blob store using barrier backend")
	}

	// Wire the SSH services: build an embedded SSH client whose key
	// generation and signing are delegated to the user-selected crypto
	// backend (software / tpm2 / pkcs11 / cloud). For hardware backends the
	// private key never leaves the device. SSH metadata lives in the shared
	// SSH store (xkey/pkg/sshstore) — barrier-routed and encrypted at rest
	// when the barrier is active, otherwise a plain engine store rooted at
	// dataDir/ssh. Wired here (not in NewApp) so the barrier decision and
	// the resolved data directory are both known.
	a.initializeSSHServices(dir, barrierBackend)

	// Initialize the PIN service before the authenticator below: the
	// authenticator publishes a.pinService as its PINVerifier the moment it
	// is constructed, so anything reachable through it (virtual FIDO2 HID,
	// browser extension autofill) must find a fully populated PIN backend
	// on its very first call. initPINService only needs a.dataDir (set
	// above), a.tpmAccessor and a.storageEngineKind(), none of which depend
	// on the authenticator, so this ordering carries no cost (go-xkms#640).
	// It does not depend on the barrier either — see the pre-unseal call in
	// startupReturningUser for the same reasoning.
	a.initPINService()

	// Initialize local key store via embedded SDK.
	// This provides in-process key management without a remote server connection.
	a.initLocalKeyStore(barrierBackend)

	// Initialize shared FIDO2 authenticator for autofill CTAP2 authentication.
	// This authenticator is shared between the USB HID virtual device and the
	// browser extension autofill service, so both use the same credentials,
	// PIN, and key backend. Its PINVerifier (a.pinService) is already fully
	// wired by this point.
	a.initializeAuthenticator()

	// Initialize pairing verifier for extension identity binding.
	pairingDir := filepath.Join(dir, "extension")
	if mkErr := os.MkdirAll(pairingDir, 0700); mkErr != nil {
		a.log.Warn("failed to create extension pairing directory", "error", mkErr)
	} else {
		pairingStatePath := filepath.Join(pairingDir, "pairing.json")
		verifier, vErr := nativemsg.NewPairingVerifier(pairingStatePath)
		if vErr != nil {
			a.log.Warn("failed to create pairing verifier", "error", vErr)
		} else {
			a.pairingService.SetVerifier(verifier)
			a.log.Info("extension pairing verifier initialized", "state_path", pairingStatePath)
		}
	}

	// Agent enrollment records live in the CLI's FileStore, so agents
	// enrolled from either entry point are listed and managed by both.
	if agentStore, agErr := agent.NewFileStore(agent.EnrollmentStoreDir(dir), a.log); agErr != nil {
		a.log.Warn("agent enrollment disabled: failed to open the enrollment store", "error", agErr)
	} else {
		a.agentService.SetEnrollmentStore(agentStore)
	}

	a.dataDirInit = true
	a.log.Info("data directory initialized", "dir", dir,
		"barrier_active", barrierBackend != nil)
	return nil
}

// initializeSSHServices wires the SSH key, profile, connect, console, and
// local services over the shared SSH store (xkey/pkg/sshstore). When the
// barrier is active the store is barrier-routed (encrypted at rest);
// otherwise a plain engine store rooted at dir/ssh is used.
//
// All five ssh*Service fields are unconditionally constructed in NewApp
// (the only production App constructor), so they are never nil here.
// Test harnesses that build an App composite literal directly must
// populate them (see init_data_dir_test.go).
// moveAuditStoreBehindBarrier moves the audit store to a BarrierSink over
// the barrier backend's audit prefix. It does nothing without a barrier, or
// when the store already writes through one (a second data-dir open must
// not replay the stored records into themselves). The sink holds the
// writer lock dir/audit.lock for its lifetime, so a second xkey process on
// the same data dir cannot append to the same chain. A command holds that lock
// for one key-use event at a time, and the open waits for it.
func (a *App) moveAuditStoreBehindBarrier(dir string, barrierBackend xkmssdk.StorageBackend) error {
	if barrierBackend == nil {
		a.log.Info("audit events kept in memory only: no barrier to encrypt them at rest")
		a.auditStore.KeepInMemory()
		return nil
	}
	if a.auditStore.SealedAtRest() {
		return nil
	}
	sink, err := audit.OpenDataDirSink(context.Background(), barrierBackend, dir, auditRingCapacity)
	if err != nil {
		return fmt.Errorf("open the barrier audit sink: %w", err)
	}
	if err := a.auditStore.MoveTo(sink); err != nil {
		_ = sink.Close()
		return fmt.Errorf("move the audit store behind the barrier: %w", err)
	}
	a.log.Info("audit store persisted through the barrier")
	return nil
}

func (a *App) initializeSSHServices(dir string, barrierBackend xkmssdk.StorageBackend) {
	a.sshLocalService.SetLogger(a.log)

	kind, kindErr := a.storageEngineKind()
	if kindErr != nil {
		a.log.Warn("SSH service disabled: storage engine unknown", "error", kindErr)
		return
	}
	sshStorage, sshStoreErr := sshstore.ResolveBackend(dir, kind, barrierBackend)
	if sshStoreErr != nil {
		a.log.Warn("SSH service disabled: failed to open ssh store", "error", sshStoreErr)
		return
	}
	sshKV, kverr := xkmssdk.NewKVStoreAdapter(sshStorage)
	if kverr != nil {
		a.log.Warn("SSH service disabled: failed to adapt ssh store", "error", kverr)
		return
	}
	sshDAOs := xkmssdk.NewStoreDAOFactory(sshKV)
	sshStores, serr := sshclient.NewStores(sshDAOs)
	if serr != nil {
		a.log.Warn("SSH service disabled: failed to build ssh stores", "error", serr)
		return
	}

	provider, perr := sshclient.NewBackendProvider(func(_ context.Context, backendID string) (xkmssdk.KeyProvider, error) {
		b, gerr := xkmssdk.GetBackend(backendID)
		if gerr != nil {
			return nil, gerr
		}
		return b.KeyProvider(), nil
	})
	if perr != nil {
		a.log.Warn("SSH service disabled: failed to build backend provider", "error", perr)
		return
	}

	sshEmbedded, cerr := sshclient.NewEmbedded(sshclient.EmbeddedOptions{
		Stores:          sshStores,
		BackendProvider: provider,
	})
	if cerr != nil {
		a.log.Warn("SSH service disabled: failed to build embedded client", "error", cerr)
		return
	}

	a.sshService.SetEmbeddedClient(sshEmbedded)
	a.sshService.SetRegistry(a.backendRegistry)
	a.sshService.SetAuditLogger(a.auditStore)
	a.sshService.SetLogger(a.log)
	a.sshHostKeyService.SetEmbeddedClient(sshEmbedded)
	a.sshHostKeyService.SetAuditLogger(a.auditStore)
	a.sshAuthorizedKeyService.SetEmbeddedClient(sshEmbedded)
	a.sshAuthorizedKeyService.SetAuditLogger(a.auditStore)
	a.log.Info("SSH service initialized", "barrier_routed", barrierBackend != nil)

	// SSH connection profiles (folder hierarchy) share the SSH storage.
	if profileStore, pserr := sshclient.NewProfileStore(sshDAOs); pserr != nil {
		a.log.Warn("SSH profiles disabled: failed to build profile store", "error", pserr)
	} else {
		a.sshProfileService.SetStore(profileStore)
	}

	// SSH connection launcher: serves the chosen key over an in-process
	// agent and seeds/syncs host-key pins for the system ssh client.
	hostKeyStore, hkerr := sshclient.NewHostKeyStore(sshDAOs)
	if hkerr != nil {
		a.log.Warn("SSH connect disabled: failed to build host-key store", "error", hkerr)
		return
	}
	a.sshConnectService.SetSSHClient(sshEmbedded)
	a.sshConnectService.SetHostKeyStore(hostKeyStore)
	a.sshConnectService.SetProfileService(a.sshProfileService)
	a.sshConnectService.SetLogger(a.log)
	a.log.Info("SSH connect service initialized")

	// Embedded (in-browser) console: a loopback WebSocket server bridging
	// xterm.js to an interactive SSH PTY via the SDK console handler.
	// Reuses the same key signer + host-key store.
	a.sshConsoleService.SetSSHClient(sshEmbedded)
	a.sshConsoleService.SetHostKeyStore(hostKeyStore)
	a.sshConsoleService.SetProfileService(a.sshProfileService)
	a.sshConsoleService.SetLogger(a.log)

	// Persisted console sessions (opt-in per session) share the SSH storage;
	// memory-only sessions never touch this store.
	if sessionStore, sserr := sshclient.NewConsoleSessionStore(sshDAOs); sserr != nil {
		a.log.Warn("SSH persistent sessions disabled: failed to build session store", "error", sserr)
	} else {
		a.sshConsoleService.SetSessionStore(sessionStore)
	}
	a.log.Info("SSH console service initialized")
}

// initializeAuthenticator creates a shared FIDO2 authenticator instance and
// wires it to both the FIDO2 device service (USB HID) and the autofill service
// (CTAP2 challenge-response). The authenticator uses the FIDO2 storage that was
// already initialized in initializeDataDir(), so credentials and PIN state are
// shared across all consumers.
func (a *App) initializeAuthenticator() {
	if a.fido2Storage == nil {
		a.log.Warn("cannot initialize authenticator: FIDO2 storage unavailable")
		return
	}

	// Read FIDO2 settings from GUI config, with secure defaults.
	requireUP := true
	enableIntentCheck := false
	if a.config != nil {
		requireUP = a.config.FIDO2RequireUserPresence
		enableIntentCheck = a.config.FIDO2UserIntentCheck
	}

	// Initialize the composite FIDO2 key backend. Backends are registered from
	// the go-xkms service via BackendAdapter, which delegates all crypto to the
	// existing KeyProvider implementations. No per-backend FIDO2 code needed.
	composite := keybackend.NewCompositeBackend(xkmssdk.BackendTypeSoftware)
	a.fido2KeyBackend = composite

	// Register all available go-xkms backends as FIDO2 key backends.
	if swBackend, swErr := xkmssdk.GetBackend("software"); swErr == nil {
		adapter := keybackend.NewBackendAdapter(swBackend.KeyProvider(), xkmssdk.BackendTypeSoftware)
		adapter.SetLogger(a.log)
		var backend keybackend.FIDO2KeyBackend = adapter
		composite.Register(xkmssdk.BackendTypeSoftware, backend)
	}
	if tpm2Backend, tpmErr := xkmssdk.GetBackend("tpm2"); tpmErr == nil {
		adapter := keybackend.NewBackendAdapter(tpm2Backend.KeyProvider(), xkmssdk.BackendTypeTPM2)
		adapter.SetLogger(a.log)
		var backend keybackend.FIDO2KeyBackend = adapter
		composite.Register(xkmssdk.BackendTypeTPM2, backend)
		a.log.Info("FIDO2 TPM2 key backend registered")
	}

	// Register configured cloud KMS backends (AWS/GCP/Azure) as FIDO2 key
	// backends. Cloud KeyProviders satisfy the same KeyProvider contract, so
	// BackendAdapter exposes them for FIDO2 credential creation and signing
	// exactly like software and TPM. Only backends that are actually configured
	// (GetBackend succeeds) register; the rest are skipped silently, so an
	// install with no cloud credentials is unaffected.
	cloudFIDO2Backends := []struct {
		name string
		bt   xkmssdk.BackendType
	}{
		{"awskms", xkmssdk.BackendTypeAWSKMS},
		{"gcpkms", xkmssdk.BackendTypeGCPKMS},
		{"azurekv", xkmssdk.BackendTypeAzureKV},
	}
	for _, cb := range cloudFIDO2Backends {
		cloudBackend, cloudErr := xkmssdk.GetBackend(cb.name)
		if cloudErr != nil {
			continue
		}
		adapter := keybackend.NewBackendAdapter(cloudBackend.KeyProvider(), cb.bt)
		adapter.SetLogger(a.log)
		var backend keybackend.FIDO2KeyBackend = adapter
		composite.Register(cb.bt, backend)
		a.log.Info("FIDO2 cloud key backend registered", "backend", cb.name)
	}

	a.log.Info("FIDO2 composite key backend initialized",
		"default", xkmssdk.BackendTypeSoftware,
		"backends", composite.Backends())

	// The attestation format lives in the unified xkey config
	// (`fido2.attestation`). Reading it here is what makes the setting take
	// effect in the GUI; omitting it silently pinned every GUI registration to
	// "none" regardless of configuration.
	attestationFormat := authenticator.AttestationFormatNone
	if ucfg, cfgErr := config.Load(); cfgErr == nil && ucfg.FIDO2.Attestation != "" {
		attestationFormat = ucfg.FIDO2.Attestation
	}

	// User presence is collected through the GUI prompt. This is installed at
	// construction rather than left to AttachPresenceHandler below, because a
	// nil handler is refused outright (#317) -- and because the handler this
	// replaces was an auto-grant default that approved every ceremony.
	//
	// a.deviceNotifier is not populated until a later startup phase, so this
	// handler starts without one: a SocketHandler with no notifier prompts
	// nobody and its requests time out, which is a refusal. Nothing can be
	// authorized in the window before AttachPresenceHandler supplies the real
	// notifier, which is the correct direction to fail.
	presenceHandler := presence.NewSocketHandler(a.deviceNotifier, a.log)

	auth, err := authenticator.NewAuthenticator(&authenticator.Config{
		Storage:             a.fido2Storage,
		KeyBackend:          composite,
		UserPresenceHandler: presenceHandler,
		// One product, one AAGUID: authenticator.DefaultAAGUID is the single
		// definition every xkey entry point reports.
		AAGUID:                     authenticator.DefaultAAGUID,
		AttestationFormat:          attestationFormat,
		EnablePIN:                  true,
		EnableResidentKey:          true,
		EnableCredentialManagement: true,
		EnableHMACSecret:           true,
		RequireUserPresence:        requireUP,
		EnableUserIntentCheck:      enableIntentCheck,
		FirmwareVersion:            a.config.FIDO2FirmwareVersion,
		Logger:                     a.log,
	})
	if err != nil {
		a.log.Warn("failed to create shared authenticator", "error", err)
		return
	}

	a.authenticatorInstance = auth

	// Credential creation and PIN establishment are security audit events:
	// the authenticator refuses either one whose record cannot be written.
	auth.SetAuditLogger(audit.NewFIDO2Logger(a.auditStore))

	// Wire the composite key backend to the FIDO2 service so the frontend
	// can switch the default backend for new credential creation.
	a.fido2Service.SetKeyBackend(composite)

	// Wire to FIDO2 device service so USB HID uses the same authenticator.
	a.fido2DeviceService.SetAuthenticator(auth)

	// Install the GUI touch prompt now, for the session. This authenticator is
	// shared with the browser extension and autofill, and without a handler of
	// its own it runs on the library's auto-grant default — approving user
	// presence with no user involved whenever the virtual FIDO2 device is not
	// running (disabled in settings, UHID unavailable, or toggled off).
	a.fido2DeviceService.AttachPresenceHandler(a.deviceNotifier)

	// Wire to autofill service for CTAP2 challenge-response authentication.
	a.autofillService.SetAuthenticator(auth)

	// Set autofill registration directory for credential persistence.
	if a.dataDir != "" {
		regDir := filepath.Join(a.dataDir, "extension", "autofill")
		if mkErr := os.MkdirAll(regDir, 0700); mkErr != nil {
			a.log.Warn("failed to create autofill registration dir", "error", mkErr)
		} else {
			a.autofillService.SetRegistrationDir(regDir)
		}
	}

	// Apply the enterprise FIDO2 policy the GUI may honour before the SO has
	// logged in: a sealed section is not yet verified, so only its secure
	// defaults apply here. The verified section arrives through
	// applyVerifiedEnterprisePolicy once the SO authenticates.
	if a.configDirPath != "" {
		if pol := startupEnterprisePolicy(a.configDirPath, a.log); pol != nil {
			applyFIDO2Policy(auth, pol, a.log)
		}
	}

	// Wire PINVerifier so the authenticator delegates PIN state queries
	// to the qrdbsdk.PINService (single source of truth) instead of internal state.
	auth.SetPINVerifier(a.pinService)
	aaguid := auth.AAGUID()
	a.log.Info("shared FIDO2 authenticator initialized",
		"require_user_presence", auth.Config().RequireUserPresence,
		"user_intent_check", auth.Config().EnableUserIntentCheck,
		"aaguid", fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
			aaguid[0:4], aaguid[4:6], aaguid[6:8], aaguid[8:10], aaguid[10:16]),
		"firmware_version", auth.Config().FirmwareVersion)
}

// resetEmbeddedService stops the embedded xkms service, which closes its
// backends. No PKCS#11 token is recorded for, or owns, the "pkcs11" backend
// after that, so a later disconnect leaves the backend of the next service
// alone. The PIV stores are not part of the service and keep their owners.
func (a *App) resetEmbeddedService() {
	a.pkcs11Mu.Lock()
	defer a.pkcs11Mu.Unlock()
	services.SetPIVRegisteredToken(a.pivService, nil)
	xkmssdk.Reset()
	if a.pkcs11BackendOwner != nil {
		a.pkcs11BackendOwner = nil
		// The bound certificates belong to keys of the closed backend.
		a.tokenCerts.bind(nil, nil)
	}
}

// openLocalClient starts the embedded xkms service over ds and returns a client
// of it. With a nil ds every backend, tpm2 too, keeps its keys in memory. The
// tpm2 backend uses the TPM connection of the app.
func (a *App) openLocalClient(ds xkmssdk.StorageBackend) (xkmssdk.Client, error) {
	a.resetEmbeddedService()
	if ds == nil {
		// The tpm2 backend does not start without a datastore.
		ds = xkmssdk.NewStorageMemory()
	}
	backendConfigs := a.buildXKMSBackendConfigs()
	if err := xkmssdk.AutoInitialize(&xkmssdk.AutoConfig{
		Datastore:      ds,
		DefaultBackend: "software",
		BackendConfigs: backendConfigs,
		// Key-use decisions are records of the app's own audit store. Until
		// that store is open behind the barrier, and while it cannot be
		// written, they stay in its bounded memory sink.
		KeyUseAudit: a.auditStore.KeyUseSink(),
	}); err != nil {
		return nil, err
	}
	a.recordConfiguredToken(backendConfigs[xkmssdk.BackendPKCS11])
	svc, err := xkmssdk.Get()
	if err != nil {
		return nil, err
	}
	localClient, err := xkmssdk.NewEmbedded(svc)
	if err != nil {
		return nil, err
	}

	// Replace the xkms TPM2 backend's TPM instance with the shared GUI TPM.
	// AutoInitialize creates a separate TPM2 connection with its own config,
	// PlatformKeyStore, and policy state. This causes policy digest mismatches
	// (TPM_RC_POLICY_FAIL) because the SRK's compound policy was computed
	// using the GUI TPM's PCR config. By sharing the same TPM instance, all
	// seal/unseal operations use identical policy state and SRK auth.
	if tpm2Backend, gbErr := xkmssdk.GetBackend("tpm2"); gbErr == nil && tpm2Backend != nil {
		if kp := tpm2Backend.KeyProvider(); kp != nil {
			if concrete, ok := kp.(*xkmssdk.TPM2Backend); ok {
				sharedTPM, tpmErr := a.tpmAccessor.Acquire()
				if tpmErr == nil {
					a.tpmAccessor.Release()
					// SetTPM leaves the replaced connection to its caller.
					// Left open it leaks the device handle, and a simulator
					// keeps its process-wide lock.
					replaced := concrete.TPM()
					concrete.SetTPM(sharedTPM)
					a.log.Info("xkms TPM2 backend now uses shared GUI TPM instance")
					if replaced != nil && replaced != sharedTPM {
						if closeErr := replaced.Close(); closeErr != nil {
							a.log.Warn("failed to close the xkms TPM2 backend's own TPM connection", "error", closeErr)
						}
					}
				}
			}
		}
	}
	return localClient, nil
}

// autoUnsealVolume unlocks the encrypted volume with its sealed passphrase.
// The seal service gets a client for this attempt only: the key store and the
// TPM storage are on the volume, so what was opened without them is closed
// again and opened over the data directory later.
func (a *App) autoUnsealVolume() *services.AutoUnsealResult {
	if !a.volumeLocked() {
		return a.autoUnsealService.TryAutoUnseal()
	}
	defer func() {
		a.sealService.SetLocalClient(nil)
		a.resetEmbeddedService()
		if release, err := a.tpmAccessor.Lock(); err == nil {
			defer release() // no operation runs on the TPM while it closes
		}
		a.closeTPM()
	}()
	if client, err := a.openLocalClient(nil); err != nil {
		a.log.Warn("no seal backend before the volume is mounted", "error", err)
	} else {
		a.sealService.SetLocalClient(client)
	}
	return a.autoUnsealService.TryAutoUnseal()
}

// closeTPM closes the TPM connection and its storage. The next use opens them
// again.
func (a *App) closeTPM() {
	a.tpmMu.Lock()
	defer a.tpmMu.Unlock()
	if a.tpmInstance != nil {
		if err := a.tpmInstance.Close(); err != nil {
			a.log.Warn("failed to close TPM", "error", err)
		}
		a.tpmInstance = nil
	}
	a.tpmUnavailable = false
	if a.tpmStorageFactory != nil {
		if err := a.tpmStorageFactory.Close(); err != nil {
			a.log.Warn("failed to close TPM storage factory", "error", err)
		}
		a.tpmStorageFactory = nil
	}
}

// initLocalKeyStore sets up the embedded SDK client for local key management.
// It loads backend-specific settings from the unified config (TPM2 device path,
// PKCS#11 library path, etc.) so that AutoInitialize can successfully create
// hardware backends for PIV key generation.
//
// Key storage is routed through the SAME barrier-backed datastore every
// other xkey subsystem uses (barrierService.GetBackend(), under "keys/") --
// never a private, unencrypted file store under dataDir -- matching the
// oath/fido2/staticpw/trust/oidc/shares/sealed/ssh pattern elsewhere in this
// file. When no barrier is active (barrierBackend nil), openLocalClient's
// default applies: in-memory, session-only key storage, never a plaintext
// file fallback.
func (a *App) initLocalKeyStore(barrierBackend xkmssdk.StorageBackend) {
	var ds xkmssdk.StorageBackend
	if barrierBackend != nil {
		ns, nsErr := xkmssdk.NewStoragePrefixBackend(barrierBackend, "keys/")
		if nsErr != nil {
			a.log.Warn("failed to create namespaced key datastore; local key store will be memory-only", "error", nsErr)
		} else {
			ds = ns
		}
	}

	// Said here only: the key store of the auto-unseal holds no passkeys.
	a.reportPasskeyLifetime(ds != nil)

	localClient, err := a.openLocalClient(ds)
	if err != nil {
		a.log.Warn("failed to initialize local key store", "error", err)
		return
	}

	svc, err := xkmssdk.Get()
	if err != nil {
		a.log.Warn("failed to get xkms service for local key store", "error", err)
		return
	}

	// Audit reads go through the embedded service's go-qrdb authorizer.
	a.setAuditAuthorizerSource(svc, barrierBackend != nil)
	a.syncAuditAuthorizer()

	a.keyService.SetLocalClient(localClient)
	a.sealService.SetLocalClient(localClient)
	a.sealService.AutoSelectDefault()

	// Wire the PIV backend resolver so PIV key generation uses the
	// actual configured backends (software, TPM2, PKCS11) instead of
	// falling back to software-only generation.
	if err := svc.InitPIVBackendResolver(); err != nil {
		a.log.Warn("failed to initialize PIV backend resolver", "error", err)
	}

	// Register PIV stores for all xkms backends that aren't already in the
	// PIV manager. The GUI backend registry may only contain "software", but
	// AutoInitialize may have successfully created TPM2/PKCS11 backends that
	// need PIV stores for certificate operations. Each non-software backend
	// gets a namespaced store under "backends/{name}/" for certificate isolation.
	if a.pivStorageBE != nil {
		for _, name := range xkmssdk.Backends() {
			if name == "software" {
				// Software uses the root path.
				if a.pivFileStore != nil {
					if regErr := xkmssdk.RegisterPIVStore(name, a.pivFileStore); regErr != nil {
						a.log.Debug("PIV store registration failed", "backend", name, "error", regErr)
					}
				}
				continue
			}
			nsStore, storeErr := newNamespacedPIVStore(a.pivStorageBE, name)
			if storeErr != nil {
				a.log.Warn("failed to create PIV file store for backend", "backend", name, "error", storeErr)
				continue
			}
			if regErr := xkmssdk.RegisterPIVStore(name, nsStore); regErr != nil {
				a.log.Debug("PIV store registration failed", "backend", name, "error", regErr)
			} else {
				a.log.Info("registered namespaced PIV store for xkms backend", "backend", name)
			}
		}
	}

	a.log.Info("local key store initialized", "barrier_active", barrierBackend != nil)
}

// tokenCertificates has the certificate store of the connected PKCS#11 token,
// with the key backend that was opened for the same connection. The two are
// registered with xkms one after the other, so a name alone does not show that
// they are of one token.
type tokenCertificates struct {
	mu    sync.Mutex
	keys  xkmssdk.ServiceBackend
	store xkmssdk.PIVCertificateStorage
}

// bind records the store of the connection that keys was opened for. Without
// both of them there is no store.
func (c *tokenCertificates) bind(keys xkmssdk.ServiceBackend, store xkmssdk.PIVCertificateStorage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys, c.store = nil, nil
	if keys != nil && store != nil {
		c.keys, c.store = keys, store
	}
}

// of returns the store of the connection that keys was opened for, or nil.
func (c *tokenCertificates) of(keys xkmssdk.ServiceBackend) xkmssdk.PIVCertificateStorage {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys == nil || c.keys != keys {
		return nil
	}
	return c.store
}

// memoryStorageEngine is the state.storage_engine value that keeps nothing on
// disk; the SDK exports no constant for it.
const memoryStorageEngine xkmssdk.StorageEngineKind = "memory"

// sessionOnlyPasskeyNotice is what the app logs while its key store is in
// memory for want of an unsealed barrier. It leaves out cloud KMS keys: they
// stay in the cloud.
const sessionOnlyPasskeyNotice = "Software and TPM passkeys last for this session only: " +
	"their keys are held in memory and are lost when xKey closes. " +
	"Barrier storage keeps them."

// memoryEnginePasskeyNotice is what the app logs while the configured storage
// engine is memory: then the barrier's own data is in memory too.
// The records of all passkeys are in it, also of those whose key is in a cloud
// KMS or on a PKCS#11 token: the key stays there, but no sign-in finds it.
const memoryEnginePasskeyNotice = "All passkeys made here last for this session only: " +
	"state.storage_engine is set to memory, so their records are lost when xKey closes. " +
	"A key in a cloud KMS or on a PKCS#11 token stays there, but its passkey no longer works. " +
	"Barrier storage keeps passkeys only with another storage engine."

// reportPasskeyLifetime logs which passkeys are lost when the app closes:
// software and TPM passkeys without a barrier, and all of them with the memory
// storage engine. behindBarrier is true when the local key store has a
// barrier-backed datastore, which outlasts the app unless the storage engine
// under the barrier is memory. When the config that names the engine cannot be
// loaded, it logs that instead of a statement about the engine; the keys of a
// store without a barrier are in memory with any engine.
func (a *App) reportPasskeyLifetime(behindBarrier bool) {
	kind, err := a.storageEngineKind()
	if err != nil {
		a.log.Warn("storage engine unknown: cannot tell whether passkeys outlast xKey", "error", err)
	}
	switch {
	case kind == memoryStorageEngine:
		a.log.Warn(memoryEnginePasskeyNotice)
	case !behindBarrier:
		a.log.Warn(sessionOnlyPasskeyNotice)
	}
}

// recordConfiguredToken records the token of cfg when the start of the local
// key store registered it, which happens before any token connects. The
// configuration leaves out slot 0. A negative slot names no token.
func (a *App) recordConfiguredToken(cfg map[string]interface{}) {
	if _, err := xkmssdk.GetBackend("pkcs11"); err != nil {
		return
	}
	library, _ := cfg["library"].(string)
	slot, _ := cfg["slot"].(int)
	if slot < 0 {
		return
	}
	services.SetPIVRegisteredToken(a.pivService, &services.PKCS11Token{LibraryPath: library, SlotID: uint(slot)})
}

// pkcs11BackendFactory looks up the PKCS#11 KeyProvider factory, which the
// pkcs11 build registers from the backend's init. The SDK registry has no
// unregister, so tests replace this lookup for the length of one test.
var pkcs11BackendFactory = func() (xkmssdk.ServiceBackendFactory, bool) {
	return xkmssdk.GetBackendFactory(xkmssdk.BackendPKCS11)
}

// registerPKCS11XKMSBackend dynamically creates and registers a PKCS#11 backend
// with the xkms service. Called when a PKCS#11 token is connected via the admin
// area so PIV key generation and key operations can use the hardware token.
// It reports whether the backend of this token is registered.
func (a *App) registerPKCS11XKMSBackend(libraryPath string, slotID uint, userPIN, soPin, tokenLabel string) bool {
	if !xkmssdk.IsInitialized() {
		a.log.Warn("cannot register PKCS#11 xkms backend: xkms not initialized")
		return false
	}

	// YubiKey PIV rejects key generation, certificate writes, and certificate
	// deletes when the session is logged in only as CKU_USER. The management
	// key must be supplied as the SO PIN. Refuse to register a YubiKey
	// backend without it -- this cuts the failure at the boundary instead
	// of surfacing CKR_USER_TYPE_INVALID at operation time.
	if isYubiKeyLibrary(libraryPath) && soPin == "" {
		a.log.Error("refusing to register YubiKey PKCS#11 backend without SO PIN (management key)",
			"library", libraryPath, "slot", slotID)
		return false
	}

	// If a backend is already registered, close it and re-register.
	// This handles reconnection after YubiKey reset or disconnect/reconnect
	// cycles where the old backend's sessions may be stale.
	services.SetPIVRegisteredToken(a.pivService, nil)
	if existingBackend, err := xkmssdk.GetBackend("pkcs11"); err == nil {
		a.log.Info("replacing existing PKCS#11 xkms backend (reconnect)")
		if closer, ok := existingBackend.(interface{ Close() error }); ok {
			if closeErr := closer.Close(); closeErr != nil {
				a.log.Warn("failed to close existing PKCS#11 xkms backend before reconnect", "error", closeErr)
			}
		}
		xkmssdk.UnregisterBackend("pkcs11")
	}

	factory, ok := pkcs11BackendFactory()
	if !ok {
		a.log.Warn("PKCS#11 backend factory not registered")
		return false
	}

	cfg := map[string]interface{}{
		"library": libraryPath,
		"slot":    int(slotID),
	}
	if tokenLabel != "" {
		cfg["label"] = tokenLabel
	}
	if userPIN != "" {
		cfg["pin"] = userPIN
	}
	if soPin != "" {
		cfg["so_pin"] = soPin
	}

	// Route PKCS#11 key storage through the barrier-backed datastore --
	// the SAME store every other xkey subsystem uses -- never a dataDir
	// file path. With no barrier active, key_storage is left unset and the
	// PKCS#11 factory's own default applies (in-memory, session-only),
	// exactly matching initLocalKeyStore's no-barrier behaviour.
	if barrierBackend := a.barrierService.GetBackend(); barrierBackend != nil {
		ns, nsErr := xkmssdk.NewStoragePrefixBackend(barrierBackend, "keys/pkcs11/")
		if nsErr != nil {
			a.log.Warn("failed to create namespaced PKCS#11 key datastore", "error", nsErr)
			return false
		}
		cfg["key_storage"] = ns
	}

	kp, err := factory(cfg)
	if err != nil {
		a.log.Warn("failed to create PKCS#11 key provider", "error", err)
		return false
	}

	// The factory creates the backend but doesn't authenticate.
	// Login establishes the PKCS#11 session required for all operations.
	type loginer interface{ Login() error }
	if l, ok := kp.(loginer); ok {
		if loginErr := l.Login(); loginErr != nil {
			a.log.Warn("failed to login to PKCS#11 token", "error", loginErr)
			return false
		}
	}

	// Create cert storage at the same location used by AutoInitialize: the
	// barrier-backed datastore when active, otherwise in-memory --
	// never a dataDir file path.
	var certStore xkmssdk.StorageBackend
	if barrierBackend := a.barrierService.GetBackend(); barrierBackend != nil {
		ns, nsErr := xkmssdk.NewStoragePrefixBackend(barrierBackend, "keys/certs/")
		if nsErr != nil {
			a.log.Warn("failed to create cert storage for PKCS#11 backend", "error", nsErr)
			return false
		}
		certStore = ns
	} else {
		mem, memErr := xkmssdk.NewMemoryBackend()
		if memErr != nil {
			a.log.Warn("failed to create cert storage for PKCS#11 backend", "error", memErr)
			return false
		}
		certStore = mem
	}

	ks, ksErr := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
		Backend:     kp,
		CertStorage: certStore,
	})
	if ksErr != nil {
		a.log.Warn("failed to create PKCS#11 xkms backend", "error", ksErr)
		return false
	}

	if regErr := xkmssdk.RegisterServiceBackend("pkcs11", ks); regErr != nil {
		a.log.Warn("failed to register PKCS#11 xkms backend", "error", regErr)
		return false
	}
	services.SetPIVRegisteredToken(a.pivService, &services.PKCS11Token{LibraryPath: libraryPath, SlotID: slotID})

	// PIV cert storage is registered separately in the connect hook
	// using the manager's existing session (avoids double-initialization).

	a.log.Info("dynamically registered PKCS#11 xkms backend",
		"library", libraryPath, "slot", slotID)
	return true
}

// pkcs11BackendName is the name under which the backend and the PIV store of
// the PKCS#11 token connected last are registered.
const pkcs11BackendName = "pkcs11"

// pkcs11Token names a token by its module and slot.
type pkcs11Token struct {
	moduleID string
	slotID   uint
}

// claimPKCS11Backend records token as the owner of the "pkcs11" xkms backend
// when its connection replaced the backend that was registered before.
func (a *App) claimPKCS11Backend(token pkcs11Token, before xkmssdk.ServiceBackend) {
	now, err := xkmssdk.GetBackend(pkcs11BackendName)
	switch {
	case err != nil:
		a.pkcs11BackendOwner = nil
	case now != before:
		a.pkcs11BackendOwner = &token
	}
}

// claimPKCS11PIVStores puts file storage behind the PIV store names of token
// and records token as their owner. The on-token store replaces the file
// storage when the token has one, so no name keeps the store of another token.
func (a *App) claimPKCS11PIVStores(token pkcs11Token) {
	if a.pkcs11PIVOwners == nil {
		a.pkcs11PIVOwners = make(map[string]pkcs11Token)
	}
	for _, name := range []string{pkcs11BackendName, token.moduleID} {
		a.resetPIVStore(name)
		a.pkcs11PIVOwners[name] = token
	}
}

// releasePKCS11Token takes down the "pkcs11" xkms backend, the certificates
// bound to its keys and the PIV stores that the connection of token registered.
// What another token registered since then stays.
func (a *App) releasePKCS11Token(token pkcs11Token) {
	if a.pkcs11BackendOwner != nil && *a.pkcs11BackendOwner == token {
		a.pkcs11BackendOwner = nil
		services.SetPIVRegisteredToken(a.pivService, nil)
		// The binding is of the keys that go away here, so of this token too.
		a.tokenCerts.bind(nil, nil)
		backend, err := xkmssdk.GetBackend(pkcs11BackendName)
		if err == nil {
			xkmssdk.UnregisterBackend(pkcs11BackendName)
			if closer, ok := backend.(interface{ Close() error }); ok {
				if closeErr := closer.Close(); closeErr != nil {
					a.log.Warn("failed to close PKCS#11 xkms backend", "module_id", token.moduleID, "error", closeErr)
				}
			}
		}
	}
	for name, owner := range a.pkcs11PIVOwners {
		if owner == token {
			a.resetPIVStore(name)
			delete(a.pkcs11PIVOwners, name)
		}
	}
}

// resetPIVStore puts the namespaced file storage behind a PIV store name, which
// is what the PIV manager gives for a name that nothing registered. The SDK
// cannot remove a PIV store, and a nil store would panic at the next lookup.
func (a *App) resetPIVStore(name string) {
	if a.pivStorageBE == nil {
		return // no PIV manager, so no store is registered either
	}
	store, err := newNamespacedPIVStore(a.pivStorageBE, name)
	if err == nil {
		err = xkmssdk.RegisterPIVStore(name, store)
	}
	if err != nil {
		a.log.Warn("failed to reset PIV store", "backend", name, "error", err)
	}
}

// buildXKMSBackendConfigs extracts backend-specific settings from the unified
// xkey config and translates them into the map format expected by the xkms
// backend factory functions. This enables AutoInitialize to successfully create
// TPM2 and PKCS#11 backends that would otherwise fail due to missing device
// paths or library paths.
func (a *App) buildXKMSBackendConfigs() map[xkmssdk.ServiceBackendType]map[string]interface{} {
	configs := make(map[xkmssdk.ServiceBackendType]map[string]interface{})

	ucfg, err := config.Load()
	if err != nil {
		a.log.Debug("unified config not available for backend configs", "error", err)
		return configs
	}
	for name, cfg := range ucfg.KeyBackendConfigs() {
		configs[xkmssdk.ServiceBackendType(name)] = cfg
	}
	if xkmsBackendConfigsForTest != nil {
		xkmsBackendConfigsForTest(configs)
	}
	return configs
}

// xkmsBackendConfigsForTest, when set, edits the backend configs
// buildXKMSBackendConfigs returns. Only this package's tests set it, to bring
// the xkms tpm2 backend up on the in-memory simulator: no setting selects the
// simulator (SPEC tpm-simulator-tests-only).
var xkmsBackendConfigsForTest func(map[xkmssdk.ServiceBackendType]map[string]interface{})

// InitializeDataDir is the public Wails-bound method that triggers data
// directory creation. It is called from the setup wizard callback or
// after a manual LUKS unlock.
func (a *App) InitializeDataDir() error {
	if err := a.openDataDir(); err != nil {
		return err
	}
	a.EmitEvent(events.NewEvent(events.EventDataDirInitialized, events.DataDirInitializedPayload{
		DataDir: a.dataDir,
	}))
	return nil
}

// PostUnlockInitialize is called after a successful LUKS volume unlock
// to create the data directory inside the newly mounted volume and
// complete the startup sequence.
func (a *App) PostUnlockInitialize() error {
	if err := a.openDataDir(); err != nil {
		return err
	}

	a.postDataDirStartup()

	a.EmitEvent(events.NewEvent(events.EventDataDirInitialized, events.DataDirInitializedPayload{
		DataDir: a.dataDir,
	}))
	return nil
}

// PostBarrierUnseal completes the startup sequence after the user manually
// unseals the barrier. This initializes the data directory with the now-
// available barrier backend and starts deferred services (FIDO2, etc.).
func (a *App) PostBarrierUnseal() error {
	if !a.barrierService.IsUnsealed() {
		return ErrBarrierStillSealed
	}

	// Persist barrier state to config so subsequent restarts know the
	// barrier is initialized and can auto-unseal without re-initialization.
	if !a.config.BarrierInitialized {
		a.config.BarrierInitialized = true
		info := a.barrierService.GetSealInfo()
		if info != nil && info.Strategy != "" {
			a.config.BarrierStrategy = info.Strategy
		}
		if err := SaveGUIConfig(a.config); err != nil {
			a.log.Error("failed to persist barrier initialized state", "error", err)
		}
	}

	if err := a.openDataDir(); err != nil {
		if errors.Is(err, ErrDataDirAlreadyInit) {
			// The data directory is ready (as for the setup wizard's
			// hook); its services already started.
			return nil
		}
		return err
	}

	a.postDataDirStartup()

	a.EmitEvent(events.NewEvent(events.EventDataDirInitialized, events.DataDirInitializedPayload{
		DataDir: a.dataDir,
	}))
	return nil
}

// resolveBrowsersDir resolves the directory browser certificate state is
// stored under, ~/.xkey/browsers. Extracted from NewApp so its
// user-home-directory resolution failure is unit-testable without
// invoking the rest of NewApp's service construction.
// agentTLSFilesFromConfig reads the agent server's TLS files from
// agent.tls_cert_file, agent.tls_key_file and agent.tls_ca_file.
func agentTLSFilesFromConfig() (services.AgentTLSFiles, error) {
	ucfg, err := config.Load()
	if err != nil {
		return services.AgentTLSFiles{}, err
	}
	return services.AgentTLSFiles{
		CertFile: ucfg.Agent.TLSCertFile,
		KeyFile:  ucfg.Agent.TLSKeyFile,
		CAFile:   ucfg.Agent.TLSCAFile,
	}, nil
}

func resolveBrowsersDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".xkey", "browsers"), nil
}

// openBrowserService creates the browser service on the browser.json that the
// app shares with the CLI. A corrupt file is removed and the service starts
// with the defaults. When the xKey home cannot be resolved, the file in cfgDir
// is used.
func openBrowserService(cfgDir string, log *slog.Logger) *services.BrowserService {
	fallback := filepath.Join(cfgDir, "browser.json")
	open := services.NewSharedBrowserService
	path, err := services.BrowserConfigPath()
	source := path
	if err == nil {
		source, err = services.BrowserConfigSource()
	}
	if err != nil {
		log.Warn("failed to resolve the shared browser config", "error", err)
		path, source = fallback, fallback
		open = func(logger *slog.Logger) (*services.BrowserService, error) {
			return services.NewBrowserService(fallback, logger)
		}
	}

	browserSvc, err := open(log)
	if err == nil {
		return browserSvc
	}

	// Corrupt config file -- remove and retry with defaults.
	log.Warn("browser config corrupt, resetting to defaults", "path", source, "error", err)
	if removeErr := os.Remove(source); removeErr != nil && !os.IsNotExist(removeErr) {
		log.Error("failed to remove corrupt browser config", "path", source, "error", removeErr)
		panic("browser service initialization failed: could not remove corrupt config: " + removeErr.Error())
	}
	browserSvc, err = services.NewBrowserService(path, log)
	if err != nil {
		log.Error("failed to create browser service after resetting config", "error", err)
		panic("browser service initialization failed: " + err.Error())
	}

	// With the corrupt shared file gone, an earlier file would be found
	// again. Save the defaults so that the CLI and the next start use them.
	if next, nextErr := services.BrowserConfigSource(); nextErr == nil && next != path {
		if saveErr := browserSvc.SetConfig(browserSvc.GetConfig()); saveErr != nil {
			log.Warn("failed to save the default browser config", "path", path, "error", saveErr)
		}
	}
	return browserSvc
}

// NewApp creates a new App with the provided configuration. Pass nil to
// use DefaultGUIConfig.
func NewApp(cfg *GUIConfig) *App {
	if cfg == nil {
		cfg = DefaultGUIConfig()
	}

	log := slog.Default().With("component", "gui")

	// Resolve the config directory (always accessible, outside LUKS).
	cfgDir, cfgDirErr := configDir()
	if cfgDirErr != nil {
		log.Warn("failed to resolve config directory", "error", cfgDirErr)
	}

	appSvc := services.NewAppService(configToData(cfg))
	connSvc := services.NewConnectionService()
	keySvc := services.NewKeyService()
	tpmSvc := services.NewTPMService()

	// Set TPM device path from unified config so the TPMService probes
	// the correct device node. Falls back to /dev/tpmrm0 if not configured.
	if ucfg, ucfgErr := config.Load(); ucfgErr == nil && ucfg.TPM.Device != "" {
		tpmSvc.SetDevicePath(ucfg.TPM.Device)
	}

	storageSvc := services.NewStorageService(requireMigratableDataDir)
	resolveDataDir := func() (string, error) { return unlockedDataDir(storageSvc) }
	notifySvc := services.NewNotificationService()

	// Wire privilege elevator for storage and TPM operations.
	// Prefer PolicyKit (pkexec) when available, fall back to sudo.
	var elevator services.Elevator = services.NewPkexecElevator()
	if !elevator.IsAvailable() {
		sudoElev := services.NewSudoElevator(nil)
		if sudoElev.IsAvailable() {
			elevator = sudoElev
			log.Info("using sudo elevator (pkexec unavailable)")
		} else {
			log.Warn("no privilege elevator available (neither pkexec nor sudo with helper)")
		}
	}
	storageSvc.SetElevator(elevator)
	tpmSvc.SetElevator(elevator)

	// Wire D-Bus desktop notifications with log fallback.
	notifier, notifyErr := notify.NewDBusNotifier(log)
	if notifyErr != nil {
		log.Warn("D-Bus notifications unavailable, using log fallback", "error", notifyErr)
		notifySvc.SetNotifier(notify.NewLogNotifier(log))
	} else {
		notifySvc.SetNotifier(notifier)
	}

	fido2DeviceSvc := services.NewFIDO2DeviceService(log)
	fido2DeviceSvc.SetElevator(elevator)

	// Services start with nil stores (degraded mode).
	// Stores are wired after LUKS mount decision via initializeDataDir().
	staticPWSvc := services.NewStaticPasswordService(nil)
	services.EndImportsOnLock(storageSvc, staticPWSvc)

	// Sealed blobs live in the data directory (~/.xkey/data/sealed/), which
	// initializeDataDir() opens. Before that only the auto-unseal of the LUKS
	// volume reads and writes its blob, in the config directory.
	sealStorageDir := ""
	if cfgDir != "" {
		sealStorageDir = filepath.Join(cfgDir, "sealed")
		if err := os.MkdirAll(sealStorageDir, 0700); err != nil {
			log.Warn("failed to create seal storage directory", "dir", sealStorageDir, "error", err)
		}
	}
	sealSvc := services.NewSealService(sealStorageDir, services.WithDataDirPending())

	// Password protection service starts without a config path.
	// The config path is set by initializeDataDir() after data dir creation.
	ppSvc := services.NewPasswordProtectionService(staticPWSvc, sealSvc)

	// Seal protection service: global lock/unlock gate for sealed data.
	sealProtSvc := services.NewSealProtectionService(sealSvc)

	// Named TPM policies: in-process over xKey's own TPM (wired by
	// ensureLocalTPMPolicies once the TPM and data directory are known), or
	// on the connected server.
	tpmPolicySvc := services.NewTPMPolicyService()
	acmeSvc := services.NewACMEService()

	// Create auto-unseal service (LUKS volumes).
	autoUnsealSvc := services.NewAutoUnsealService(sealSvc, storageSvc)

	// Create barrier auto-unseal service (named TPM policy). The local TPM
	// policy service is wired by ensureLocalTPMPolicies, before the barrier
	// is unsealed.
	barrierAutoUnsealSvc := services.NewBarrierAutoUnsealService(
		services.WithBarrierAutoUnsealLogger(log),
	)

	// Create OIDC service (data directory wired later by initializeDataDir).
	oidcSvc := services.NewOIDCService(log)

	// Create clipboard service with configured timeout.
	clipboardSvc := services.NewClipboardService()
	clipboardSvc.SetTimeout(cfg.ClipboardTimeout)

	// Create trust service with nil store (wired by initializeDataDir).
	trustSvc := services.NewTrustService(nil)
	trustSvc.SetElevator(elevator)

	// Create certificate service. Client is set after ConnectionService connects.
	certSvc := services.NewCertificateService()

	// Create barrier service for cross-platform encrypted storage.
	barrierSvc := services.NewBarrierService(cfgDir, log, resolveDataDir)
	if cfg.BarrierStrategy != "" {
		barrierSvc.SetLastStrategy(cfg.BarrierStrategy)
	}

	// Create shared audit store for queryable logging across all services.
	// go-qrdb's audit store: a go-qrdb ring buffer until initializeDataDir()
	// moves it to go-qrdb's audit file in the data directory.
	auditStore, auditStoreErr := audit.NewQRDBStartupStore(auditRingCapacity)
	if auditStoreErr != nil {
		log.Error("failed to create audit store", "error", auditStoreErr)
		panic("audit store initialization failed: " + auditStoreErr.Error())
	}

	// Create PIV service in standalone mode by default. The remote client
	// is set when the ConnectionService establishes a server connection.
	pkcs11Svc := services.NewPKCS11Service()
	tokenCerts := new(tokenCertificates)
	pivSvc := services.NewPIVService(nil, "software", services.WithPKCS11Tokens(pkcs11Svc, tokenCerts.of))

	// Create security factor service. Proxies auth factor REST API calls to the
	// connected platform server. The PIV service is passed for smartcard support.
	securityFactorSvc := services.NewSecurityFactorService(connSvc, pivSvc)

	pinSvc := services.NewPINService()
	pinSvc.SetBarrierService(barrierSvc)

	// Create setup wizard service. The PIN service is a required constructor
	// argument, not a setter: it authorizes every destructive or
	// credential-gated wizard operation (FactoryReset, user onboarding's SO
	// PIN verification), and a setter could be forgotten by some future
	// construction path, leaving those checks unreachable (#313). pinSvc is
	// always non-nil here, so this can only fail if that invariant breaks.
	setupWizardSvc, err := services.NewSetupWizardService(pinSvc)
	if err != nil {
		log.Error("failed to create setup wizard service", "error", err)
		panic("setup wizard service initialization failed: " + err.Error())
	}

	// App lock service: global lock that gates the entire app UI.
	appLockSvc := services.NewAppLockService(pinSvc, barrierSvc)
	appLockSvc.SetBarrierStrategy(cfg.BarrierStrategy)
	appLockSvc.SetAutoLockMinutes(cfg.AppAutoLockMinutes)
	appLockSvc.SetLockOnScreenLock(cfg.AppLockOnScreenLock)
	// The data directory is not resolved yet at this point in startup;
	// resolveDataDir connects the unlock-attempt counter to its persisted
	// location, at the latest when an unlock starts (prepareUnlock).
	pinSvc.SetAppLockService(appLockSvc)

	authSvc := services.NewAuthService(pinSvc, cfgDir)

	browserSvc := openBrowserService(cfgDir, log)

	browsersDir, err := resolveBrowsersDir()
	if err != nil {
		log.Error("failed to resolve user home directory", "error", err)
		panic("browser service initialization failed: could not resolve user home directory: " + err.Error())
	}
	secureBrowserSvc := services.NewSecureBrowserService(
		browsersDir, browserSvc, trustSvc, log)
	// Without this the generic launcher only exports SSL_CERT_FILE, which no
	// browser reads: Chrome uses NSS and Firefox its profile cert9.db. The
	// syncer is what actually makes a launched browser trust platform CAs.
	browserSvc.SetTrustSyncer(secureBrowserSvc)
	trustSvc.SetOnMutate(func() {
		if err := secureBrowserSvc.Rebuild(); err != nil {
			log.Warn("browser cert rebuild failed", "error", err)
		}
	})

	// The login token store `xkey auth login` writes: every server call the
	// GUI makes (a connection, the API explorer) presents the login stored
	// for its server.
	loginTokens := &loginStore{resolve: resolveDataDir}
	barrierSvc.SetLoginStoreGuard(loginTokens.whileClosed)
	connSvc.SetTokenStore(loginTokens)
	if ucfg, ucfgErr := config.Load(); ucfgErr == nil {
		connSvc.SetServerName(ucfg.XKMSD.ServerName)
	}

	apiExplorerSvc, err := services.NewAPIExplorerService(&services.ExplorerConfig{
		Logger:       log,
		TokenStore:   loginTokens,
		Registry:     serverregistry.NewMemoryServerRegistry(),
		TrustStore:   xkmssdk.NewStorageMemory(),
		HistoryStore: xkmssdk.NewStorageMemory(),
		OIDCService:  oidcSvc,
	})
	if err != nil {
		log.Warn("API explorer service initialization failed", "error", err)
	}

	oathSvc := services.NewOATHService(nil)

	// Create autofill service for browser extension integration.
	autofillSvc := services.NewAutoFillService(staticPWSvc, oathSvc, appLockSvc, auditStore, log)
	if setErr := autofillSvc.SetEnabled(cfg.LocalAppAccessEnabled); setErr != nil {
		log.Warn("failed to enable autofill service", "error", setErr)
	}
	if cfg.AutoFillPolicy != nil {
		if setErr := services.ApplyAutoFillPolicy(autofillSvc, cfg.AutoFillPolicy); setErr != nil {
			log.Warn("failed to apply configured autofill policy", "error", setErr)
		}
	}

	// Create audit and phone services now (rather than inline in the App
	// struct literal below) so the enterprise policy applied next can reach
	// them.
	auditSvc := services.NewAuditService(auditStore)
	phoneSvc := services.NewPhoneService()

	// PhoneService learns ONLY whether this deployment is sealed at all,
	// here at startup; it never receives the startup DefaultPolicy()
	// placeholder applyCapabilityPolicy installs on the other services below
	// (#1305) -- see phone_service.go's policy field comment for why that
	// placeholder is unsafe for the attested-application allow-list
	// specifically. Set unconditionally, before any pairing or
	// re-attestation can run, so a sealed deployment refuses until the SO
	// verifies it via applyVerifiedEnterprisePolicy (enterprise_policy.go).
	phoneSvc.SetEnterpriseSealed(config.IsEnterpriseMode(cfgDir))

	// The phone service seals the Noise static private key on Pair and unseals
	// it on Connect (#42). It asks for the barrier on every use, so it is wired
	// here, also for a start that stops before the data directory: a pairing is
	// refused then, not stored in plain text.
	phoneSvc.SetBarrierService(barrierSvc)

	// Apply the enterprise policy sections the GUI may honour before the SO
	// has logged in; see startupEnterprisePolicy. The verified sections
	// replace these once the SO authenticates (applyVerifiedEnterprisePolicy).
	if pol := startupEnterprisePolicy(cfgDir, log); pol != nil {
		applyExtensionPolicy(autofillSvc, pol)
		applyCapabilityPolicy(appSvc, pinSvc, trustSvc, auditSvc, sealSvc, apiExplorerSvc, pol)
	}

	// Create pairing service for extension identity binding.
	pairingSvc := services.NewPairingService(log)

	a := &App{
		config:                   cfg,
		log:                      log,
		configDirPath:            cfgDir,
		shutdownDone:             make(chan struct{}),
		ui:                       wailsWindowRuntime{},
		runWails:                 wails.Run,
		exit:                     os.Exit,
		newTPM:                   xkmssdk.NewTPM2,
		appService:               appSvc,
		phoneService:             phoneSvc,
		sshService:               services.NewSSHService(nil),
		sshProfileService:        services.NewSSHProfileService(nil),
		sshConnectService:        services.NewSSHConnectService(),
		sshConsoleService:        services.NewSSHConsoleService(),
		sshLocalService:          services.NewSSHLocalService(),
		fido2Service:             services.NewFIDO2Service(nil),
		fido2DeviceService:       fido2DeviceSvc,
		oathService:              oathSvc,
		staticPWService:          staticPWSvc,
		pivService:               pivSvc,
		tpmService:               tpmSvc,
		auditService:             auditSvc,
		auditStore:               auditStore,
		adminService:             services.NewAdminService(),
		connectionService:        connSvc,
		keyService:               keySvc,
		storageService:           storageSvc,
		notificationService:      notifySvc,
		sealService:              sealSvc,
		passwordProtectionSvc:    ppSvc,
		tpmPolicyService:         tpmPolicySvc,
		acmeService:              acmeSvc,
		autoUnsealService:        autoUnsealSvc,
		barrierAutoUnsealService: barrierAutoUnsealSvc,
		oidcService:              oidcSvc,
		oidcServerService:        services.NewOIDCServerService(clipboardSvc),
		clipboardService:         clipboardSvc,
		trustService:             trustSvc,
		certificateService:       certSvc,
		securityFactorService:    securityFactorSvc,
		setupWizardService:       setupWizardSvc,
		pinService:               pinSvc,
		barrierService:           barrierSvc,
		authService:              authSvc,
		browserService:           browserSvc,
		secureBrowserService:     secureBrowserSvc,
		apiExplorerService:       apiExplorerSvc,
		loginTokens:              loginTokens,
		sealProtectionSvc:        sealProtSvc,
		appLockService:           appLockSvc,
		pkcs11Service:            pkcs11Svc,
		tokenCerts:               tokenCerts,
		tenantService:            services.NewTenantService(),
		agentService:             services.NewAgentService(services.WithAgentTLSFiles(agentTLSFilesFromConfig)),
		teamService:              services.NewTeamService(),
		autofillService:          autofillSvc,
		pairingService:           pairingSvc,
		backendRegistry:          backendregistry.NewMemoryRegistry(),
	}

	// Once the SO verifies the sealed policy, the authenticated section
	// replaces the startup defaults on the authenticator and the autofill
	// service.
	authSvc.SetVerifiedPolicyHandler(a.applyVerifiedEnterprisePolicy)

	// No unlock checks a PIN before the stored attempt budget is connected
	// and the storage engine is known.
	services.SetUnlockPreparer(appLockSvc, a.prepareUnlock)

	// Wire the backend registry into the PKCS#11 service before restoring
	// modules below, so slots discovered during restore are registered as
	// backends immediately instead of only after the later wiring pass.
	a.pkcs11Service.SetRegistry(a.backendRegistry)

	// Populate backend registry from the unified config's Backends section
	// (pre-populated by config.DefaultConfig() for a fresh config).
	a.populateBackendRegistry()

	// Re-register persisted PKCS#11 modules with the PKCS#11 manager so
	// they are available immediately after restart.
	a.restorePKCS11Modules()

	// Create a single shared TPMAccessor for cross-service serialization.
	// All services that need the TPM use the same accessor so that only
	// one TPM command is in-flight at a time.
	tpmAccessor := services.NewTPMAccessor(func() xkmssdk.TrustedPlatformModule {
		return a.getTPM()
	})
	a.tpmAccessor = tpmAccessor
	tpmSvc.SetTPMAccessor(tpmAccessor)
	sealSvc.SetTPMAccessor(tpmAccessor)
	acmeSvc.SetTPMSource(services.NewACMETPMSource(tpmAccessor, func() xkmssdk.TPMKeyBackend {
		a.tpmMu.Lock()
		factory := a.tpmStorageFactory
		a.tpmMu.Unlock()
		if factory == nil {
			return nil
		}
		return factory.KeyBackend()
	}))

	// Apply persisted sealer backend selection (overrides auto-select).
	if cfg.SealerBackend != "" {
		sealSvc.SetDefaultBackend(cfg.SealerBackend)
	}

	// Wire TPM sealer function to barrier service so it can use TPM-based
	// sealing when the TPM is available. The TrustedPlatformModule interface
	// directly implements xkmssdk.Sealer (Seal, Unseal, CanSeal).
	barrierSvc.SetTPMSealerFunc(func() xkmssdk.Sealer {
		tpmObj, tpmErr := tpmAccessor.Acquire()
		if tpmErr != nil {
			return nil
		}
		tpmAccessor.Release()
		return tpmObj
	})

	// Wire the TPM policy service into the services that create TPM
	// objects, so local objects are recorded against their policy.
	sealSvc.SetTPMPolicyService(tpmPolicySvc)
	keySvc.SetTPMPolicyService(tpmPolicySvc)

	// Wire auto-unseal config functions.
	autoUnsealSvc.SetConfigFunc(func() *services.GUIConfigData {
		return appSvc.GetConfig()
	})
	autoUnsealSvc.SetConfigSaveFunc(func(data *services.GUIConfigData) error {
		return appSvc.UpdateConfig(data)
	})

	// Wire setup wizard service dependencies. PINService is already wired
	// through the constructor above; every other collaborator here is
	// optional and wired through its own setter.
	setupWizardSvc.SetStorageService(storageSvc)
	setupWizardSvc.SetTPMStatusFunc(func() (bool, bool, bool) {
		status, err := tpmSvc.GetStatus()
		if err != nil || status == nil {
			return false, false, false
		}
		return status.DeviceExists, status.Available, status.Provisioned
	})
	setupWizardSvc.SetConfigFunc(func() *services.GUIConfigData {
		return appSvc.GetConfig()
	})
	setupWizardSvc.SetConfigSaveFunc(func(data *services.GUIConfigData) error {
		return appSvc.UpdateConfig(data)
	})
	setupWizardSvc.SetEventEmitter(func(evt events.Event) {
		a.EmitEvent(evt)
	})
	setupWizardSvc.SetTPMService(tpmSvc)
	setupWizardSvc.SetSealService(sealSvc)
	setupWizardSvc.SetTPMPolicyService(tpmPolicySvc)
	setupWizardSvc.SetBarrierAutoUnsealService(barrierAutoUnsealSvc)
	setupWizardSvc.SetAutoUnsealService(autoUnsealSvc)
	setupWizardSvc.SetBarrierService(barrierSvc)
	setupWizardSvc.SetConfigDir(cfgDir)

	// Onboarding verifies the SO PIN: open the PIN service first when startup
	// could not load the config that names its storage engine.
	services.SetOnboardingPreparer(setupWizardSvc, a.preparePINService)

	// Wire initDataDirFunc so the wizard triggers data directory creation
	// after the LUKS/storage decision has been made.
	setupWizardSvc.SetInitDataDirFunc(func() error {
		err := a.openDataDir()
		if err != nil && !errors.Is(err, ErrDataDirAlreadyInit) {
			return err
		}
		// ErrDataDirAlreadyInit means the data directory is ready; only
		// run postDataDirStartup on a fresh initialization to avoid
		// re-initializing coordinators and stores.
		if err == nil {
			a.postDataDirStartup()
		}
		return nil
	})

	// Wire BrowserService into OIDCService so browser launches respect
	// the user's configured browser settings (Settings → Browser).
	if browserSvc != nil {
		oidcSvc.SetBrowserOpen(func(url string) error {
			return browserSvc.OpenURL(url)
		})
	}

	// Wire KeyService client func to ConnectionService.
	keySvc.SetClientFunc(connSvc.GetClient)
	sealSvc.SetClientFunc(connSvc.GetClient)

	// Wire audit logger to ALL services.
	keySvc.SetAuditLogger(auditStore)
	keySvc.SetRegistry(a.backendRegistry)
	a.fido2Service.SetClientFunc(connSvc.GetClient)
	a.fido2Service.SetAuditLogger(auditStore)
	// TCG device enrollment over the phone bridge, opened from the configured
	// TPM device. Off unless phone.tpm_enrollment is set; when the unified
	// config cannot be read the feature simply stays off.
	if ucfg, ucfgErr := config.Load(); ucfgErr == nil {
		a.fido2Service.SetTPMEnrollment(ucfg.Phone.TPMEnrollment, ucfg.TPM.Device)
	}
	fido2DeviceSvc.SetAuditLogger(auditStore)
	a.pinService.SetAuditLogger(auditStore)
	a.tpmService.SetAuditLogger(auditStore)
	a.passwordProtectionSvc.SetAuditLogger(auditStore)
	oathSvc.SetAuditLogger(auditStore)
	pairingSvc.SetAuditLogger(auditStore)
	sealSvc.SetAuditLogger(auditStore)
	barrierSvc.SetAuditLogger(auditStore)
	sealProtSvc.SetAuditLogger(auditStore)
	appSvc.SetAuditLogger(auditStore)
	staticPWSvc.SetAuditLogger(auditStore)
	// Browser-extension vault requests are shown in the app for approval.
	staticPWSvc.SetEventEmitter(a.EmitEvent)
	trustSvc.SetAuditLogger(auditStore)
	if apiExplorerSvc != nil {
		apiExplorerSvc.SetAuditLogger(auditStore)
	}
	// SSH services are wired in initializeDataDir() (via
	// initializeSSHServices) once the data directory and barrier decision
	// are known — wiring them here would race the barrier unseal and root
	// the store at the process working directory.

	// Wire audit store to AdminService for admin audit queries.
	a.adminService.SetAuditStore(auditStore)

	// Wire AdminService backend discovery via registry and status providers.
	adminSvc := a.adminService
	adminSvc.SetBackendRegistry(a.backendRegistry)
	adminSvc.SetTPMStatusProvider(a.tpmService)
	adminSvc.SetPhoneStatusProvider(a.phoneService)
	adminSvc.SetPKCS11Tester(a.pkcs11Service)
	adminSvc.SetBackendKeyLister(a.keyService)
	a.pkcs11Service.SetConnectHook(func(moduleID, libraryPath string, slotID uint, userPIN, soPin, tokenLabel string) {
		// Dynamically register the connected PKCS#11 token as an xkms backend
		// so PIV key generation and other operations can use it.
		a.pkcs11Mu.Lock()
		defer a.pkcs11Mu.Unlock()
		token := pkcs11Token{moduleID: moduleID, slotID: slotID}
		before, beforeErr := xkmssdk.GetBackend(pkcs11BackendName)
		if beforeErr != nil {
			before = nil
		}
		a.tokenCerts.bind(nil, nil)
		var tokenKeys xkmssdk.ServiceBackend
		if a.registerPKCS11XKMSBackend(libraryPath, slotID, userPIN, soPin, tokenLabel) {
			var keysErr error
			if tokenKeys, keysErr = xkmssdk.GetBackend(pkcs11BackendName); keysErr != nil {
				a.log.Warn("no keys for the PIV certificates of the PKCS#11 token", "error", keysErr)
			}
		}
		a.claimPKCS11Backend(token, before)

		// Create PKCS#11 PIV cert storage that reuses the manager's session.
		// This reads/writes certs directly on the token (NIST SP 800-73-5).
		mgr := a.pkcs11Service.GetManager()
		if mgr != nil {
			if conn, connErr := mgr.GetConnection(moduleID, slotID); connErr == nil {
				a.claimPKCS11PIVStores(token)
				a.tokenCerts.bind(tokenKeys, a.registerPKCS11PIVStore(moduleID, conn, soPin, userPIN))

				// Register the PKCS#11 token as a FIDO2 key backend by wrapping the
				// go-xkms PKCS#11 KeyProvider via the BackendAdapter. YubiKey PIV's
				// SO-authenticated key generation is handled inside the PKCS#11
				// backend itself (see pkg/backend/pkcs11 IsYubiKeyPIV/SOPIN), so no
				// GUI-side wrapper is needed here.
				if a.fido2KeyBackend != nil {
					// The xkms backend is registered under "pkcs11" (see
					// registerPKCS11XKMSBackend), not the module ID.
					p11Backend, p11Err := xkmssdk.GetBackend("pkcs11")
					if p11Err == nil && p11Backend != nil {
						bt := xkmssdk.BackendType(moduleID)
						provider := p11Backend.KeyProvider()
						adapter := keybackend.NewBackendAdapter(provider, bt)
						adapter.SetLogger(a.log)
						// Attach PIV slot model if the backend supports it.
						type slotModelProvider interface {
							SlotModel() xkmssdk.PIVSlotModel
						}
						if smp, ok := p11Backend.KeyProvider().(slotModelProvider); ok {
							if sm := smp.SlotModel(); sm != nil {
								adapter.SetSlotModel(sm)
								a.log.Info("FIDO2 adapter: PIV slot model attached",
									"module_id", moduleID)
							}
						}
						a.fido2KeyBackend.Register(bt, adapter)
						a.log.Info("registered PKCS#11 FIDO2 key backend",
							"module_id", moduleID,
							"slot_id", slotID,
							"token_label", tokenLabel)
					} else {
						a.log.Debug("PKCS#11 FIDO2 key backend not available",
							"module_id", moduleID, "error", p11Err)
					}
				}
			}
		}
	})
	a.pkcs11Service.SetDisconnectHook(func(moduleID string, slotID uint) {
		a.pkcs11Mu.Lock()
		defer a.pkcs11Mu.Unlock()
		a.releasePKCS11Token(pkcs11Token{moduleID: moduleID, slotID: slotID})

		// Unregister the PKCS#11 FIDO2 key backend when the token disconnects.
		if a.fido2KeyBackend != nil {
			a.fido2KeyBackend.Unregister(xkmssdk.BackendType(moduleID))
			a.log.Info("unregistered PKCS#11 FIDO2 key backend",
				"module_id", moduleID,
				"slot_id", slotID)
		}
	})
	a.pivService.SetRegistry(a.backendRegistry)
	a.pivService.SetBackendTypeFn(func(id string) string {
		info, err := adminSvc.GetBackendInfo(id)
		if err != nil {
			return ""
		}
		return info.Type
	})
	services.SetPIVTokenLookup(a.pivService, func(id string) string {
		info, err := adminSvc.GetBackendInfo(id)
		if err != nil {
			return ""
		}
		return info.Metadata["library_path"]
	})
	adminSvc.SetConnectionInfoFunc(connSvc.GetConnectionInfo)
	adminSvc.SetRemoteBackendsFunc(func() ([]services.BackendInfo, error) {
		client := connSvc.GetClient()
		if client == nil {
			return nil, services.ErrServerNotConnected
		}
		resp, err := client.ListBackends(a.ctx)
		if err != nil {
			return nil, err
		}
		backends := make([]services.BackendInfo, 0, len(resp.Backends))
		for _, b := range resp.Backends {
			// The answer has no field for PIV slots, so PIV stays false.
			backends = append(backends, services.BackendInfo{
				ID:      b.ID,
				Type:    b.Type,
				Enabled: true,
			})
		}
		return backends, nil
	})

	// Wire PIV registration hook for dynamically configured backends.
	// PKCS#11 on-device cert storage is registered via the connect hook;
	// this handles non-PKCS#11 backends (software, tpm2, etc.).
	adminSvc.SetPIVRegisterFunc(func(backendID, category string) {
		// PKCS#11 backends get on-device cert storage via the connect hook.
		// Don't overwrite it with a file-based store here.
		if category == "pkcs11" {
			return
		}

		if a.pivStorageBE == nil {
			return
		}
		// Isolate the backend's certificates under its category's namespace,
		// the same store initLocalPIV gives it after a restart.
		store, err := newNamespacedPIVStore(a.pivStorageBE, category)
		if err != nil {
			a.log.Warn("failed to create PIV store for new backend",
				"backend_id", backendID, "category", category, "error", err)
			return
		}
		if err := xkmssdk.RegisterPIVStore(backendID, store); err != nil {
			a.log.Warn("failed to register PIV store for new backend",
				"backend_id", backendID, "error", err)
			return
		}
		// Also register under the category name for xkms lookups.
		if category != "" && category != backendID {
			if err := xkmssdk.RegisterPIVStore(category, store); err != nil {
				a.log.Warn("failed to register PIV store under category",
					"category", category, "error", err)
			}
		}
		a.log.Info("registered PIV store for new backend",
			"backend_id", backendID, "category", category)
	})

	// Wire admin service seal service and config persistence for "Set as Default".
	adminSvc.SetSealService(sealSvc)
	adminSvc.SetConfigUpdateFunc(func(backendID string) error {
		data := appSvc.GetConfig()
		data.SealerBackend = backendID
		return appSvc.UpdateConfig(data)
	})

	// Wire admin service into setup wizard for backend discovery.
	setupWizardSvc.SetAdminService(adminSvc)
	setupWizardSvc.SetStaticPasswordService(staticPWSvc)

	// Wire ConnectionService event emitter.
	connSvc.SetEventEmitter(func(evt events.Event) {
		a.EmitEvent(evt)
		a.applyConnectionEvent(evt.Type, connSvc.GetClient())
	})

	// Wire TenantService event emitter.
	a.tenantService.SetEventEmitter(func(evt events.Event) {
		a.EmitEvent(evt)
	})

	// Wire AgentService event emitter.
	a.agentService.SetEventEmitter(func(evt events.Event) {
		a.EmitEvent(evt)
	})
	a.pairingService.SetEventEmitter(func(evt events.Event) {
		a.EmitEvent(evt)
	})

	// Wire key count callback for the dashboard (local + remote).
	appSvc.SetKeyCountFunc(func() int {
		total := 0
		if a.oathStore != nil {
			if accounts, err := a.oathService.ListAccounts(); err == nil {
				total += len(accounts)
			}
		}
		if a.fido2Storage != nil {
			if creds, err := a.fido2Service.ListCredentials(); err == nil {
				total += len(creds)
			}
		}
		return total
	})

	// Wire bridge status callback for the dashboard.
	appSvc.SetBridgeStatusFunc(func() bool {
		return a.fido2Service.GetBridgeStatus().Running
	})

	// Wire server connection callbacks for dashboard status.
	appSvc.SetServerConnectedFunc(func() bool {
		return connSvc.IsConnected()
	})
	appSvc.SetServerAddressFunc(func() string {
		info := connSvc.GetConnectionInfo()
		return info.Address
	})
	appSvc.SetRemoteKeyCountFunc(func() int {
		return keySvc.GetKeyCount("server")
	})

	// Wire OATH account count for dashboard inventory.
	appSvc.SetOATHCountFunc(func() int {
		accounts, err := a.oathService.ListAccounts()
		if err != nil {
			return 0
		}
		return len(accounts)
	})

	// Wire FIDO2 credential count for dashboard inventory.
	appSvc.SetFIDO2CountFunc(func() int {
		creds, err := a.fido2Service.ListCredentials()
		if err != nil {
			return 0
		}
		return len(creds)
	})

	// Wire PIV certificate count for dashboard inventory.
	appSvc.SetPIVCertCountFunc(func() int {
		slots, err := a.pivService.GetSlots()
		if err != nil {
			return 0
		}
		count := 0
		for _, slot := range slots {
			if slot.HasCert {
				count++
			}
		}
		return count
	})

	// Wire TPM status for dashboard.
	appSvc.SetTPMStatusFunc(func() (bool, bool, bool) {
		status, err := a.tpmService.GetStatus()
		if err != nil || status == nil {
			return false, false, false
		}
		return status.DeviceExists, status.Available, status.Provisioned
	})

	// Wire storage status for dashboard.
	appSvc.SetStorageStatusFunc(func() (bool, bool) {
		status, err := a.storageService.GetStatus()
		if err != nil || status == nil {
			return false, false
		}
		return status.IsLUKS, status.IsMounted
	})

	// Wire phone connection status for dashboard.
	appSvc.SetPhoneStatusFunc(func() (bool, string) {
		return a.phoneService.IsConnected(), a.phoneService.ConnectedDeviceName()
	})

	// Wire phone status change callback to update systray when phone
	// connect/disconnect events occur.
	a.phoneService.SetStatusChangeFunc(func(connected bool, deviceName string) {
		if a.tray != nil {
			a.tray.UpdatePhoneStatus(connected, deviceName)
		}
	})

	// The IPC socket follows the effective local-app-access setting (the
	// user's choice as enterprise policy allows it), the app lock and the
	// barrier's seal state; every change to one of them re-evaluates it. The
	// audit authorizer follows the lock and the seal state too. The seal hook
	// runs without the mutex that the barrier's state is read under.
	appLockSvc.SetLockStateHook(a.onLockStateChanged)
	barrierSvc.SetSealStateHook(func() {
		a.syncOIDCTokenStore()
		a.syncIPCServer()
		a.syncAuditAuthorizer()
	})

	// Wire callbacks to break the gui -> services -> gui import cycle.
	appSvc.SetConfigUpdater(func(data *services.GUIConfigData) error {
		guiCfg := applyDataToConfig(a.config, data)
		if err := guiCfg.Validate(); err != nil {
			return err
		}
		if err := SaveGUIConfig(guiCfg); err != nil {
			return err
		}
		a.config = guiCfg

		// Sync service-level settings when config changes.
		clipboardSvc.SetTimeout(guiCfg.ClipboardTimeout)
		appLockSvc.SetAutoLockMinutes(guiCfg.AppAutoLockMinutes)
		appLockSvc.SetLockOnScreenLock(guiCfg.AppLockOnScreenLock)
		if setErr := autofillSvc.SetEnabled(guiCfg.LocalAppAccessEnabled); setErr != nil {
			a.log.Warn("enterprise policy prevents enabling extension", "error", setErr)
		}
		if guiCfg.AutoFillPolicy != nil {
			if setErr := services.ApplyAutoFillPolicy(autofillSvc, guiCfg.AutoFillPolicy); setErr != nil {
				a.log.Warn("failed to apply updated autofill policy", "error", setErr)
			}
		}

		// Sync sealer backend when config changes.
		if guiCfg.SealerBackend != "" {
			sealSvc.SetDefaultBackend(guiCfg.SealerBackend)
		}

		// Sync FIDO2 authenticator settings.
		a.fido2DeviceService.SetRequireUserPresence(guiCfg.FIDO2RequireUserPresence)
		a.fido2DeviceService.SetUserIntentCheck(guiCfg.FIDO2UserIntentCheck)

		// The socket follows what the autofill service accepted above, not
		// the requested value: policy may have refused it.
		a.syncIPCServer()

		return nil
	})
	// Wire autofill policy persist callback so GUI toggle changes are saved to config.
	autofillSvc.SetPolicyPersistFunc(func(policy *xkmssdk.AutoFillPolicy) error {
		previous := a.config.AutoFillPolicy
		a.config.AutoFillPolicy = policy
		if err := SaveGUIConfig(a.config); err != nil {
			// Keep a policy that was not saved out of the next save.
			a.config.AutoFillPolicy = previous
			return err
		}
		return nil
	})

	appSvc.SetThemeValidator(ValidateTheme)

	// Wire window hide function for minimize-to-tray.
	appSvc.SetWindowHideFunc(func() {
		a.HideWindow()
	})

	// Wire FIDO2 authenticator toggle to the App layer.
	appSvc.SetFIDO2ToggleFunc(func(enabled bool) error {
		return a.ToggleFIDO2Authenticator(enabled)
	})

	return a
}

// getTPM returns the cached TPM instance or lazily initializes one.
// Returns nil if the TPM is not available: a device path that does not exist,
// or a tcp://host:port address that does not answer in tpmAddressProbeTimeout.
// The result is cached: once we determine the TPM is unavailable,
// subsequent calls return nil immediately without re-logging.
func (a *App) getTPM() xkmssdk.TrustedPlatformModule {
	a.tpmMu.Lock()
	defer a.tpmMu.Unlock()

	if a.tpmInstance != nil {
		return a.tpmInstance
	}

	// If we already probed and found no TPM, return immediately.
	if a.tpmUnavailable {
		return nil
	}

	// Load and cache TPM config exactly once.
	a.tpmConfigOnce.Do(func() {
		a.tpmCachedConfig, a.tpmConfigErr = loadTPMConfig(a.log)
		if a.tpmConfigErr != nil {
			a.log.Error("TPM config refused, not opening the TPM", "error", a.tpmConfigErr)
			return
		}
		a.tpmCachedConfig.UseSimulator = false
		if a.tpmCachedConfig.Device == "" {
			a.tpmCachedConfig.Device = "/dev/tpmrm0"
		}
	})
	if a.tpmConfigErr != nil {
		return nil
	}
	base := a.tpmCachedConfig
	device := base.Device
	SetTPMDevice(&base, device)

	// Detect whether the EK is RSA (0x81010001) or ECC (0x81010002).
	// The DefaultConfig assumes RSA, but many modern TPMs only provision
	// an ECC P-256 EK at the TCG-standard handle 0x81010002.
	var ekHandle uint32
	if base.CommandAddress != "" {
		handle, err := probeTPMAddress(a.log, base.CommandAddress, tpmAddressProbeTimeout)
		if err != nil {
			a.log.Warn("TPM address not reachable", "device", device, "error", err)
			a.tpmUnavailable = true
			return nil
		}
		ekHandle = handle
	} else {
		if _, err := os.Stat(device); err != nil {
			a.log.Debug("TPM device not found", "device", device)
			a.tpmUnavailable = true
			return nil
		}
		ekHandle = detectEKHandle(a.log, device)
	}
	cfg, err := tpmparams.Build(tpmparams.Inputs{Base: &base, DetectedEKHandle: ekHandle})
	if err != nil {
		a.log.Error("failed to build the TPM config, not opening the TPM", "error", err)
		return nil
	}

	// Use the initialized data directory for TPM storage.
	// If the data directory hasn't been initialized yet, use an empty
	// path which causes the storage factory to use in-memory storage.
	tpmDataDir := ""
	if a.dataDir != "" {
		tpmDataDir = filepath.Join(a.dataDir, "tpm")
	}

	// Create the TPM storage factory. If it fails (e.g. missing codec_json
	// build tag), proceed without persistent storage — the TPM can still
	// serve property/capability queries with a nil Backend.
	var factory *xkmssdk.TPMStorageFactory
	factory, err = xkmssdk.NewTPMStorageFactory(a.log, tpmDataDir)
	if err != nil {
		a.log.Warn("failed to create TPM storage factory, continuing without persistent storage", "error", err)
	}

	// Patch WebKit/JSC signal handlers before opening the TPM.
	// WebKit's JIT engine installs SIGSEGV/SIGBUS handlers without SA_ONSTACK,
	// which Go 1.24+ treats as fatal. By this point the frontend JS has loaded
	// and JSC's JIT has installed its handlers; we fix them here right before
	// TPM operations which may trigger goroutine signals.
	FixSignalHandlers()

	// Build TPM params — use the factory's key store when available, nil otherwise.
	tpmParams := &xkmssdk.TPMParams{
		Logger: a.log,
		Config: cfg,
	}
	if factory != nil {
		tpmParams.Backend = factory.KeyBackend()
		tpmParams.CertStore = xkmssdk.NewTPMBlobCertStore(a.log, factory.KeyBackend())
	}

	tpm, err := a.newTPM(tpmParams)
	if tpm != nil {
		NameTPMAddress(cfg)
	}
	if err != nil {
		// ErrNotInitialized means the TPM is connected and communicating but
		// has no persistent EK key yet (e.g. manufacturer EK cert in NV RAM
		// only). The returned TPM object is still valid for status/info queries
		// — cache it so the TPM view shows real hardware values.
		if errors.Is(err, xkmssdk.ErrTPMNotInitialized) && tpm != nil {
			a.log.Info("TPM device connected but not yet provisioned", "device", device)
			a.tpmInstance = tpm
			a.tpmStorageFactory = factory
			return a.tpmInstance
		}
		a.log.Warn("failed to open TPM", "error", err)
		if factory != nil {
			if closeErr := factory.Close(); closeErr != nil {
				a.log.Warn("failed to close TPM storage factory after open failure", "error", closeErr)
			}
		}
		return nil
	}
	// A TPM the CLI provisioned holds its IAK under the CLI's handle.
	// A failed probe keeps the configured handle rather than another key.
	if _, err := xkmssdk.ResolveIAKHandle(tpm, tpmParams.Config); err != nil {
		a.log.Warn("could not probe the TPM's IAK handle; keeping the configured one", "error", err)
	}

	// Attach the Platform Key Store so the Platform SRK is visible, through
	// the same helper xkmsd uses. It auto-detects prior initialization by
	// probing the Platform SRK handle.
	if cfg.PlatformSRK != nil && factory != nil {
		pks, pksErr := xkmssdk.AttachPlatformKeyStore(a.log, tpm, factory.KeyBackend())
		if pksErr != nil {
			a.log.Warn("failed to attach platform key store", "error", pksErr)
		} else {
			// Auto-initialize the Platform Key Store (creates Platform SRK)
			// only for returning users (setup already completed). During first-
			// run, the setup wizard creates the SRK with the user PIN as auth
			// in Step 4 — auto-initializing here with empty auth would race
			// with the wizard, leaving the SRK with the wrong auth value and
			// causing PIN verification to fail after setup.
			if !pks.IsInitialized() && a.config.SetupComplete {
				if initErr := pks.InitializeWithDefaults(); initErr != nil {
					a.log.Warn("platform key store auto-init failed", "error", initErr)
				} else {
					a.log.Info("platform key store auto-initialized")
				}
			}
			a.log.Info("platform key store attached", "initialized", pks.IsInitialized())
		}
	}

	a.tpmInstance = tpm
	a.tpmStorageFactory = factory
	a.log.Info("TPM initialized", "device", device)
	return a.tpmInstance
}

// applyConnectionEvent points the services that follow the server
// connection at client when it connects, and away from it when it
// disconnects or fails; the TPM policy service then returns to xKey's own
// TPM.
func (a *App) applyConnectionEvent(eventType events.EventType, client xkmssdk.Client) {
	switch eventType {
	case events.EventServerConnected:
		a.pivService.SetClient(client)
		a.tenantService.SetClient(client)
		a.certificateService.SetClient(client)
		a.tpmPolicyService.SetClient(client)
		a.staticPWService.SetClient(client)
		a.oidcServerService.SetClient(client)
		a.bindAgentClient(client)
		a.useServerSSH()
	case events.EventServerDisconnected, events.EventServerError:
		a.pivService.SetClient(nil)
		a.certificateService.SetClient(nil)
		a.tpmPolicyService.SetClient(nil)
		a.staticPWService.SetClient(nil)
		a.oidcServerService.SetClient(nil)
		a.bindAgentClient(nil)
		if err := a.sshService.SetServerClient(nil); err != nil {
			a.log.Warn("ssh: closing the server client failed", "error", err)
		}
	}
}

// bindAgentClient hands the agent service the xkmsd client whose
// certificate authority enrolls agents, or nil when the server goes away.
func (a *App) bindAgentClient(client xkmssdk.Client) {
	if err := a.agentService.SetClient(client); err != nil {
		a.log.Warn("agent: binding enrollment to the server client failed", "error", err)
	}
}

// useServerSSH makes the SSH service server-backed for the connected
// server. A server whose SSH API cannot be dialed makes SSH fail closed
// until the connection goes; it never quietly falls back to local keys.
func (a *App) useServerSSH() {
	client, err := a.connectionService.SSHClient()
	if err != nil {
		a.log.Error("ssh: the connected server's SSH API is unavailable", "error", err)
		if closeErr := a.sshService.SetServerUnavailable(err); closeErr != nil {
			a.log.Warn("ssh: closing the previous server client failed", "error", closeErr)
		}
		return
	}
	if err := a.sshService.SetServerClient(client); err != nil {
		a.log.Warn("ssh: closing the previous server client failed", "error", err)
	}
}

// ensureLocalTPMPolicies opens the TPM policy service over xKey's own TPM,
// once the TPM and the data directory are both known, and hands it to the
// services that use it. Without a TPM there is nothing to open, and the TPM
// policy service answers from the connected server only.
func (a *App) ensureLocalTPMPolicies() {
	if a.tpmPolicyService == nil || a.tpmPolicyService.Local() != nil {
		return
	}
	if a.dataDir == "" {
		dir, err := unlockedDataDir(a.storageService)
		if err != nil {
			a.log.Warn("TPM policies: data directory unavailable", "error", err)
			return
		}
		a.dataDir = dir
	}
	tpm := a.getTPM()
	a.tpmMu.Lock()
	factory := a.tpmStorageFactory
	a.tpmMu.Unlock()
	if tpm == nil || factory == nil {
		return
	}
	local, err := localtpm.Open(localtpm.Params{
		TPM:       tpm,
		Keys:      factory.KeyBackend(),
		DataDir:   a.dataDir,
		OpenStore: a.openStore,
		Lock:      a.tpmAccessor.Lock,
		Logger:    a.log,
	})
	if err != nil {
		a.log.Warn("TPM policies: local service unavailable", "error", err)
		return
	}
	a.tpmPolicyService.SetLocal(local)
	if a.barrierAutoUnsealService != nil {
		a.barrierAutoUnsealService.SetLocal(local)
	}
	a.log.Info("TPM policies: local service open", "data_dir", a.dataDir)
}

// autoUnsealBarrier unseals the barrier at startup without a password:
// first with the credential the TPM releases under the named auto-unseal
// policy, then -- for a tpm2 barrier created without a password -- with the
// TPM alone. It reports whether the barrier is now unsealed; when it is not,
// the user unseals it by hand.
func (a *App) autoUnsealBarrier(ctx context.Context) bool {
	a.ensureLocalTPMPolicies()
	a.barrierAutoUnsealService.SetBarrier(a.barrierService)
	ok, err := a.barrierAutoUnsealService.TryAutoUnseal(ctx, a.config.BarrierStrategy)
	if ok {
		a.log.Info("barrier auto-unsealed through the TPM auto-unseal policy")
		return true
	}
	if err != nil {
		a.log.Warn("barrier auto-unseal through the TPM policy failed", "error", err)
	}
	if a.config.BarrierStrategy != string(xkmssdk.StrategyTPM2) {
		return false
	}
	if err := a.barrierService.Unseal("", a.config.BarrierStrategy); err != nil {
		a.log.Info("tpm2 barrier needs its password", "error", err)
		return false
	}
	return true
}

// Run starts the Wails v2 application. It blocks until the application exits.
func (a *App) Run() error {
	if a.running.Swap(true) {
		return ErrAlreadyRunning
	}

	bindings := []any{
		a,
		a.appService,
		a.phoneService,
		a.fido2Service,
		a.sshService,
		a.sshProfileService,
		a.sshConnectService,
		a.sshConsoleService,
		a.sshLocalService,
		&a.sshHostKeyService,
		&a.sshAuthorizedKeyService,
		a.fido2DeviceService,
		a.oathService,
		a.staticPWService,
		a.pivService,
		a.tpmService,
		a.auditService,
		a.adminService,
		a.connectionService,
		a.keyService,
		a.storageService,
		a.notificationService,
		a.sealService,
		a.sealProtectionSvc,
		a.appLockService,
		a.pkcs11Service,
		a.passwordProtectionSvc,
		a.tpmPolicyService,
		a.acmeService,
		a.autoUnsealService,
		a.oidcService,
		a.oidcServerService,
		a.clipboardService,
		a.trustService,
		a.setupWizardService,
		a.pinService,
		a.barrierService,
		a.authService,
		a.tenantService,
		a.agentService,
		a.autofillService,
		a.pairingService,
		a.barrierAutoUnsealService,
		a.teamService,
		a.certificateService,
		a.securityFactorService,
	}
	// Append optional services that may fail initialization.
	if a.browserService != nil {
		bindings = append(bindings, a.browserService)
	}
	if a.secureBrowserService != nil {
		bindings = append(bindings, a.secureBrowserService)
	}
	if a.apiExplorerService != nil {
		bindings = append(bindings, a.apiExplorerService)
	}

	appOpts := &options.App{
		Title:         "xKey",
		Width:         a.config.WindowWidth,
		Height:        a.config.WindowHeight,
		MinWidth:      900,
		MinHeight:     600,
		Frameless:     false,
		StartHidden:   a.config.StartMinimized,
		OnStartup:     a.startup,
		OnShutdown:    a.shutdown,
		OnBeforeClose: a.beforeClose,
		Bind:          bindings,
		Linux: &linux.Options{
			Icon:        icon.AppIcon,
			ProgramName: "xkey",
		},
	}

	// Only set asset server if frontend assets are provided.
	if Assets != nil {
		appOpts.AssetServer = &assetserver.Options{
			Assets:     Assets,
			Middleware: cspAssetServerMiddleware,
		}
	}

	return a.runWails(appOpts)
}

// beforeClose is called when the user attempts to close the window.
// If AutoTray is enabled and this is NOT a tray-initiated quit, it
// hides the window instead of quitting. When the tray quit menu item
// sets trayQuit, the close is allowed through so the app actually exits.
func (a *App) beforeClose(ctx context.Context) bool {
	if a.config.AutoTray && !a.trayQuit.Load() {
		a.ui.WindowHide(ctx)
		return true // prevent quit
	}
	return false // allow quit
}

// BindAuditIdentity binds the go-qrdb identity the audit and admin services
// decide audit reads with: it is kept on the App, so a later startup does
// not drop it, and the services get ctx carrying it at once. Which identity
// the desktop runs as is not chosen here. It is a function, not an App
// method, because Wails binds every exported App method to the frontend,
// which must not choose the identity its own audit reads are decided for.
func BindAuditIdentity(a *App, ctx context.Context, id xkmssdk.QRDBIdentity) {
	a.auditIdentity.Store(&id)
	a.setAuditServicesContext(ctx)
}

// setAuditServicesContext hands the audit and admin services ctx plus the
// identity bound by BindAuditIdentity, if any.
func (a *App) setAuditServicesContext(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if id := a.auditIdentity.Load(); id != nil {
		bound := *id
		ctx = xkmssdk.QRDBWithIdentity(ctx, &bound)
	}
	a.auditService.SetContext(ctx)
	a.adminService.SetContext(ctx)
}

// startup is the Wails OnStartup lifecycle callback.
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx

	a.log.Info("xKey GUI starting")

	// Catch SIGTERM/SIGINT/SIGHUP so we run shutdown (LUKS lock,
	// re-seal, TPM close) even when killed by a service manager.
	a.installSignalHandler()

	// Propagate context to all services.
	a.appService.SetContext(ctx)
	a.phoneService.SetContext(ctx)
	a.fido2Service.SetContext(ctx)
	a.fido2DeviceService.SetContext(ctx)
	a.oathService.SetContext(ctx)
	a.staticPWService.SetContext(ctx)
	a.pivService.SetContext(ctx)
	a.tpmService.SetContext(ctx)
	a.setAuditServicesContext(ctx)
	a.connectionService.SetContext(ctx)
	a.keyService.SetContext(ctx)
	a.sshService.SetContext(ctx)
	a.sshProfileService.SetContext(ctx)
	a.sshConnectService.SetContext(ctx)
	a.sshConsoleService.SetContext(ctx)
	a.sshHostKeyService.SetContext(ctx)
	a.sshAuthorizedKeyService.SetContext(ctx)
	a.storageService.SetContext(ctx)
	a.notificationService.SetContext(ctx)
	a.sealService.SetContext(ctx)
	a.sealProtectionSvc.SetContext(ctx)
	a.appLockService.SetContext(ctx)
	a.pkcs11Service.SetContext(ctx)
	a.passwordProtectionSvc.SetContext(ctx)
	a.tpmPolicyService.SetContext(ctx)
	a.acmeService.SetContext(ctx)
	a.autoUnsealService.SetContext(ctx)
	a.oidcService.SetContext(ctx)
	a.oidcServerService.SetContext(ctx)
	a.clipboardService.SetContext(ctx)
	a.setupWizardService.SetContext(ctx)
	a.trustService.SetContext(ctx)
	a.barrierService.SetContext(ctx)
	a.authService.SetContext(ctx)
	a.tenantService.SetContext(ctx)
	a.agentService.SetContext(ctx)
	a.autofillService.SetContext(ctx)
	a.pairingService.SetContext(ctx)
	a.securityFactorService.SetContext(ctx)
	a.browserService.SetContext(ctx)
	if a.secureBrowserService != nil {
		a.secureBrowserService.SetContext(ctx)
	}
	if a.apiExplorerService != nil {
		a.apiExplorerService.SetContext(ctx)
	}

	// Wire phone event emitter to Wails runtime so phone events reach the frontend.
	a.phoneService.SetEventEmitter(func(evt events.Event) {
		a.EmitEvent(evt)
	})

	// Wire the FIDO2 device service emit function to the Wails runtime.
	a.fido2DeviceService.SetEmitFunc(func(eventType string, data any) {
		a.ui.EventsEmit(ctx, eventType, data)
	})

	// Wire app lock event emitter.
	a.appLockService.SetEmitFunc(func(eventType string, data any) {
		a.ui.EventsEmit(ctx, eventType, data)
	})

	// Start screen lock monitor (D-Bus logind Lock signal).
	// If the system bus is unavailable (headless, CI), we log and continue.
	if a.config.AppLockOnScreenLock {
		slm, slmErr := notify.NewScreenLockMonitor(a.log, func() {
			// Locking seals the barrier, so this can report that the app
			// locked with the encryption key still resident. The app is
			// locked either way; say so rather than discarding it.
			if err := a.appLockService.Lock(); err != nil &&
				!errors.Is(err, services.ErrAppLockAlreadyLocked) {
				a.log.Warn("screen lock: app locked but barrier not sealed", "error", err)
			}
		})
		if slmErr != nil {
			a.log.Warn("screen lock monitor unavailable", "error", slmErr)
		} else {
			a.screenLockMonitor = slm
		}
	}

	// Create a WailsNotifier wrapped in a FocusNotifier that brings the
	// window to the foreground when touch is required. D-Bus desktop
	// notifications are intentionally omitted for FIDO2 touch — the in-app
	// TouchButton UI is sufficient and avoids a redundant click.
	wailsNotifier := notify.NewWailsNotifier(func(eventType string, data any) {
		a.ui.EventsEmit(ctx, eventType, data)
	})
	a.deviceNotifier = notify.NewFocusNotifier(wailsNotifier, func() {
		a.ShowWindow()
	})

	// Route the barrier's base storage backend through the configured go-qrdb
	// storage engine so the engine switch (file/pebble/memory) applies to the
	// barrier as well. The factory defaults to the file engine, matching xkey's
	// historical flat on-disk layout.
	a.barrierService.SetBaseBackendFactory(a.openStore)

	if a.config.SetupComplete {
		// Returning user: handle LUKS auto-unseal or locked state.
		a.startupReturningUser(ctx)
	} else {
		a.checkDataDir()
		// First run: wizard mode, no data dir init.
		// The wizard will trigger initializeDataDir() after LUKS decision.
		a.log.Info("first run detected, waiting for setup wizard")
		a.startupUnfinishedOnboarding()
	}

	// Auto-connect to server if configured.
	if a.config.ServerAutoConnect && a.config.ServerAddress != "" {
		a.autoConnectMu.Lock()
		a.autoConnectPending = true
		a.autoConnectMu.Unlock()
		go a.autoConnect(*a.config)
	}

	// Start system tray if auto-tray is enabled.
	if a.config.AutoTray {
		a.tray = NewTrayManager(a)
		go a.tray.Run()
	}
}

// autoConnect connects to the server of cfg when that is still to be done.
// While the stored logins cannot be read it is put off until the data
// directory is ready: a connection without the login would stay without it.
func (a *App) autoConnect(cfg GUIConfig) {
	a.autoConnectMu.Lock()
	defer a.autoConnectMu.Unlock()
	if !a.autoConnectPending {
		return
	}
	_, err := a.loginTokens.open()
	if err == nil {
		_, err = a.connectionService.Connect(
			cfg.ServerProtocol,
			cfg.ServerAddress,
			cfg.ServerTLSEnabled,
			cfg.ServerTLSCAFile,
			cfg.ServerSPKIPin,
		)
	}
	if errors.Is(err, errLoginStoreUnavailable) {
		a.log.Info("auto-connect waits for the login store", "reason", err)
		return
	}
	a.autoConnectPending = false
	if err != nil {
		a.log.Warn("auto-connect failed", "error", err)
	}
}

// startupUnfinishedOnboarding opens the PIN service for an installation that
// is provisioned and not complete: user onboarding verifies the SO PIN before
// it does anything else. Any other first run opens it in the wizard, after
// the storage decision.
func (a *App) startupUnfinishedOnboarding() {
	if !config.IsEnterpriseMode(a.configDirPath) {
		return
	}
	// Do not write beneath the mount point of a locked volume.
	if err := a.storageService.RequireUnlocked(); err != nil {
		a.log.Warn("PIN service not opened for user onboarding", "error", err)
		return
	}
	a.openPINServiceEarly()
}

// openPINServiceEarly resolves the data directory path and opens the PIN
// service in its own pin/ subtree. It opens no store behind the barrier. When
// the config that names the storage engine cannot be loaded, it says so and
// opens nothing: user onboarding and an unlock both try again.
func (a *App) openPINServiceEarly() {
	err := a.preparePINService()
	switch {
	case errors.Is(err, ErrConfigLoad):
		a.log.Error("storage engine unknown: PIN service not opened", "error", err)
		a.setStartupError("storage engine unknown: " + err.Error())
	case err != nil:
		a.log.Warn("failed to resolve data dir for pre-unseal PIN service", "error", err)
	}
}

// preparePINService opens the PIN service in the data directory with the
// configured storage engine, unless it is open.
func (a *App) preparePINService() error {
	if err := a.resolveDataDir(); err != nil {
		return err
	}
	if _, err := a.storageEngineKind(); err != nil {
		return err
	}
	if a.pinService.Strategy() == "" {
		if a.config.StorageType == "barrier" {
			// The lookup marks an empty data directory for the storage engine
			// of the barrier, which refuses one that holds only other files.
			// GetSealInfo logs a failed lookup; opening the barrier returns it.
			a.barrierService.GetSealInfo()
		}
		a.initPINService()
	}
	return nil
}

// startupReturningUser handles the startup sequence for a user who has
// already completed the setup wizard. It handles LUKS auto-unseal,
// data directory initialization, and post-init services.
func (a *App) startupReturningUser(ctx context.Context) {
	// Lock the app for returning users. The frontend will read this state
	// via GetStatus on mount. Auto-unseal or manual PIN entry unlocks later.
	a.appLockService.LockForStartup()

	// Auto-unseal LUKS volume if configured.
	if a.config.AutoUnsealEnabled && a.config.AutoUnsealBlobID != "" {
		result := a.autoUnsealVolume()
		if result.Success {
			a.log.Info("auto-unseal succeeded", "message", result.Message)
			a.ui.EventsEmit(ctx, "storage:auto_unseal_success", result)
		} else {
			a.log.Warn("auto-unseal failed", "message", result.Message)
			a.ui.EventsEmit(ctx, "storage:auto_unseal_failed", result)
		}
		// Update tray storage status after auto-unseal attempt.
		if a.tray != nil {
			status, err := a.storageService.GetStatus()
			if err == nil && status != nil {
				a.tray.UpdateStorageStatus(status.IsMounted)
			}
		}
	}

	a.startupOnVolume(ctx)
}

// startupOnVolume is the part of startupReturningUser that needs the data
// directory. While the volume that holds it is locked, it waits for the user
// to unlock the volume and runs then.
func (a *App) startupOnVolume(ctx context.Context) {
	dataDirUsable := a.checkDataDir()

	// Check if LUKS exists but is NOT mounted (manual unlock required).
	if a.volumeLocked() {
		// LUKS volume exists but is locked. Emit event for frontend to show
		// unlock dialog. The unlock runs the rest of the startup.
		services.SetPostUnlockHook(a.storageService, func() {
			if a.dataDirInit {
				return // PostUnlockInitialize was first
			}
			a.startupOnVolume(ctx)
			if a.dataDirInit { // the window is open already: it reads the data now
				a.EmitEvent(events.NewEvent(events.EventDataDirInitialized, events.DataDirInitializedPayload{
					DataDir: a.dataDir,
				}))
			}
		})
		a.log.Info("LUKS volume locked, waiting for manual unlock")
		a.EmitEvent(events.NewEvent(events.EventStorageLUKSLocked, nil))
		return
	}

	// Without the directory nothing is known about the barrier in it, so the
	// config is left alone. An unlock after the directory is usable again
	// starts the services through the hook.
	if !dataDirUsable {
		a.barrierService.SetPostUnsealHook(a.PostBarrierUnseal)
		if a.config.StorageType == "barrier" {
			a.EmitEvent(events.NewEvent(events.EventBarrierLocked, nil))
		}
		return
	}

	// Without the config the storage engine is unknown, and with it the
	// barrier: stop before the repair below saves anything. The app stays
	// locked, with its unlock attempts counted against the stored budget; an
	// unseal after the config is repaired starts the data directory through
	// the hook.
	if _, err := a.storageEngineKind(); err != nil {
		err = errors.Join(err, a.resolveDataDir())
		a.log.Error("storage engine unknown: startup stopped", "error", err)
		a.barrierService.SetPostUnsealHook(a.PostBarrierUnseal)
		a.setStartupError("storage engine unknown: " + err.Error())
		return
	}

	// While the root key cannot be looked up it can exist, so the config is
	// not repaired: the barrier counts as locked, and an unlock returns the
	// error or opens it.
	info := a.barrierService.GetSealInfo()
	if info.ProbeErr != nil {
		a.reportDataDirError(&SentinelCauseError{Sentinel: ErrDataDirInit, Cause: info.ProbeErr})
		a.barrierService.SetPostUnsealHook(a.PostBarrierUnseal)
		if a.config.StorageType != "barrier" && a.config.StorageType != "" {
			return // no barrier dialog: the window shows the error
		}
		a.config.StorageType = "barrier" // this session only
		a.openPINServiceEarly()
		a.EmitEvent(events.NewEvent(events.EventBarrierLocked, nil))
		return
	}

	// Detect and repair inconsistent config: storage_type says "barrier" but
	// the barrier root key doesn't actually exist on disk. This can happen
	// when a prior buggy startup set BarrierInitialized=true without creating
	// the root key, or when the wizard failed mid-initialization.
	if a.config.StorageType == "barrier" {
		if info.Initialized {
			// Root key exists on disk — ensure config reflects that.
			if !a.config.BarrierInitialized || a.config.BarrierStrategy == "" {
				a.log.Warn("repairing barrier config from disk state")
				a.config.BarrierInitialized = true
				if a.config.BarrierStrategy == "" {
					a.config.BarrierStrategy = info.Strategy
				}
				if err := SaveGUIConfig(a.config); err != nil {
					a.log.Error("failed to persist corrected config", "error", err)
				}
			}
		} else {
			// Root key missing — barrier was never actually created.
			// Keep StorageType="barrier" to respect the security intent,
			// but clear BarrierInitialized so the unlock flow knows to
			// initialize the barrier with the user's PIN.
			a.log.Error("barrier root key missing — barrier will be initialized on first unlock")
			a.config.BarrierInitialized = false
			// The barrier was never created, so any persisted strategy is
			// stale. Prefer the user's sealer backend choice (e.g., tpm2)
			// over whatever strategy was previously saved.
			if a.config.SealerBackend != "" {
				a.config.BarrierStrategy = a.config.SealerBackend
			} else if a.config.BarrierStrategy == "" {
				a.config.BarrierStrategy = "passphrase"
			}
			if err := SaveGUIConfig(a.config); err != nil {
				a.log.Error("failed to persist corrected config", "error", err)
			}
		}
	}

	// Repair missing storage_type: if no storage type is configured, check
	// disk for a barrier root key. If found, enable barrier mode. If not,
	// default to barrier to ensure data is always encrypted.
	if a.config.StorageType == "" {
		if info.Initialized {
			a.log.Warn("found barrier root key on disk, enabling barrier mode")
			a.config.StorageType = "barrier"
			a.config.BarrierInitialized = true
			a.config.BarrierStrategy = info.Strategy
		} else {
			// No storage type set and no root key: default to barrier so
			// data is never stored in plain text. The barrier will be
			// initialized on the first unlock.
			a.log.Warn("no storage type configured, defaulting to barrier for encryption")
			a.config.StorageType = "barrier"
			a.config.BarrierInitialized = false
			if a.config.SealerBackend != "" {
				a.config.BarrierStrategy = a.config.SealerBackend
			} else if a.config.BarrierStrategy == "" {
				a.config.BarrierStrategy = "passphrase"
			}
		}
		if err := SaveGUIConfig(a.config); err != nil {
			a.log.Error("failed to persist corrected config", "error", err)
		}
	}

	// Sync barrier strategy to the app lock service in case the config
	// repair above resolved a missing strategy after NewApp construction.
	a.appLockService.SetBarrierStrategy(a.config.BarrierStrategy)

	// Auto-unseal barrier if configured. The app unlocks only after the
	// data directory services (the durable audit store first) start below.
	autoUnsealed := false
	if a.config.StorageType == "barrier" && a.config.BarrierInitialized && a.config.BarrierAutoUnsealEnabled {
		if a.autoUnsealBarrier(ctx) {
			autoUnsealed = true
		} else {
			a.log.Info("barrier locked, waiting for password")
			a.EmitEvent(events.NewEvent(events.EventBarrierLocked, nil))
		}
	} else if a.config.StorageType == "barrier" && a.config.BarrierInitialized {
		a.log.Info("barrier locked, waiting for password")
		a.EmitEvent(events.NewEvent(events.EventBarrierLocked, nil))
	}

	// Register post-unseal hook so that manual unseal (via UnsealDialog)
	// triggers data directory initialization automatically. The hook is set
	// after the auto-unseal attempts above, so those calls to Unseal() do
	// not trigger the hook (avoiding double-init with the code below).
	a.barrierService.SetPostUnsealHook(func() error {
		return a.PostBarrierUnseal()
	})

	// If barrier is configured but not yet usable (either sealed or never
	// initialized), defer data directory initialization until the user
	// provides a password. Starting services now would use plain file
	// fallback storage, storing data in plain text.
	//
	// Exception: the PIN service stores its hashes in a dedicated
	// data/pin/ subdirectory (NOT behind the barrier), so it is safe to
	// wire up before the barrier is unsealed. Doing so lets the unlock
	// flow verify the user's PIN even when the barrier is missing or
	// sealed — without it, a half-initialized state (e.g. wizard's
	// barrier init failed but the PIN was saved) leaves the unlock
	// screen permanently broken with "incorrect PIN."
	if a.config.StorageType == "barrier" && !a.barrierService.IsUnsealed() {
		if !a.config.BarrierInitialized {
			a.log.Info("barrier not initialized, waiting for user to set password")
		} else {
			a.log.Info("barrier sealed, deferring data directory init until unseal")
		}
		// The data directory path is resolved above, so the PIN service
		// finds its dedicated pin/ subtree. This does NOT initialize any
		// barrier-dependent stores.
		a.openPINServiceEarly()
		// Emit locked event so the frontend shows the unlock/password dialog.
		a.EmitEvent(events.NewEvent(events.EventBarrierLocked, nil))
		return
	}

	if !autoUnsealed {
		a.startDataDirServices()
		return
	}
	// The auto-unseal ran before the post-unseal hook was set, so the data
	// directory start is this barrier's binding pass. If the audit store does
	// not start, never leave the barrier open behind an unlocked app with
	// in-memory auditing only: the barrier service seals and drops it, as
	// for a failed post-unseal hook, so a later manual unlock takes the full
	// unseal path and retries the start; keep the app locked.
	if err := services.CompleteAutoUnseal(a.barrierService, func() error {
		if !a.startDataDirServices() {
			return errDataDirStartFailed
		}
		return nil
	}); err != nil {
		a.syncAuditAuthorizer()
		a.log.Error("data directory start after auto-unseal failed; barrier sealed", "error", err)
		a.EmitEvent(events.NewEvent(events.EventBarrierLocked, nil))
		return
	}
	a.EmitEvent(events.NewEvent(events.EventBarrierUnlocked, nil))
	a.appLockService.AutoUnlock()
}

// errDataDirStartFailed is the binding-pass error for an auto-unsealed
// barrier whose data directory services (the audit store first) did not
// start; startDataDirServices has logged the cause.
var errDataDirStartFailed = errors.New("gui: data directory services did not start")

// volumeLocked reports whether the xKey home is an encrypted volume that is
// not mounted.
func (a *App) volumeLocked() bool {
	status, err := a.storageService.GetStatus()
	return err == nil && status != nil && status.IsLUKS && !status.IsMounted
}

// checkDataDir reports whether the data directory can be used, and tells the
// user when it cannot. It warns of data left in the xKey home.
func (a *App) checkDataDir() bool {
	dir, err := unlockedDataDir(a.storageService)
	if errors.Is(err, xkmssdk.ErrLUKSVolumeLocked) && a.volumeLocked() {
		return false // the window asks for the unlock
	}
	if err != nil {
		a.reportDataDirError(&SentinelCauseError{Sentinel: ErrDataDirInit, Cause: err})
		return false
	}
	a.warnDataLeftInHome(dir)
	return true
}

// reportDataDirError logs err and shows it in the window.
func (a *App) reportDataDirError(err error) {
	a.log.Error("data directory unavailable: startup stopped", "error", err)
	a.setStartupError(err.Error())
}

// setStartupError keeps message for GetStatus and sends it to the
// window. An empty message says that the fault is gone.
func (a *App) setStartupError(message string) {
	a.startupError.Store(message)
	a.EmitEvent(events.NewEvent(events.EventError, map[string]string{"error": message}))
}

// startDataDirServices is the returning user's data-dir start: it
// initialises the data directory (creates ~/.xkey/data/) and runs the
// post-data-dir startup tasks. It fails closed on the audit sink: when the
// barrier is unsealed but the durable audit sink cannot open, no
// post-data-dir startup runs (no FIDO2 device, dataReady stays false) and
// it reports false. It does the same without a usable data directory.
func (a *App) startDataDirServices() bool {
	if err := a.openDataDir(); err != nil {
		if errors.Is(err, ErrAuditSinkUnavailable) {
			a.log.Error("audit store unavailable: startup stopped", "error", err)
			a.setStartupError("audit store unavailable: " + err.Error())
			return false
		}
		// Only a directory that is open already does not stop the start: with
		// any other error, a volume locked again among them, no store is open.
		if !errors.Is(err, ErrDataDirAlreadyInit) {
			a.reportDataDirError(err)
			return false
		}
		a.log.Warn("failed to initialize data directory", "error", err)
	}
	a.postDataDirStartup()
	return true
}

// postDataDirStartup runs startup tasks that require the data directory
// to be initialized: password protection, platform policy, trust roots,
// static password migration, FIDO2 device, etc.
func (a *App) postDataDirStartup() {
	// Seed embedded trust roots into the file-based trust store.
	if a.trustStore != nil {
		if count, err := a.trustService.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware)); err != nil {
			a.log.Warn("failed to seed embedded roots", "error", err)
		} else if count > 0 {
			a.log.Info("seeded embedded trust roots", "count", count)
		}
	}

	// Platform policy is initialized in startup() (before LUKS mount)
	// since the policy file lives outside the LUKS volume.

	// PIN service is initialized in initializeDataDir(), strictly before
	// the authenticator that publishes it as a PINVerifier (go-xkms#640).
	// Every caller of postDataDirStartup runs initializeDataDir first, so
	// there is nothing left to do here.

	// Start password expiry checker (1-hour interval).
	if a.staticpwStore != nil {
		a.expiryChecker = staticpw.NewExpiryChecker(a.staticpwStore, time.Hour, func(pw *staticpw.StaticPassword) {
			a.log.Info("expired password auto-deleted", "id", pw.ID, "name", pw.Name)
			a.ui.EventsEmit(a.ctx, "password:expired", map[string]string{
				"id":   pw.ID,
				"name": pw.Name,
			})
		})
		a.expiryChecker.Start()
	}

	// Start the virtual FIDO2 HID device if enabled and storage is available.
	switch {
	case a.config.FIDO2AuthenticatorEnabled && a.fido2Storage != nil:
		if err := a.fido2DeviceService.Start(a.fido2Storage, a.deviceNotifier); err != nil {
			a.log.Warn("FIDO2 virtual device unavailable", "error", err)
		}
	case a.config.FIDO2AuthenticatorEnabled && a.fido2Storage == nil:
		a.fido2DeviceService.SetLastError("FIDO2 storage initialization failed")
	case !a.config.FIDO2AuthenticatorEnabled:
		a.fido2DeviceService.SetLastError("authenticator disabled in settings")
	}

	// The stores are open: start the IPC server for the native messaging
	// host and PKCS#11 module if local app access is on.
	a.dataReady.Store(true)
	if a.startupErrorText() != "" {
		a.setStartupError("")
	}
	go a.autoConnect(*a.config)
	a.syncIPCServer()
}

// initPINService creates a qrdbsdk.PINService with the appropriate backend
// and wires it to the GUI PINService. The backend itself is resolved by
// services.ResolvePINBackend through the shared pinselect resolver (xkmssdk.ResolvePINBackend)
// (go-xkms#307): the same PIN strategy governs the xKey GUI, the headless
// daemon and `xkey pin`, all read from <dataDir>/pin/strategy rather than
// a GUI-only config file, so a PIN set through any one of them
// authenticates through the others. Keeping the resolution logic in the
// service layer (rather than here, the Wails-bound public interface) is
// deliberate: App wires its own dependencies and reports the result, and
// nothing more.
func (a *App) initPINService() {
	if a.dataDir == "" {
		a.log.Warn("initPINService: dataDir not set, skipping")
		return
	}

	kind, err := a.storageEngineKind()
	if err != nil {
		a.log.Error("initPINService: storage engine unknown", "error", err)
		return
	}
	backend, strategy, err := services.ResolvePINBackend(a.tpmAccessor, a.dataDir, kind, a.log)
	if err != nil {
		a.log.Error("initPINService: failed to resolve PIN backend", "error", err)
		return
	}
	strategyID := string(strategy)

	svc := qrdbsdk.NewPINService(backend, a.log)

	// Wire FIDO2 hash setter so PIN changes propagate to the authenticator.
	svc.SetFIDO2HashSetter(func(hash []byte) {
		if a.authenticatorInstance != nil {
			a.authenticatorInstance.SetFIDO2PINHash(hash)
		}
	})

	a.pinService.SetPINService(svc)
	a.log.Info("PIN service initialized", "strategy", strategyID)
}

// ToggleFIDO2Authenticator enables or disables the virtual FIDO2 HID
// authenticator at runtime and persists the preference to the GUI config.
func (a *App) ToggleFIDO2Authenticator(enabled bool) error {
	if enabled && !a.fido2DeviceService.IsRunning() {
		if a.fido2Storage == nil {
			return ErrFIDO2StorageUnavailable
		}
		// Start synchronously so the caller (and frontend GetStatus check)
		// sees the final running/error state. Wails dispatches bound method
		// calls in goroutines, so blocking here is safe.
		if err := a.fido2DeviceService.Start(a.fido2Storage, a.deviceNotifier); err != nil {
			a.log.Warn("FIDO2 virtual device start failed", "error", err)
			return err
		}
	} else if !enabled && a.fido2DeviceService.IsRunning() {
		if err := a.fido2DeviceService.Stop(); err != nil {
			return err
		}
	}

	// Persist the preference.
	a.config.FIDO2AuthenticatorEnabled = enabled
	cfg := a.appService.GetConfig()
	updated := *cfg
	updated.FIDO2AuthenticatorEnabled = enabled
	return a.appService.UpdateConfig(&updated)
}

// guiIPCHandler bridges the IPC server to the GUI services. It implements
// ipc.Handler (basic touch/password/status), ipc.AutofillHandler (browser
// extension autofill), ipc.PairingHandler (extension pairing ceremony) and
// ipc.PKCS11Handler (key operations for the PKCS#11 module), allowing the
// native messaging host and PKCS#11 module to communicate with the running
// GUI application. The embedded PKCS11IPCHandler supplies every
// ipc.PKCS11Handler method.
type guiIPCHandler struct {
	*services.PKCS11IPCHandler
	app *App
}

// HandleTouch approves a pending FIDO2 user-presence request.
//
// This used to be a stub that unconditionally answered "no pending action",
// so `xkey touch` could never approve anything: the virtual authenticator
// parks the request on the FIDO2 device service's SocketHandler, and nothing
// consulted it. Every CTAP2 ceremony therefore waited out its 30s presence
// timeout and failed with "operation denied" — which reads as an authenticator
// rejection rather than "nobody answered the prompt".
//
// ApprovePendingTouch is the only look at the waiting request: it approves the
// one it saw, or none. A separate check before it could see one request and
// approve the next.
func (h *guiIPCHandler) HandleTouch() (*ipc.Response, error) {
	svc := h.app.fido2DeviceService
	if svc == nil {
		return ipc.OKResponse(ipc.ActionNoPending), nil
	}
	approved, err := services.ApprovePendingTouch(svc)
	if err != nil {
		return nil, err
	}
	if !approved {
		// Nothing was waiting, or another answer or the timeout settled the
		// request first. Neither is an error.
		return ipc.OKResponse(ipc.ActionNoPending), nil
	}
	return ipc.OKResponse(ipc.ActionApprovedUP), nil
}

func (h *guiIPCHandler) HandleTypePassword(name string) (*ipc.Response, error) {
	return nil, ipc.ErrHandlerFailed
}

func (h *guiIPCHandler) HandleStatus() (*ipc.Response, error) {
	status := ipc.ActionUnlocked
	if h.app.appLockService.IsLocked() {
		status = ipc.ActionLocked
	}
	return ipc.OKResponse(status), nil
}

func (h *guiIPCHandler) HandleAutofillSearch(domain string) (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillSearch(domain)
}

func (h *guiIPCHandler) HandleAutofillGet(id, challenge string) (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillGet(id, challenge)
}

func (h *guiIPCHandler) HandleAutofillTOTP(domain string) (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillTOTP(domain)
}

func (h *guiIPCHandler) HandleAutofillTOTPByID(id string) (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillTOTPByID(id)
}

func (h *guiIPCHandler) HandleAutofillStatus() (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillStatus()
}

func (h *guiIPCHandler) HandleAutofillPolicy() (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillPolicy()
}

func (h *guiIPCHandler) HandleAutofillSave(domain, username, password, title string) (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillSave(domain, username, password, title)
}

func (h *guiIPCHandler) HandleAutofillUpdate(id, domain, username, password string) (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillUpdate(id, domain, username, password)
}

func (h *guiIPCHandler) HandleAutofillIgnoreDomain(domain string) (*ipc.AutofillResult, error) {
	return h.app.autofillService.HandleAutofillIgnoreDomain(domain)
}

// HandleAutofillFocus implements ipc.AutofillHandler by bringing the GUI
// window to the foreground. This allows the browser extension to request
// the xKey window be raised when the user needs to interact with it
// (e.g., to unlock the app before an autofill can proceed).
func (h *guiIPCHandler) HandleAutofillFocus() (*ipc.AutofillResult, error) {
	h.app.ShowWindow()
	return &ipc.AutofillResult{}, nil
}

// HandleVaultUnlockKeyFactor serves the browser extension's request to
// unlock the password vault with a key factor for the web console at origin
// (the origin the browser reported). The password service checks the origin
// against the connected server's console, asks the user to approve, and
// unlocks the vault over xKey's own connection; nothing secret is returned.
func (h *guiIPCHandler) HandleVaultUnlockKeyFactor(origin string, fingerprints []string) (*ipc.VaultResult, error) {
	ctx := h.app.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := h.app.staticPWService.BrowserUnlockWithKeyFactor(ctx, origin, fingerprints); err != nil {
		return nil, err
	}
	return &ipc.VaultResult{Unlocked: true}, nil
}

// HandleUnlock implements ipc.UnlockHandler by delegating to AppLockService.
// This allows the browser extension to unlock the app via IPC using the user PIN.
//
// The service verifies the resulting state and names what it released; this
// bridge adds no interpretation of its own, so the GUI and the headless
// daemon cannot drift into reporting the same unlock differently.
func (h *guiIPCHandler) HandleUnlock(pin string) (*ipc.UnlockResult, error) {
	return h.app.appLockService.HandleUnlock(pin), nil
}

// HandlePairingNotifyCode receives a pairing code from the native messaging
// host via IPC and emits an extension:pairing_request event so the frontend
// dialog displays the 6-digit code to the user.
func (h *guiIPCHandler) HandlePairingNotifyCode(code, identityKey, origin string) error {
	h.app.log.Info("IPC: pairing code received from native host",
		"code_len", len(code),
		"origin", origin,
		"has_identity_key", identityKey != "",
	)

	h.app.EmitEvent(events.NewEvent(events.EventExtensionPairingRequest, events.ExtensionPairingRequestPayload{
		Code:   code,
		Origin: origin,
	}))

	h.app.log.Info("IPC: pairing request event emitted to frontend")
	return nil
}

// HandlePairingCompleted is called by the native messaging host after the
// extension submits the correct pairing code. It emits an extension:paired
// event so the frontend dialog transitions to the success state and closes.
func (h *guiIPCHandler) HandlePairingCompleted(origin string) error {
	h.app.log.Info("IPC: pairing completed notification received", "origin", origin)

	h.app.EmitEvent(events.NewEvent(events.EventExtensionPaired, events.ExtensionPairedPayload{
		Origin: origin,
	}))

	h.app.log.Info("IPC: pairing completed event emitted to frontend")
	return nil
}

// startIPCServer starts the Unix domain socket IPC server so the native
// messaging host and PKCS#11 module can communicate with the GUI.
func (a *App) startIPCServer() {
	// The spawned goroutine below watches a context to know when to drain
	// the server. In production a.ctx is always bound by the Wails startup
	// hook before postDataDirStartup can be reached from the frontend, so
	// this never fires there; it guards a nil context.Context (a nil
	// interface, not merely an empty one) from panicking, which a plain-Go
	// caller -- chiefly tests -- can otherwise reach.
	if a.ctx == nil {
		a.log.Warn("IPC server not started: application context not bound")
		return
	}

	socketPath := ipc.DefaultSocketPath()
	handler := &guiIPCHandler{PKCS11IPCHandler: a.newPKCS11IPCHandler(), app: a}

	srv, err := ipc.NewServer(socketPath, handler, a.log)
	if err != nil {
		// If another IPC server is already listening on the socket, it is
		// likely a stale process from a previous unclean shutdown. Since
		// the current GUI instance is authoritative, remove the socket and
		// retry. Any clients connected to the old socket will get
		// connection errors and reconnect to the new instance.
		//
		// ReclaimSocket removes the socket only if its directory is private
		// to this user and the socket itself is owned by this user: a
		// socket another user planted is refused, never taken over.
		if errors.Is(err, ipc.ErrSocketInUse) {
			a.log.Warn("IPC socket held by another process, taking over", "socket", socketPath)
			if reclaimErr := ipc.ReclaimSocket(socketPath); reclaimErr != nil {
				a.log.Error("refusing to take over IPC socket", "socket", socketPath, "error", reclaimErr)
				return
			}
			srv, err = ipc.NewServer(socketPath, handler, a.log)
		}
		if err != nil {
			a.log.Warn("IPC server unavailable", "error", err)
			return
		}
	}
	serveCtx, cancel := context.WithCancel(a.ctx)
	a.ipcServer = srv
	a.ipcCancel = cancel
	srv.SetAuditLogger(a.auditStore)
	a.pairingService.SetIPCProvider(srv)

	go func() {
		if serveErr := srv.Serve(serveCtx); serveErr != nil && !errors.Is(serveErr, ipc.ErrServerClosed) {
			a.log.Error("IPC server error", "error", serveErr)
		}
	}()

	a.log.Info("IPC server started", "socket", socketPath)
}

// ipcServerWanted reports whether the IPC server should be running: local
// app access is in effect, the data stores are open, the app is not locked
// and the barrier, if this process holds one, is unsealed.
//
// Local app access is in effect when the autofill service reports it
// enabled: the user's setting as enterprise policy allows it. That one
// answer gates both the socket and every autofill operation behind it.
func (a *App) ipcServerWanted() bool {
	if a.autofillService == nil || !a.autofillService.IsEnabled() || !a.dataReady.Load() {
		return false
	}
	if a.appLockService != nil && a.appLockService.IsLocked() {
		return false
	}
	return a.barrierService == nil || !a.barrierService.IsSealed()
}

// syncOIDCTokenStore removes the OIDC token store while the barrier is sealed
// and sets it again afterwards, because the post-unseal hook runs only once.
// Either change ends the OIDC work that waits with tokens it has already
// read, so nothing of it starts after a seal has returned.
func (a *App) syncOIDCTokenStore() {
	if !a.oidcOnBarrier.Load() {
		return
	}
	a.oidcStoreMu.Lock()
	defer a.oidcStoreMu.Unlock()
	a.oidcService.SetTokenStore(nil)
	if a.barrierService.IsSealed() {
		return
	}
	if err := a.oidcService.SetBackend(a.barrierService.GetBackend(), "oidc/"); err != nil {
		a.log.Warn("failed to set the OIDC token store after the unseal", "error", err)
	}
}

// auditAuthorizerSource is the part of the embedded xkms service that the
// audit reads need. EnabledAuthorizer returns nil without RBAC.
type auditAuthorizerSource interface {
	EnabledAuthorizer() xkmssdk.QRDBAuthorizer
}

// setAuditAuthorizerSource records the embedded service that decides the audit
// reads and whether its key store lies behind the barrier. A nil source stands
// for no service. syncAuditAuthorizer applies the change.
func (a *App) setAuditAuthorizerSource(source auditAuthorizerSource, behindBarrier bool) {
	a.auditAuthorizerMu.Lock()
	defer a.auditAuthorizerMu.Unlock()
	a.auditAuthorizerSource = source
	a.auditBehindBarrier = behindBarrier
}

// syncAuditAuthorizer gives the audit and admin services the authorizer of the
// embedded service while the barrier is unsealed or the installation has none,
// and takes it away while the barrier is sealed. Without an authorizer both
// services refuse every audit read.
//
// The barrier's state is read under auditAuthorizerMu, so the last of several
// concurrent calls leaves the services as the barrier is then.
func (a *App) syncAuditAuthorizer() {
	a.auditAuthorizerMu.Lock()
	defer a.auditAuthorizerMu.Unlock()

	var authorizer xkmssdk.QRDBAuthorizer
	if a.auditAuthorizerSource != nil && !a.auditBarrierClosed() {
		authorizer = a.auditAuthorizerSource.EnabledAuthorizer()
	}
	if a.adminService != nil {
		a.adminService.SetAuthorizer(authorizer)
	}
	if a.auditService != nil {
		a.auditService.SetAuthorizer(authorizer)
	}
}

// auditBarrierClosed reports whether the barrier keeps the audit log closed. A
// key store behind the barrier needs it open: a failed start drops the barrier,
// and a dropped barrier is neither sealed nor unsealed. The caller must hold
// auditAuthorizerMu.
func (a *App) auditBarrierClosed() bool {
	if a.barrierService == nil {
		return false
	}
	if a.auditBehindBarrier {
		return !a.barrierService.IsUnsealed()
	}
	return a.barrierService.IsSealed()
}

// onLockStateChanged runs after every transition of the app lock. What follows
// the lock is set again from the present state.
func (a *App) onLockStateChanged() {
	a.syncIPCServer()
	a.syncAuditAuthorizer()
}

// syncIPCServer starts or stops the IPC server so that it runs exactly when
// ipcServerWanted holds. It is idempotent and is called on every change to
// an input of ipcServerWanted: a settings save, the end of data-directory
// startup, and every lock or seal transition.
//
// It never waits for in-flight IPC handlers: it runs from inside the app
// lock's transition, which a handler (an IPC unlock) may itself be waiting
// on.
func (a *App) syncIPCServer() {
	a.ipcMu.Lock()
	defer a.ipcMu.Unlock()

	if a.ipcServerWanted() && !a.ipcShutdown {
		if a.ipcServer == nil {
			a.startIPCServer()
		}
		return
	}
	a.stopIPCServer()
}

// stopIPCServer closes the IPC listener and removes its socket at once, then
// lets in-flight handlers drain in the background, counted in ipcDrains so
// that closeIPCServer can wait for them. The caller must hold ipcMu.
func (a *App) stopIPCServer() {
	srv := a.ipcServer
	if srv == nil {
		return
	}
	a.ipcServer = nil
	a.pairingService.SetIPCProvider(nil)
	if err := srv.Stop(); err != nil {
		a.log.Warn("IPC server stop failed", "error", err)
	}
	// Cancelling the serve context ends the server's context watcher; the
	// drain itself runs here, off the caller's goroutine.
	a.ipcCancel()
	a.ipcCancel = nil
	a.ipcDrains.Add(1)
	go func() {
		defer a.ipcDrains.Done()
		if err := srv.Close(); err != nil {
			a.log.Warn("IPC server drain failed", "error", err)
		}
	}()
	a.log.Info("IPC server stopped", "socket", srv.SocketPath())
}

// closeIPCServer stops the IPC server for good: no later setting, unlock or
// unseal starts it again. It cancels the in-flight handlers' context and,
// unlike a lock transition, waits for them to return before shutdown tears
// down what they use -- including those of a server an earlier lock or seal
// already stopped.
func (a *App) closeIPCServer() {
	a.ipcMu.Lock()
	a.ipcShutdown = true
	a.stopIPCServer()
	a.ipcMu.Unlock()
	// Every Add happened under ipcMu before ipcShutdown was set, and none
	// can follow it, so this Wait sees them all.
	a.ipcDrains.Wait()
}

// newPKCS11IPCHandler builds the PKCS#11 half of the IPC handler over the
// in-process key service. An unavailable key service yields a handler that
// answers every key operation with ipc.ErrPKCS11Operation. A PIV request that
// names no backend is for the backend chosen in the PIV service.
func (a *App) newPKCS11IPCHandler() *services.PKCS11IPCHandler {
	transport, err := pkcs11svc.NewEmbeddedTransport()
	if err != nil {
		a.log.Warn("PKCS#11 over IPC unavailable", "error", err)
	}
	return services.NewPKCS11IPCHandler(transport, a.log, func() bool {
		return a.barrierService != nil && a.barrierService.IsSealed()
	}, a.pivService)
}

// shutdown is the Wails OnShutdown lifecycle callback.
func (a *App) shutdown(ctx context.Context) {
	a.shutdownOnce.Do(func() {
		a.log.Info("xKey GUI shutting down")
		a.running.Store(false)

		// From here on no password import begins a write. This comes before
		// the steps that wait without a limit.
		services.StopPasswordImports(a.staticPWService)

		// Tear down any live SSH connection agents (syncs first-contact pins).
		if a.sshConnectService != nil {
			a.sshConnectService.StopAll()
		}
		// Stop the embedded console loopback server.
		if a.sshConsoleService != nil {
			a.sshConsoleService.Shutdown()
		}

		// Local apps go first: no new request is accepted, the handlers in
		// flight are cancelled, and shutdown waits for every one of them to
		// return before the barrier is sealed and their stores close. This
		// wait has no timeout: a hardware operation such as key generation
		// can run for minutes without honouring cancellation, and tearing
		// its stores down under it is worse than a slow exit.
		a.closeIPCServer()

		// A write of a password import ends before the barrier is sealed and
		// the volume is locked, or is given up at the time limit.
		if err := services.ShutdownPasswordImports(a.staticPWService, importShutdownTimeout); err != nil {
			a.log.Warn("password import did not end", "error", err)
		}

		// Each later step has its own timeout to prevent any single
		// operation from blocking the entire shutdown sequence.

		// ACME operations in flight are cancelled and drained before the
		// TPM closes; an enrollment holds the TPM until it returns.
		shutdownStep(a.log, "acme-operations", acmeShutdownTimeout+time.Second, func() error {
			if a.acmeService != nil {
				return services.ShutdownACMEService(a.acmeService, acmeShutdownTimeout)
			}
			return nil
		})

		shutdownStep(a.log, "reseal", 3*time.Second, func() error {
			if a.config.AutoUnsealEnabled && a.config.AutoUnsealBlobID != "" {
				return a.autoUnsealService.Reseal()
			}
			return nil
		})

		shutdownStep(a.log, "barrier-seal", 1*time.Second, func() error {
			if a.barrierService != nil {
				return a.barrierService.Seal()
			}
			return nil
		})

		// No audit read is allowed from here on, with or without a barrier.
		a.setAuditAuthorizerSource(nil, false)
		a.syncAuditAuthorizer()

		shutdownStep(a.log, "screen-lock-monitor", 1*time.Second, func() error {
			if a.screenLockMonitor != nil {
				return a.screenLockMonitor.Close()
			}
			return nil
		})

		shutdownStep(a.log, "tpm-accessor", 2*time.Second, func() error {
			if a.tpmAccessor != nil {
				a.tpmAccessor.Shutdown()
			}
			return nil
		})

		shutdownStep(a.log, "phone-disconnect", 1*time.Second, func() error {
			if a.phoneService.IsConnected() {
				return a.phoneService.Disconnect(a.phoneService.ConnectedDeviceName())
			}
			return nil
		})

		shutdownStep(a.log, "agent-server-stop", 1*time.Second, func() error {
			status := a.agentService.GetServerStatus()
			if status != nil && status.Running {
				return a.agentService.StopServer()
			}
			return nil
		})

		shutdownStep(a.log, "fido2-stop", 1*time.Second, func() error {
			if a.fido2DeviceService.IsRunning() {
				return a.fido2DeviceService.Stop()
			}
			return nil
		})

		shutdownStep(a.log, "server-disconnect", 1*time.Second, func() error {
			if a.connectionService.IsConnected() {
				return a.connectionService.Disconnect()
			}
			return nil
		})

		shutdownStep(a.log, "login-token-store", 1*time.Second, func() error {
			if a.loginTokens != nil {
				return a.loginTokens.Close()
			}
			return nil
		})

		shutdownStep(a.log, "notifications", 1*time.Second, func() error {
			return a.notificationService.Close()
		})

		shutdownStep(a.log, "oidc", 1*time.Second, func() error {
			return a.oidcService.Close()
		})

		if a.expiryChecker != nil {
			a.expiryChecker.Stop()
		}

		shutdownStep(a.log, "luks-lock", 3*time.Second, func() error {
			status, sErr := a.storageService.GetStatus()
			if sErr != nil || !status.IsMounted {
				return sErr
			}
			a.log.Info("locking LUKS encrypted volume")
			return a.storageService.LockVolume()
		})

		// Close storage backends.
		shutdownStep(a.log, "oath-store-close", 1*time.Second, func() error {
			if a.oathStore != nil {
				return a.oathStore.Close()
			}
			return nil
		})
		shutdownStep(a.log, "fido2-storage-close", 1*time.Second, func() error {
			if closer, ok := a.fido2Storage.(interface{ Close() error }); ok && closer != nil {
				return closer.Close()
			}
			return nil
		})
		shutdownStep(a.log, "staticpw-store-close", 1*time.Second, a.closeStaticPWStore)
		shutdownStep(a.log, "trust-store-close", 1*time.Second, func() error {
			if a.trustStore != nil {
				return a.trustStore.Close()
			}
			return nil
		})

		// Close the audit store once its producers have stopped and before
		// the backends go: it releases the sink's writer lock
		// (<data dir>/audit.lock), which a stale file on !unix would
		// otherwise hold against the next launch.
		shutdownStep(a.log, "audit-store-close", 1*time.Second, a.closeAuditStore)

		// Close the backend registry.
		shutdownStep(a.log, "backend-registry-close", 1*time.Second, func() error {
			if a.backendRegistry != nil {
				return a.backendRegistry.Close()
			}
			return nil
		})

		// Close the local TPM policy service before its TPM.
		shutdownStep(a.log, "tpm-policies-close", 1*time.Second, func() error {
			if local := a.tpmPolicyService.Local(); local != nil {
				a.tpmPolicyService.SetLocal(nil)
				a.barrierAutoUnsealService.SetLocal(nil)
				return local.Close()
			}
			return nil
		})

		// Close TPM if it was initialized.
		shutdownStep(a.log, "tpm-close", 2*time.Second, func() error {
			a.closeTPM()
			a.tpmMu.Lock()
			defer a.tpmMu.Unlock()
			a.tpmConfigOnce = sync.Once{}
			return nil
		})

		close(a.shutdownDone)
	})
}

// acmeShutdownTimeout caps how long shutdown waits for cancelled ACME
// operations to return before the TPM closes.
const acmeShutdownTimeout = 5 * time.Second

// importShutdownTimeout caps how long shutdown waits for a password import to
// end a write. It leaves most of Quit's five seconds to the later steps.
const importShutdownTimeout = time.Second

// shutdownStep runs fn in a goroutine with a per-step timeout. If the step
// takes longer than the timeout, it logs a warning and continues.
func shutdownStep(log *slog.Logger, name string, timeout time.Duration, fn func() error) {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			log.Warn("shutdown step failed", "step", name, "error", err)
		}
	case <-time.After(timeout):
		log.Warn("shutdown step timed out", "step", name, "timeout", timeout)
	}
}

// EmitEvent sends an event to the frontend via the Wails runtime.
func (a *App) EmitEvent(event events.Event) {
	if a.ctx == nil {
		a.log.Warn("cannot emit event: application not initialized")
		return
	}
	a.ui.EventsEmit(a.ctx, string(event.Type), event)
}

// GetStatus returns the current application status.
func (a *App) GetStatus() *services.AppStatus {
	status := a.appService.GetStatus()
	status.StartupError = a.startupErrorText()
	return status
}

// startupErrorText returns what stopped the services of the data directory
// from starting, or an empty string.
func (a *App) startupErrorText() string {
	message, _ := a.startupError.Load().(string)
	return message
}

// GetConfig returns the current GUI configuration data.
func (a *App) GetConfig() *services.GUIConfigData {
	return a.appService.GetConfig()
}

// UpdateConfig replaces the GUI configuration and persists it.
func (a *App) UpdateConfig(cfg *services.GUIConfigData) error {
	return a.appService.UpdateConfig(cfg)
}

// GetTheme returns the current theme name.
func (a *App) GetTheme() string {
	return a.appService.GetTheme()
}

// SetTheme updates the theme and persists the configuration.
func (a *App) SetTheme(theme string) error {
	if err := a.appService.SetTheme(theme); err != nil {
		return err
	}
	a.EmitEvent(events.NewEvent(events.EventSettingsChanged, map[string]string{
		"key":   "theme",
		"value": theme,
	}))
	return nil
}

// Quit terminates the application. It sets the trayQuit flag so that
// beforeClose allows the quit through when AutoTray is enabled, then
// runs the shutdown sequence directly and exits. The shutdown is
// protected by sync.Once so it is safe if Wails also calls OnShutdown.
func (a *App) Quit() {
	if a.ctx == nil {
		return
	}

	a.log.Info("quit requested")
	a.trayQuit.Store(true)

	// Show the window and emit a shutting-down event so the frontend
	// can display a shutdown overlay with progress feedback.
	a.ShowWindow()
	a.ui.EventsEmit(a.ctx, "app:shutting_down", nil)

	// Safety-net: force exit if shutdown takes too long. Individual
	// steps have their own timeouts, but this ensures we always exit.
	go func() {
		time.Sleep(5 * time.Second)
		a.log.Warn("shutdown timed out after 5s, forcing exit")
		a.exit(1)
	}()

	a.shutdown(a.ctx)
	a.exit(0)
}

// installSignalHandler registers a goroutine that catches SIGTERM,
// SIGINT, and SIGHUP to run the shutdown sequence before exiting.
// This ensures the LUKS volume is locked and auto-unseal data is
// re-sealed even when the process is terminated by the OS or a
// service manager.
func (a *App) installSignalHandler() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		sig := <-sigCh
		a.log.Warn("received signal, initiating shutdown", "signal", sig)
		a.shutdown(a.ctx)
		a.exit(0)
	}()
}

// ShowWindow brings the main window to the foreground and centers it.
// On Linux, WindowShow alone doesn't raise the window due to focus-stealing
// prevention. Setting AlwaysOnTop forces the window manager to activate it;
// the flag is cleared after a short delay so the WM has time to process
// the activation before we remove the hint.
func (a *App) ShowWindow() {
	if a.ctx == nil {
		return
	}
	a.ui.WindowUnminimise(a.ctx)
	a.ui.WindowShow(a.ctx)
	a.ui.WindowCenter(a.ctx)
	a.ui.WindowSetAlwaysOnTop(a.ctx, true)
	// Clear always-on-top after a delay so the window manager has time
	// to activate and focus the window before the hint is removed.
	go func() {
		time.Sleep(250 * time.Millisecond)
		if a.ctx != nil {
			a.ui.WindowSetAlwaysOnTop(a.ctx, false)
		}
	}()
}

// HideWindow hides the main window (minimize to tray if auto-tray).
func (a *App) HideWindow() {
	if a.ctx == nil {
		return
	}
	a.ui.WindowHide(a.ctx)
}

// detectEKHandle probes the TPM for the Endorsement Key at the two standard
// TCG persistent handles: 0x81010001 (RSA 2048) and 0x81010002 (ECC P-256).
// Returns the handle of the first one found, or 0 if neither exists.
func detectEKHandle(log *slog.Logger, device string) uint32 {
	f, err := xkmssdk.OpenTPMDevice(device)
	if err != nil {
		return 0
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			log.Debug("failed to close TPM device after EK probe", "device", device, "error", closeErr)
		}
	}()

	return readEKHandle(log, tpmtransport.FromReadWriter(f))
}

// tpmAddressProbeTimeout is how long getTPM waits for the TPM at a
// tcp://host:port address: a network peer may accept nothing, or accept and
// never answer.
const tpmAddressProbeTimeout = 5 * time.Second

// errTPMAddressTimeout reports a TPM address that did not answer in time.
var errTPMAddressTimeout = errors.New("tpm: no answer from the TPM address in time")

// probeTPMAddress connects to the TPM at address (its platform port is the
// next one) and returns its EK handle as detectEKHandle does. It returns
// within timeout, with an error when the address cannot be reached or does
// not answer.
func probeTPMAddress(log *slog.Logger, address string, timeout time.Duration) (uint32, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return 0, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return 0, err
	}

	type probeResult struct {
		tpm *tcptpm.TPM
		err error
	}
	deadline := time.Now().Add(timeout)
	opened := make(chan probeResult, 1)
	go func() {
		tpm, openErr := tcptpm.Open(tcptpm.Config{
			CommandAddress:  address,
			PlatformAddress: net.JoinHostPort(host, strconv.FormatUint(port+1, 10)),
		})
		opened <- probeResult{tpm, openErr}
	}()

	closeTPM := func(tpm *tcptpm.TPM) {
		if closeErr := tpm.Close(); closeErr != nil {
			log.Debug("failed to close the TPM address after the probe", "address", address, "error", closeErr)
		}
	}
	var result probeResult
	select {
	case result = <-opened:
	case <-time.After(timeout):
		go func() {
			if late := <-opened; late.err == nil {
				closeTPM(late.tpm)
			}
		}()
		return 0, errTPMAddressTimeout
	}
	if result.err != nil {
		return 0, result.err
	}

	// Closing the connection ends a read the TPM never answers.
	expire := time.AfterFunc(time.Until(deadline), func() { closeTPM(result.tpm) })
	handle := readEKHandle(log, result.tpm)
	if !expire.Stop() {
		return 0, errTPMAddressTimeout
	}
	closeTPM(result.tpm)
	return handle, nil
}

// readEKHandle returns the first standard EK handle t holds a key at, or 0.
func readEKHandle(log *slog.Logger, t tpmtransport.TPM) uint32 {
	// TCG standard persistent EK handles.
	handles := []uint32{0x81010001, 0x81010002}
	for _, h := range handles {
		_, err := tpm2lib.ReadPublic{
			ObjectHandle: tpm2lib.TPMHandle(h),
		}.Execute(t)
		if err == nil {
			log.Debug("detected EK handle", "handle", fmt.Sprintf("0x%08X", h))
			return h
		}
	}

	log.Debug("no standard EK handle found")
	return 0
}

// isYubiKeyLibrary returns true if the library path points to a YubiKey
// PKCS#11 module (libykcs11).
func isYubiKeyLibrary(libraryPath string) bool {
	return strings.Contains(libraryPath, "ykcs11")
}

// Run is a package-level convenience that creates an App from the loaded
// config and starts the Wails application.
func Run() error {
	cfg, err := LoadGUIConfig()
	if err != nil {
		cfg = DefaultGUIConfig()
	}
	// Apply firmware version from build-time version string.
	if FirmwareVersion > 0 {
		cfg.FIDO2FirmwareVersion = FirmwareVersion
	}
	app := NewApp(cfg)
	return app.Run()
}
