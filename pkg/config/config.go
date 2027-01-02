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

// Package config provides the unified configuration for xKey CLI and GUI.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"github.com/go-viper/mapstructure/v2"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// Config is the top-level unified configuration for the xKey CLI and GUI
// applications. It merges all subsystem settings into a single struct that
// can be serialized to YAML/JSON and loaded via Viper.
type Config struct {
	Policy             PolicySection            `yaml:"policy" json:"policy" mapstructure:"policy"`
	Backend            BackendConfig            `yaml:"backend" json:"backend" mapstructure:"backend"`
	Backends           BackendsConfig           `yaml:"backends,omitempty" json:"backends,omitempty" mapstructure:"backends"`
	FIDO2              FIDO2Config              `yaml:"fido2" json:"fido2" mapstructure:"fido2"`
	PIV                PIVConfig                `yaml:"piv" json:"piv" mapstructure:"piv"`
	OATH               OATHConfig               `yaml:"oath" json:"oath" mapstructure:"oath"`
	Phone              PhoneConfig              `yaml:"phone" json:"phone" mapstructure:"phone"`
	XKMSD              XKMSDConfig              `yaml:"xkmsd" json:"xkmsd" mapstructure:"xkmsd"`
	OIDC               OIDCConfig               `yaml:"oidc" json:"oidc" mapstructure:"oidc"`
	Agent              AgentConfig              `yaml:"agent" json:"agent" mapstructure:"agent"`
	TPM                TPMConfig                `yaml:"tpm" json:"tpm" mapstructure:"tpm"`
	PasswordProtection PasswordProtectionConfig `yaml:"password_protection" json:"password_protection" mapstructure:"password_protection"`
	Trust              TrustConfig              `yaml:"trust" json:"trust" mapstructure:"trust"`
	Attestation        AttestationConfig        `yaml:"attestation" json:"attestation" mapstructure:"attestation"`
	Log                LogConfig                `yaml:"log" json:"log" mapstructure:"log"`
	GUI                GUISection               `yaml:"gui" json:"gui" mapstructure:"gui"`
	State              StateSection             `yaml:"state" json:"state" mapstructure:"state"`
	Barrier            BarrierSection           `yaml:"barrier,omitempty" json:"barrier,omitempty" mapstructure:"barrier"`
	Device             DeviceConfig             `yaml:"device" json:"device" mapstructure:"device"`
}

// BarrierSection holds settings for barrier sealing strategies that need
// more than a CLI flag to configure: the cloud KMS strategies (aws_kms,
// gcp_kms, azure_kv, vault) and pkcs11. tpm2 and software need nothing here.
type BarrierSection struct {
	CloudKMS BarrierCloudKMSConfig `yaml:"cloud_kms,omitempty" json:"cloud_kms,omitempty" mapstructure:"cloud_kms"`
	PKCS11   *BarrierPKCS11Config  `yaml:"pkcs11,omitempty" json:"pkcs11,omitempty" mapstructure:"pkcs11"`
}

// BackendConfig holds the cryptographic backend selection and TPM2
// subsystem parameters.
type BackendConfig struct {
	Default string        `yaml:"default" json:"default" mapstructure:"default"`
	TPM2    TPM2SubConfig `yaml:"tpm2" json:"tpm2" mapstructure:"tpm2"`
}

// TPM2SubConfig holds TPM2-specific backend parameters.
type TPM2SubConfig struct {
	Device string `yaml:"device" json:"device" mapstructure:"device"`
	Hash   string `yaml:"hash" json:"hash" mapstructure:"hash"`
}

// FIDO2Config holds settings for the FIDO2/WebAuthn authenticator.
type FIDO2Config struct {
	Storage         string          `yaml:"storage" json:"storage" mapstructure:"storage"`
	StoragePath     string          `yaml:"storage_path" json:"storage_path" mapstructure:"storage_path"`
	Attestation     string          `yaml:"attestation" json:"attestation" mapstructure:"attestation"`
	DeviceName      string          `yaml:"device_name" json:"device_name" mapstructure:"device_name"`
	RPIDHash        bool            `yaml:"rpid_hash" json:"rpid_hash" mapstructure:"rpid_hash"`
	AlwaysUV        bool            `yaml:"always_uv" json:"always_uv" mapstructure:"always_uv"`
	ResidentKey     bool            `yaml:"resident_key" json:"resident_key" mapstructure:"resident_key"`
	ConformanceMode bool            `yaml:"conformance_mode" json:"conformance_mode" mapstructure:"conformance_mode"`
	Extensions      map[string]bool `yaml:"extensions" json:"extensions" mapstructure:"extensions"`
}

// PIVConfig holds settings for the "xkey piv" certificate storage command
// group, plus the sibling commands (cert, device listen, provision) that open
// the same storage. It deliberately carries no PKCS#11 PIN or Security
// Officer PIN field: those two secrets follow the same stdin-flag-then-
// dedicated-environment-variable convention pin_input.go established for the
// host PIN service's own PIN (--pkcs11-pin-stdin/XKEY_PIV_PKCS11_PIN and
// --pkcs11-so-pin-stdin/XKEY_PIV_PKCS11_SO_PIN, piv.go), never a config file
// or the generic per-leaf-key environment binding this section registers for
// its other fields (go-xkms#871).
type PIVConfig struct {
	// Backend is the key backend: software, tpm2, or pkcs11.
	Backend string `yaml:"backend" json:"backend" mapstructure:"backend"`
	// Storage overrides the certificate storage type (file, tpm2, pkcs11).
	// Empty defaults to match Backend.
	Storage string `yaml:"storage" json:"storage" mapstructure:"storage"`
	// StoragePath is the path for file storage.
	StoragePath string `yaml:"storage_path" json:"storage_path" mapstructure:"storage_path"`
	// TPMDevice is the TPM device path for the tpm2 backend/storage.
	TPMDevice string `yaml:"tpm_device" json:"tpm_device" mapstructure:"tpm_device"`
	// PKCS11Library is the PKCS#11 library path.
	PKCS11Library string `yaml:"pkcs11_library" json:"pkcs11_library" mapstructure:"pkcs11_library"`
	// PKCS11Token is the PKCS#11 token label.
	PKCS11Token string `yaml:"pkcs11_token" json:"pkcs11_token" mapstructure:"pkcs11_token"`
}

// OATHConfig holds settings for the OATH TOTP/HOTP module.
type OATHConfig struct {
	Storage     string `yaml:"storage" json:"storage" mapstructure:"storage"`
	StoragePath string `yaml:"storage_path" json:"storage_path" mapstructure:"storage_path"`
	Algorithm   string `yaml:"algorithm" json:"algorithm" mapstructure:"algorithm"`
	Digits      int    `yaml:"digits" json:"digits" mapstructure:"digits"`
	Period      int    `yaml:"period" json:"period" mapstructure:"period"`
}

// PhoneConfig holds settings for the phone-as-a-token backend.
type PhoneConfig struct {
	Backend           string `yaml:"backend" json:"backend" mapstructure:"backend"`
	ServerAddress     string `yaml:"server_address" json:"server_address" mapstructure:"server_address"`
	ServerProtocol    string `yaml:"server_protocol" json:"server_protocol" mapstructure:"server_protocol"`
	ServerTLSEnabled  bool   `yaml:"server_tls_enabled" json:"server_tls_enabled" mapstructure:"server_tls_enabled"`
	DeviceFilter      string `yaml:"device_filter" json:"device_filter" mapstructure:"device_filter"`
	AttestationPolicy string `yaml:"attestation_policy" json:"attestation_policy" mapstructure:"attestation_policy"`

	// RelayListenAddress is the host:port `xkey device relay` binds for the
	// TCP pairing relay. Defaults to loopback only (go-xkms#1306): a bare
	// ":port" binds every interface, which is not this default because the
	// relay serves an already-paired device's bridge -- reachable from the
	// network is an explicit choice (--listen 0.0.0.0:8444 or a host:port
	// naming a non-loopback address), not the out-of-the-box behavior. It is
	// the defaults-layer value `--listen` overrides.
	RelayListenAddress string `yaml:"relay_listen_address" json:"relay_listen_address" mapstructure:"relay_listen_address"`

	// TCPTransportEnabled turns on the TCP pairing transport and relay
	// (`xkey device relay`, cmd/e2eprobe). Off by default (SPEC row
	// phone-tcp-opt-in): every TCP constructor refuses unless this key or
	// the --enable-tcp flag enables it.
	TCPTransportEnabled bool `yaml:"tcp_transport_enabled" json:"tcp_transport_enabled" mapstructure:"tcp_transport_enabled"`

	// TPMEnrollment offers TCG-CSR-IDEVID device enrollment from this host's
	// TPM over the phone bridge, so a paired phone acting as a Certificate
	// Authority can enroll this machine's device identity. Off by default:
	// enrollment exposes the EK certificate and runs TPM2_ActivateCredential
	// on the phone's behalf. The TPM is opened from tpm.device.
	TPMEnrollment bool `yaml:"tpm_enrollment" json:"tpm_enrollment" mapstructure:"tpm_enrollment"`

	// AttestationStatusURL is where the Android attestation certificate
	// revocation status list every phone attestation chain is checked
	// against is fetched. Empty means Google's list,
	// https://android.googleapis.com/attestation/status. The list is kept
	// as long as its Cache-Control allows; once stale and unfetchable, phone
	// attestation fails closed.
	AttestationStatusURL string `yaml:"attestation_status_url" json:"attestation_status_url" mapstructure:"attestation_status_url"`

	// AttestationStatusFile, when set, is a copy of the status list read
	// instead of fetching AttestationStatusURL, for a host that cannot
	// reach it. The operator keeps the copy current.
	AttestationStatusFile string `yaml:"attestation_status_file" json:"attestation_status_file" mapstructure:"attestation_status_file"`
}

// DeviceConfig holds settings for the `xkey device` command group that carry
// config-file/environment meaning across invocations: a persistent security
// posture (TrustNewDevices) and a default that both `device pair` and
// `device scan` share (ScanTimeout). Per-invocation choices -- which device
// to target, whether to force a re-pair, which device to filter `device
// status` on -- have no config-file meaning and stay flag-only; they are
// read directly off the command in cmd/xkey/cmd/device*.go and never reach
// this struct (go-xkms#1071).
type DeviceConfig struct {
	// TrustNewDevices allows `device pair` and related commands to accept a
	// device with no stored expected key (an empty Noise prologue). It
	// mirrors the --trust-new-devices persistent flag; off by default,
	// since it widens what a first, unauthenticated connection is allowed
	// to be.
	TrustNewDevices bool `yaml:"trust_new_devices" json:"trust_new_devices" mapstructure:"trust_new_devices"`

	// ScanTimeout bounds how long `device pair` (auto-discovery) and
	// `device scan` wait for BLE devices to answer before giving up, when
	// --timeout is not given explicitly on that invocation.
	ScanTimeout time.Duration `yaml:"scan_timeout" json:"scan_timeout" mapstructure:"scan_timeout"`
}

// XKMSDConfig holds connection settings for the xkmsd server, and the settings
// of the bridge that serves a paired phone's remote.* requests from it.
type XKMSDConfig struct {
	// Enabled turns the bridge on.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty" mapstructure:"enabled"`

	Address       string `yaml:"address" json:"address" mapstructure:"address"`
	Protocol      string `yaml:"protocol" json:"protocol" mapstructure:"protocol"`
	TLSEnabled    bool   `yaml:"tls_enabled" json:"tls_enabled" mapstructure:"tls_enabled"`
	TLSSkipVerify bool   `yaml:"tls_skip_verify" json:"tls_skip_verify" mapstructure:"tls_skip_verify"`
	TLSCAFile     string `yaml:"tls_ca_file" json:"tls_ca_file" mapstructure:"tls_ca_file"`
	TLSCertFile   string `yaml:"tls_cert_file" json:"tls_cert_file" mapstructure:"tls_cert_file"`
	TLSKeyFile    string `yaml:"tls_key_file" json:"tls_key_file" mapstructure:"tls_key_file"`
	// ServerName names the server on a transport without TLS (a Unix
	// socket), where no certificate identifies it: the stored login whose
	// server name matches is presented there.
	ServerName string `yaml:"server_name,omitempty" json:"server_name,omitempty" mapstructure:"server_name"`

	// ConnectTimeout and RequestTimeout bound the bridge's connection to xkmsd
	// and each request over it. Zero means the bridge's default.
	ConnectTimeout time.Duration `yaml:"connect_timeout,omitempty" json:"connect_timeout,omitempty" mapstructure:"connect_timeout"`
	RequestTimeout time.Duration `yaml:"request_timeout,omitempty" json:"request_timeout,omitempty" mapstructure:"request_timeout"`

	Sharing XKMSDSharingConfig `yaml:"sharing,omitempty" json:"sharing,omitzero" mapstructure:"sharing"`
	TPM     XKMSDTPMConfig     `yaml:"tpm,omitempty" json:"tpm,omitzero" mapstructure:"tpm"`
}

// XKMSDSharingConfig names the xkmsd backends a paired phone can reach. A
// denied backend is refused even when it is also allowed; an empty
// AllowedBackends allows every backend that is not denied.
type XKMSDSharingConfig struct {
	AllowedBackends []string `yaml:"allowed_backends,omitempty" json:"allowed_backends,omitempty" mapstructure:"allowed_backends"`
	DeniedBackends  []string `yaml:"denied_backends,omitempty" json:"denied_backends,omitempty" mapstructure:"denied_backends"`
}

// XKMSDTPMConfig offers this host's TPM to a paired phone that acts as the
// enterprise CA. It is separate from phone.tpm_enrollment.
type XKMSDTPMConfig struct {
	Enrollment bool `yaml:"enrollment,omitempty" json:"enrollment,omitempty" mapstructure:"enrollment"`
	// Device is the TPM 2.0 device path. Empty means the default device.
	Device string `yaml:"device,omitempty" json:"device,omitempty" mapstructure:"device"`
	// PCRBank is the PCR bank of the platform policy digest. Empty means the
	// default bank.
	PCRBank string `yaml:"pcr_bank,omitempty" json:"pcr_bank,omitempty" mapstructure:"pcr_bank"`
}

// OIDCConfig holds the local OAuth2 callback listener shared by the OIDC and
// AWS login flows. The listener binds CallbackHost: "localhost" (the default)
// binds both loopback families, since the browser may resolve the redirect
// host localhost to either; an address binds that address; "" binds every
// interface. CallbackPort is the port of the default redirect URL
// (http://localhost:<port>/callback, and http://127.0.0.1:<port>/oauth/callback
// for AWS, whose fixed 127.0.0.1 host the callback host must be able to
// serve), which is the URL registered with the provider, so an explicit
// --redirect-url keeps its own port.
type OIDCConfig struct {
	CallbackHost string `yaml:"callback_host" json:"callback_host" mapstructure:"callback_host"`
	CallbackPort int    `yaml:"callback_port" json:"callback_port" mapstructure:"callback_port"`
}

// AgentConfig holds the settings of the agent server `xkey agent start`
// and the GUI run. ListenAddress is host:port, where a bare ":port" binds
// every interface; it is the defaults-layer value `--listen` overrides.
// TLSCertFile and TLSKeyFile are the server's certificate and key, which
// the agent server needs to start; TLSCAFile is the CA whose certificates
// it requires from agents. All three are empty by default, and the
// --tls-cert, --tls-key and --tls-ca flags override them.
type AgentConfig struct {
	ListenAddress string `yaml:"listen_address" json:"listen_address" mapstructure:"listen_address"`
	TLSCertFile   string `yaml:"tls_cert_file" json:"tls_cert_file" mapstructure:"tls_cert_file"`
	TLSKeyFile    string `yaml:"tls_key_file" json:"tls_key_file" mapstructure:"tls_key_file"`
	TLSCAFile     string `yaml:"tls_ca_file" json:"tls_ca_file" mapstructure:"tls_ca_file"`
}

// TPMConfig holds direct TPM access parameters.
type TPMConfig struct {
	Device    string `yaml:"device" json:"device" mapstructure:"device"`
	SRKHandle uint32 `yaml:"srk_handle" json:"srk_handle" mapstructure:"srk_handle"`
	EKHandle  uint32 `yaml:"ek_handle" json:"ek_handle" mapstructure:"ek_handle"`

	// PlatformPCRs is the board's sealing PCR set, the SDK TPMConfig's
	// PlatformPCRs read from the same tpm.platform-pcrs key. Unset means
	// xkms.DefaultPlatformPCRs; Validate refuses what TPMPCRSet.Validate
	// refuses.
	PlatformPCRs xkms.TPMPCRSet `yaml:"platform-pcrs,omitempty" json:"platform_pcrs,omitempty" mapstructure:"platform-pcrs"`
}

// PasswordProtectionConfig holds barrier/encryption at-rest settings.
type PasswordProtectionConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled" mapstructure:"enabled"`
	Mode    string `yaml:"mode" json:"mode" mapstructure:"mode"`
}

// TrustConfig holds root certificate and system trust settings.
type TrustConfig struct {
	Roots       []string `yaml:"roots" json:"roots" mapstructure:"roots"`
	SystemTrust bool     `yaml:"system_trust" json:"system_trust" mapstructure:"system_trust"`

	// StorePath is the directory of the CLI's trust store, as it was written.
	// Empty means the trust directory under the xKey data directory. Read it
	// through ResolveStorePath, which knows what a relative path starts from.
	StorePath string `yaml:"store_path,omitempty" json:"store_path,omitempty" mapstructure:"store_path"`

	// Bootstrap holds the settings of `xkey trust bootstrap`.
	Bootstrap TrustBootstrapConfig `yaml:"bootstrap,omitempty" json:"bootstrap" mapstructure:"bootstrap"`

	// storePathBase is the directory of the configuration file that holds a
	// relative StorePath. It is empty for every other StorePath.
	storePathBase string
}

// ErrTrustStorePathRelative indicates a relative trust.store_path that does
// not come from a configuration file, such as one from the environment.
var ErrTrustStorePathRelative = errors.New(
	"config: trust.store_path must be an absolute path when it is not set in the configuration file")

// ResolveStorePath returns the directory StorePath names, or "" when it is not
// set. A relative path starts from the directory of the configuration file it
// is written in, so that it names one directory from every working directory.
// Any other relative path is ErrTrustStorePathRelative.
func (c TrustConfig) ResolveStorePath() (string, error) {
	if c.StorePath == "" || filepath.IsAbs(c.StorePath) {
		return c.StorePath, nil
	}
	if c.storePathBase == "" {
		return "", ErrTrustStorePathRelative
	}
	return filepath.Join(c.storePathBase, c.StorePath), nil
}

// setStorePathBase records the directory of configFile when StorePath is a
// relative path from that file. The environment wins over the file, so with a
// value there the path is not from the file. A fault does not fail the load,
// because most commands never open the store; ResolveStorePath returns it.
func (c *TrustConfig) setStorePathBase(configFile string) {
	if c.StorePath == "" || filepath.IsAbs(c.StorePath) || os.Getenv(envPrefix+"_TRUST_STORE_PATH") != "" {
		return
	}
	if path, err := filepath.Abs(configFile); err == nil {
		c.storePathBase = filepath.Dir(path)
	}
}

// TrustBootstrapConfig holds the settings of `xkey trust bootstrap`. The
// command checks them, not Validate: a fault here must not stop the commands
// that never read this section.
type TrustBootstrapConfig struct {
	// MethodOrder lists the methods to try, in order: dane, noise, spki, direct.
	MethodOrder []string `yaml:"method_order,omitempty" json:"method_order,omitempty" mapstructure:"method_order"`

	// PerMethodTimeout is a Go duration ("10s"). It is a string so that a
	// value that cannot be parsed fails the bootstrap and not every load.
	PerMethodTimeout string `yaml:"per_method_timeout,omitempty" json:"per_method_timeout,omitempty" mapstructure:"per_method_timeout"`

	// ServerURL is the server every method bootstraps from. The server_url of
	// a method enables that method and must not differ from it.
	ServerURL string `yaml:"server_url,omitempty" json:"server_url,omitempty" mapstructure:"server_url"`

	DANE   TrustBootstrapDANEConfig   `yaml:"dane,omitempty" json:"dane" mapstructure:"dane"`
	Noise  TrustBootstrapNoiseConfig  `yaml:"noise,omitempty" json:"noise" mapstructure:"noise"`
	SPKI   TrustBootstrapSPKIConfig   `yaml:"spki,omitempty" json:"spki" mapstructure:"spki"`
	Direct TrustBootstrapDirectConfig `yaml:"direct,omitempty" json:"direct" mapstructure:"direct"`

	// decodeIssue is set by the load when a value of the section has the
	// wrong type.
	decodeIssue *trustBootstrapIssue
}

// trustBootstrapIssue is a trust.bootstrap fault found at load: the error, and
// the section as it was read.
type trustBootstrapIssue struct {
	err error
	raw any
}

// trustBootstrapFields is TrustBootstrapConfig without its methods, so that
// they can use the default encoding.
type trustBootstrapFields TrustBootstrapConfig

// UnmarshalMapstructure decodes the section. It converts no type, unlike the
// load of the other sections: an unquoted 0 is not a duration. Only a text for
// a list is split at its commas, the form an environment variable has. A value
// of the wrong type does not fail the load, because most commands never read
// this section; DecodeError returns it.
func (c *TrustBootstrapConfig) UnmarshalMapstructure(input any) error {
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		DecodeHook: stringToWeakSliceHookFunc(","),
		RootName:   "trust.bootstrap",
		Result:     (*trustBootstrapFields)(c),
	})
	if err == nil {
		err = decoder.Decode(input)
	}
	if err != nil {
		c.decodeIssue = &trustBootstrapIssue{err: err, raw: input}
	}
	return nil
}

// DecodeError returns why the section could not be read, or nil. The error
// names the setting and its type, and not its value.
func (c TrustBootstrapConfig) DecodeError() error {
	if c.decodeIssue == nil {
		return nil
	}
	return c.decodeIssue.err
}

// MarshalYAML writes a section that could not be read as it was, so that
// saving the configuration does not drop the setting that is wrong.
func (c TrustBootstrapConfig) MarshalYAML() (any, error) {
	if c.decodeIssue != nil {
		return c.decodeIssue.raw, nil
	}
	return trustBootstrapFields(c), nil
}

// IsZero reports whether the section is empty. A section that could not be
// read is not, even if none of its values were.
func (c TrustBootstrapConfig) IsZero() bool {
	return reflect.ValueOf(c).IsZero()
}

// TrustBootstrapDANEConfig holds the settings of the DANE/TLSA method.
type TrustBootstrapDANEConfig struct {
	ServerURL string `yaml:"server_url,omitempty" json:"server_url,omitempty" mapstructure:"server_url"`
	Hostname  string `yaml:"hostname,omitempty" json:"hostname,omitempty" mapstructure:"hostname"`
	DNSServer string `yaml:"dns_server,omitempty" json:"dns_server,omitempty" mapstructure:"dns_server"`
}

// TrustBootstrapNoiseConfig holds the settings of the Noise method.
type TrustBootstrapNoiseConfig struct {
	ServerAddr string `yaml:"server_addr,omitempty" json:"server_addr,omitempty" mapstructure:"server_addr"`

	// ServerKey is the hex-encoded static public key of the server.
	ServerKey string `yaml:"server_key,omitempty" json:"server_key,omitempty" mapstructure:"server_key"`
}

// TrustBootstrapSPKIConfig holds the settings of the SPKI-pinned TLS method.
type TrustBootstrapSPKIConfig struct {
	ServerURL string `yaml:"server_url,omitempty" json:"server_url,omitempty" mapstructure:"server_url"`
	PinSHA256 string `yaml:"pin_sha256,omitempty" json:"pin_sha256,omitempty" mapstructure:"pin_sha256"`
}

// TrustBootstrapDirectConfig holds the settings of the plain HTTPS method.
type TrustBootstrapDirectConfig struct {
	ServerURL string `yaml:"server_url,omitempty" json:"server_url,omitempty" mapstructure:"server_url"`
}

// AttestationConfig holds attestation authority settings.
type AttestationConfig struct {
	Mode   string `yaml:"mode" json:"mode" mapstructure:"mode"`
	CACert string `yaml:"ca_cert" json:"ca_cert" mapstructure:"ca_cert"`
	CAKey  string `yaml:"ca_key" json:"ca_key" mapstructure:"ca_key"`
}

// LogConfig holds logging settings.
type LogConfig struct {
	Level string `yaml:"level" json:"level" mapstructure:"level"`
	File  string `yaml:"file" json:"file" mapstructure:"file"`
}

// GUISection holds all GUI-specific settings for the Wails desktop application.
type GUISection struct {
	Theme            string           `yaml:"theme" json:"theme" mapstructure:"theme"`
	AutoTray         bool             `yaml:"auto_tray" json:"auto_tray" mapstructure:"auto_tray"`
	StartMinimized   bool             `yaml:"start_minimized" json:"start_minimized" mapstructure:"start_minimized"`
	Notifications    bool             `yaml:"notifications" json:"notifications" mapstructure:"notifications"`
	ClipboardTimeout int              `yaml:"clipboard_timeout" json:"clipboard_timeout" mapstructure:"clipboard_timeout"`
	WindowWidth      int              `yaml:"window_width" json:"window_width" mapstructure:"window_width"`
	WindowHeight     int              `yaml:"window_height" json:"window_height" mapstructure:"window_height"`
	RememberPosition bool             `yaml:"remember_position" json:"remember_position" mapstructure:"remember_position"`
	WindowX          int              `yaml:"window_x" json:"window_x" mapstructure:"window_x"`
	WindowY          int              `yaml:"window_y" json:"window_y" mapstructure:"window_y"`
	FIDO2AuthEnabled bool             `yaml:"fido2_authenticator_enabled" json:"fido2_authenticator_enabled" mapstructure:"fido2_authenticator_enabled"`
	Server           GUIServerConfig  `yaml:"server" json:"server" mapstructure:"server"`
	AutoUnseal       AutoUnsealConfig `yaml:"auto_unseal" json:"auto_unseal" mapstructure:"auto_unseal"`
}

// GUIServerConfig holds the GUI's connection parameters for the xkmsd backend.
type GUIServerConfig struct {
	Address       string `yaml:"address" json:"address" mapstructure:"address"`
	Protocol      string `yaml:"protocol" json:"protocol" mapstructure:"protocol"`
	TLSEnabled    bool   `yaml:"tls_enabled" json:"tls_enabled" mapstructure:"tls_enabled"`
	TLSSkipVerify bool   `yaml:"tls_skip_verify" json:"tls_skip_verify" mapstructure:"tls_skip_verify"`
	TLSCAFile     string `yaml:"tls_ca_file" json:"tls_ca_file" mapstructure:"tls_ca_file"`
	AutoConnect   bool   `yaml:"auto_connect" json:"auto_connect" mapstructure:"auto_connect"`
}

// AutoUnsealConfig holds TPM-based automatic unseal settings.
type AutoUnsealConfig struct {
	Enabled    bool   `yaml:"enabled" json:"enabled" mapstructure:"enabled"`
	BlobID     string `yaml:"blob_id" json:"blob_id" mapstructure:"blob_id"`
	PolicyType string `yaml:"policy_type" json:"policy_type" mapstructure:"policy_type"`
	PolicyName string `yaml:"policy_name" json:"policy_name" mapstructure:"policy_name"`
	Backend    string `yaml:"backend" json:"backend" mapstructure:"backend"`
}

// BackendsConfig holds the multi-backend configuration for xkey.
// DefaultConfig populates it with a single "software" local backend; an
// existing config file with an empty Backends section registers no
// local/remote backends at load time (the software backend the app
// registers unconditionally covers core functionality regardless).
type BackendsConfig struct {
	Defaults map[string]string     `yaml:"defaults,omitempty" json:"defaults,omitempty" mapstructure:"defaults"`
	Local    []LocalBackendConfig  `yaml:"local,omitempty" json:"local,omitempty" mapstructure:"local"`
	Remote   []RemoteBackendConfig `yaml:"remote,omitempty" json:"remote,omitempty" mapstructure:"remote"`
}

// LocalBackendConfig holds configuration for a local cryptographic backend.
type LocalBackendConfig struct {
	ID           string               `yaml:"id" json:"id" mapstructure:"id"`
	Category     string               `yaml:"category" json:"category" mapstructure:"category"`
	Name         string               `yaml:"name" json:"name" mapstructure:"name"`
	TPM2         *TPM2BackendConfig   `yaml:"tpm2,omitempty" json:"tpm2,omitempty" mapstructure:"tpm2"`
	PKCS11       *PKCS11BackendConfig `yaml:"pkcs11,omitempty" json:"pkcs11,omitempty" mapstructure:"pkcs11"`
	SealStrategy string               `yaml:"seal_strategy,omitempty" json:"seal_strategy,omitempty" mapstructure:"seal_strategy"`
}

// RemoteBackendConfig holds configuration for a remote xkms server backend.
type RemoteBackendConfig struct {
	ID          string `yaml:"id" json:"id" mapstructure:"id"`
	Name        string `yaml:"name" json:"name" mapstructure:"name"`
	Address     string `yaml:"address" json:"address" mapstructure:"address"`
	Protocol    string `yaml:"protocol" json:"protocol" mapstructure:"protocol"`
	TLSEnabled  bool   `yaml:"tls_enabled" json:"tls_enabled" mapstructure:"tls_enabled"`
	SPKIPin     string `yaml:"spki_pin,omitempty" json:"spki_pin,omitempty" mapstructure:"spki_pin"`
	AutoConnect bool   `yaml:"auto_connect" json:"auto_connect" mapstructure:"auto_connect"`
}

// TPM2BackendConfig holds TPM2-specific settings for a local backend.
type TPM2BackendConfig struct {
	Device string `yaml:"device" json:"device" mapstructure:"device"`
}

// PKCS11BackendConfig holds PKCS#11-specific settings for a local backend.
type PKCS11BackendConfig struct {
	LibraryPath string `yaml:"library_path" json:"library_path" mapstructure:"library_path"`
	SlotID      int    `yaml:"slot_id" json:"slot_id" mapstructure:"slot_id"`
}

// StateSection holds runtime state persisted across application restarts.
type StateSection struct {
	SetupComplete bool   `yaml:"setup_complete" json:"setup_complete" mapstructure:"setup_complete"`
	StorageType   string `yaml:"storage_type" json:"storage_type" mapstructure:"storage_type"`
	// StorageEngine selects the go-qrdb storage engine backing all local
	// persistence: "file" (default, one flat file per key — identical to xkey's
	// historical layout), "pebble" (embedded LSM-tree), or "memory" (ephemeral).
	// It is orthogonal to StorageType, which chooses plain-disk vs LUKS at-rest
	// encryption for the data directory.
	StorageEngine      string `yaml:"storage_engine" json:"storage_engine" mapstructure:"storage_engine"`
	BarrierInitialized bool   `yaml:"barrier_initialized" json:"barrier_initialized" mapstructure:"barrier_initialized"`
	BarrierStrategy    string `yaml:"barrier_strategy" json:"barrier_strategy" mapstructure:"barrier_strategy"`
	Mode               string `yaml:"mode" json:"mode" mapstructure:"mode"`
}

// validLogLevels is the set of accepted log level strings.
var validLogLevels = map[string]struct{}{
	"trace": {},
	"debug": {},
	"info":  {},
	"warn":  {},
	"error": {},
}

// validBackends is the set of accepted backend identifiers.
var validBackends = map[string]struct{}{
	"software": {},
	"tpm2":     {},
	"pkcs11":   {},
	"phone":    {},
}

// validStorageEngines is the set of accepted go-qrdb storage engine
// identifiers for State.StorageEngine.
var validStorageEngines = map[string]struct{}{
	"file":   {},
	"pebble": {},
	"memory": {},
}

// validBackendCategories is the set of accepted backend categories.
var validBackendCategories = map[string]struct{}{
	"software": {},
	"tpm2":     {},
	"pkcs11":   {},
	"xkms":     {},
	"phone":    {},
}

// validModes is the set of accepted application modes.
var validModes = map[string]struct{}{
	"personal":   {},
	"enterprise": {},
}

// validPIVBackends is the set of accepted piv.backend identifiers.
var validPIVBackends = map[string]struct{}{
	"software": {},
	"tpm2":     {},
	"pkcs11":   {},
}

// validPIVStorageTypes is the set of accepted piv.storage identifiers.
var validPIVStorageTypes = map[string]struct{}{
	"file":   {},
	"tpm2":   {},
	"pkcs11": {},
}

// validRemoteProtocols is the set of accepted remote backend protocols.
var validRemoteProtocols = map[string]struct{}{
	"rest": {},
	"grpc": {},
	"quic": {},
	"unix": {},
	"mcp":  {},
}

// DefaultConfig returns a Config populated with sensible defaults suitable
// for first-run or development use.
func DefaultConfig() *Config {
	return &Config{
		Policy: *DefaultPolicy(),
		Backend: BackendConfig{
			Default: "software",
		},
		Backends: BackendsConfig{
			Local: []LocalBackendConfig{
				{ID: "software", Category: "software", Name: "Local software"},
			},
		},
		FIDO2: FIDO2Config{
			// Attestation is the one FIDO2 default this Config bakes in: three
			// call sites (xkey/cmd/xkey/cmd/fido2.go, extension_serve.go,
			// pkg/gui/app.go) already treat "packed" as the app-wide default,
			// overriding the "xkey fido2" command's own more conservative
			// --attestation flag default ("none") when neither a flag, an
			// XKEY_FIDO2_ATTESTATION variable nor a config file names one.
			// Storage and DeviceName have no such established consumer, so
			// they are left empty here rather than baking in a second,
			// conflicting default ("file"/"xKey" vs. the command's own
			// "memory"/"xKey (go-xkms)"): an unconfigured install keeps the
			// command's existing behavior, and an explicit
			// XKEY_FIDO2_STORAGE/config-file value still overrides it
			// (go-xkms#871).
			Attestation: "packed",
		},
		PIV: PIVConfig{
			Backend:       "software",
			TPMDevice:     "/dev/tpmrm0",
			PKCS11Library: "/usr/lib/softhsm/libsofthsm2.so",
		},
		TPM: TPMConfig{
			Device: "/dev/tpmrm0",
		},
		OIDC: OIDCConfig{
			CallbackHost: "localhost",
			CallbackPort: 8085,
		},
		Agent: AgentConfig{
			ListenAddress: ":9443",
		},
		Phone: PhoneConfig{
			RelayListenAddress: "127.0.0.1:8444",
			// Off by default (SPEC row phone-tcp-opt-in).
			TCPTransportEnabled: false,
		},
		Log: LogConfig{
			Level: "info",
		},
		GUI: GUISection{
			Theme:            "system",
			AutoTray:         true,
			Notifications:    true,
			ClipboardTimeout: 30,
			WindowWidth:      1024,
			WindowHeight:     768,
			FIDO2AuthEnabled: true,
		},
		State: StateSection{
			StorageEngine: "file",
		},
		Device: DeviceConfig{
			ScanTimeout: 30 * time.Second,
		},
		// Barrier.CloudKMS's four provider pointers are initialized (empty,
		// not nil) rather than left nil: registerConfigKeys/walkConfigKeys
		// (load.go) descends through every direct struct-pointer config
		// field to register its leaf keys for env-var binding, and
		// unmarshalAndValidate's viper decode allocates the same pointers
		// on every Load() as a side effect of that registration -- so a
		// round-tripped Config always has them non-nil regardless of what
		// DefaultConfig returns. Matching that here keeps DefaultConfig an
		// honest representation of Load()'s actual output (see
		// TestLoad_PartialPolicyKeepsDefaults) rather than a shape no load
		// path ever produces. A provider's fields being present-but-empty
		// is not "configured": every Validate() treats an empty required
		// field as an error the same way it would treat a nil pointer, and
		// build<Provider>BarrierStrategy normalizes an empty-Raw
		// *SecretValue field to nil before resolving credentials, so this
		// costs nothing functionally -- it only makes the zero state
		// consistent between an in-memory default and a loaded one.
		// The *SecretValue fields nested inside the four provider structs are
		// walked (and so materialized on Load) exactly the same way; they are
		// given the same empty-not-nil treatment here for the same reason.
		Barrier: BarrierSection{
			CloudKMS: BarrierCloudKMSConfig{
				AWSKMS: &BarrierAWSKMSConfig{
					SecretAccessKey: &xkms.SecretValue{},
					SessionToken:    &xkms.SecretValue{},
				},
				GCPKMS: &BarrierGCPKMSConfig{},
				AzureKV: &BarrierAzureKVConfig{
					ClientSecret: &xkms.SecretValue{},
				},
				Vault: &BarrierVaultConfig{
					Token: &xkms.SecretValue{},
				},
			},
			// Barrier.PKCS11 is materialized on every Load() for the same
			// reason, and its Validate() treats an empty library or token as
			// unconfigured.
			PKCS11: &BarrierPKCS11Config{},
		},
	}
}

// Validate checks the Config for semantic correctness and returns a typed
// error if any field contains an invalid value.
func (c *Config) Validate() error {
	if c.Log.Level != "" {
		if _, ok := validLogLevels[c.Log.Level]; !ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": log.level %q is not one of trace, debug, info, warn, error", c.Log.Level)}
		}
	}

	if c.GUI.ClipboardTimeout < 0 {
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": gui.clipboard_timeout must be >= 0, got %d", c.GUI.ClipboardTimeout)}
	}

	if c.GUI.WindowWidth <= 0 {
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": gui.window_width must be > 0, got %d", c.GUI.WindowWidth)}
	}

	if c.GUI.WindowHeight <= 0 {
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": gui.window_height must be > 0, got %d", c.GUI.WindowHeight)}
	}

	if c.OIDC.CallbackPort < 1 || c.OIDC.CallbackPort > 65535 {
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": oidc.callback_port must be between 1 and 65535, got %d", c.OIDC.CallbackPort)}
	}

	if c.Device.ScanTimeout <= 0 {
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": device.scan_timeout must be > 0, got %s", c.Device.ScanTimeout)}
	}
	for key, addr := range map[string]string{
		"agent.listen_address":       c.Agent.ListenAddress,
		"phone.relay_listen_address": c.Phone.RelayListenAddress,
	} {
		if addr == "" {
			continue
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": %s %q is not host:port: %v", key, addr, err)}
		}
		// SplitHostPort accepts an empty port, and a listener given ":" or
		// "127.0.0.1:" binds an ephemeral port; a typo must fail here, not
		// bind somewhere random.
		if n, convErr := strconv.Atoi(port); convErr != nil || n < 1 || n > 65535 {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": %s %q must name a port between 1 and 65535", key, addr)}
		}
	}
	if c.Backend.Default != "" {
		if _, ok := validBackends[c.Backend.Default]; !ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backend.default %q is not one of software, tpm2, pkcs11, phone", c.Backend.Default)}
		}
	}

	if c.PIV.Backend != "" {
		if _, ok := validPIVBackends[c.PIV.Backend]; !ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": piv.backend %q is not one of software, tpm2, pkcs11", c.PIV.Backend)}
		}
	}

	// The enterprise policy plane is opt-in (DefaultPolicy leaves this field
	// empty) and security-authoritative, so a dangerous or forbidden value
	// fails the config outright rather than being silently normalized; see
	// gui.GUIConfig.Validate for the separate, self-healing treatment of the
	// much more widely persisted user-config field of the same name.
	if err := ValidateAPIExplorerSandboxPolicy(c.Policy.APIExplorerSandboxPolicy); err != nil {
		return &DetailError{Err: ErrConfigInvalid, Detail: ": policy.api_explorer_sandbox_policy " + err.Error()}
	}
	if c.PIV.Storage != "" {
		if _, ok := validPIVStorageTypes[c.PIV.Storage]; !ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": piv.storage %q is not one of file, tpm2, pkcs11", c.PIV.Storage)}
		}
	}

	if c.TPM.PlatformPCRs != nil {
		if err := c.TPM.PlatformPCRs.Validate(); err != nil {
			return err
		}
	}

	// Validate backends config if present.
	if len(c.Backends.Local) > 0 || len(c.Backends.Remote) > 0 {
		if err := c.validateBackends(); err != nil {
			return err
		}
	}

	// Validate state mode if set.
	if c.State.Mode != "" {
		if _, ok := validModes[c.State.Mode]; !ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": state.mode %q is not one of personal, enterprise", c.State.Mode)}
		}
	}

	// Validate storage engine if set.
	if c.State.StorageEngine != "" {
		if _, ok := validStorageEngines[c.State.StorageEngine]; !ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": state.storage_engine %q is not one of file, pebble, memory", c.State.StorageEngine)}
		}
	}

	return nil
}

// validateBackends checks the BackendsConfig for semantic correctness.
func (c *Config) validateBackends() error {
	seen := make(map[string]struct{})

	for i, lb := range c.Backends.Local {
		if lb.ID == "" {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.local[%d].id must not be empty", i)}
		}
		if _, ok := seen[lb.ID]; ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.local[%d].id %q is a duplicate", i, lb.ID)}
		}
		seen[lb.ID] = struct{}{}
		if _, ok := validBackendCategories[lb.Category]; !ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.local[%d].category %q is not valid", i, lb.Category)}
		}
		if lb.Category == "pkcs11" && lb.PKCS11 != nil && lb.PKCS11.LibraryPath == "" {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.local[%d].pkcs11.library_path must not be empty", i)}
		}
	}

	for i, rb := range c.Backends.Remote {
		if rb.ID == "" {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.remote[%d].id must not be empty", i)}
		}
		if _, ok := seen[rb.ID]; ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.remote[%d].id %q is a duplicate", i, rb.ID)}
		}
		seen[rb.ID] = struct{}{}
		if rb.Address == "" {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.remote[%d].address must not be empty", i)}
		}
		if rb.Protocol != "" {
			if _, ok := validRemoteProtocols[rb.Protocol]; !ok {
				return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.remote[%d].protocol %q is not valid", i, rb.Protocol)}
			}
		}
	}

	// Validate default references point to registered backend IDs.
	for cap, backendID := range c.Backends.Defaults {
		if _, ok := seen[backendID]; !ok {
			return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": backends.defaults[%q] references unknown backend %q", cap, backendID)}
		}
	}

	return nil
}
