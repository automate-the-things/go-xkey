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

package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	configDirName  = "xkey"
	configFileName = "xkey.yaml"
	envPrefix      = "XKEY"
)

// systemConfDir is the directory of the system-wide config. It is a
// variable so that tests can point it at a temporary directory.
var systemConfDir = "/etc/xkey"

// readConfigBytes reads a config file. It is a variable so that tests can
// serve the bytes and count the reads.
var readConfigBytes = os.ReadFile

// configDirOverride allows tests to redirect the config directory to a
// temporary path. When non-empty, ConfigDir returns this value instead of
// the XDG default. Use SetConfigDir / ResetConfigDir to manage the override.
var configDirOverride atomic.Pointer[string]

// SetConfigDir overrides the config directory returned by ConfigDir.
// This is intended for testing and should be paired with ResetConfigDir.
func SetConfigDir(dir string) {
	configDirOverride.Store(&dir)
}

// ResetConfigDir clears any override set by SetConfigDir, restoring the
// default XDG-based directory resolution.
func ResetConfigDir() {
	configDirOverride.Store(nil)
}

// ConfigDir returns the XDG config directory for xkey: ~/.config/xkey/
// If SetConfigDir has been called, the override is returned instead.
func ConfigDir() string {
	if ptr := configDirOverride.Load(); ptr != nil && *ptr != "" {
		return *ptr
	}
	base, err := os.UserConfigDir()
	if err != nil {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return filepath.Join(".config", configDirName)
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, configDirName)
}

// ConfigPath returns the full path to the config file: ~/.config/xkey/xkey.yaml
func ConfigPath() string {
	return filepath.Join(ConfigDir(), configFileName)
}

// SystemConfigPath returns the system-wide config path: /etc/xkey/xkey.yaml
func SystemConfigPath() string {
	return filepath.Join(systemConfDir, configFileName)
}

// Load loads the config from the default paths with environment variable overlay.
// Search order: ConfigPath(), SystemConfigPath(), then defaults.
// Environment prefix: XKEY_ (e.g., XKEY_LOG_LEVEL=debug)
func Load() (*Config, error) {
	return loadDefaultPaths(newViperInstance())
}

// LoadForEdit loads the config as Load does, but without the environment, so
// the result holds only the values of the file and the defaults. A caller that
// changes the config and saves it uses this function: with Load, a variable
// set for one run would be written to the file.
func LoadForEdit() (*Config, error) {
	return loadDefaultPaths(newFileViperInstance())
}

// loadDefaultPaths reads the first config file found on the default paths
// into v and returns the validated result.
func loadDefaultPaths(v *viper.Viper) (*Config, error) {
	data, readErr := readConfigFile(v, ConfigPath())
	if readErr != nil {
		if !isConfigFileAbsent(ConfigPath(), readErr) {
			return nil, configReadError(ConfigPath(), readErr)
		}
		// User config not found; try system config.
		var sysErr error
		if data, sysErr = readConfigFile(v, SystemConfigPath()); sysErr != nil {
			if !isConfigFileAbsent(SystemConfigPath(), sysErr) {
				return nil, configReadError(SystemConfigPath(), sysErr)
			}
			// Neither file found: the valid first-run state. The defaults
			// and, for Load, the environment still come through viper, so
			// an XKEY_ variable applies, and is validated, with no file.
			return unmarshalAndValidate(v)
		}
	}

	return unmarshalFileAndValidate(v, data)
}

// LoadFromPath loads config from a specific file path.
func LoadFromPath(path string) (*Config, error) {
	return loadPath(newViperInstance(), path)
}

// LoadFromPathForEdit loads the config file at path as LoadFromPath does, but
// without the environment, so a caller that saves the result to path does not
// write an XKEY_ value into the file.
func LoadFromPathForEdit(path string) (*Config, error) {
	return loadPath(newFileViperInstance(), path)
}

// loadPath reads the config file at path into v and returns the validated
// result.
func loadPath(v *viper.Viper, path string) (*Config, error) {
	data, err := readConfigFile(v, path)
	if err != nil {
		if isConfigNotFoundError(err) {
			return nil, errors.Join(ErrConfigNotFound, err)
		}
		return nil, errors.Join(ErrConfigLoadFailed, err)
	}

	return unmarshalFileAndValidate(v, data)
}

// readConfigFile makes path the config file of v, reads it once and gives v
// the bytes. It returns the same bytes, so that a check of the file as written
// sees what v decoded, even when the file is replaced during the load.
func readConfigFile(v *viper.Viper, path string) ([]byte, error) {
	v.SetConfigFile(path)
	data, err := readConfigBytes(path)
	if err != nil {
		return nil, err
	}
	if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
		return nil, err
	}
	return data, nil
}

// LoadFromHome loads config using the resolved xhome.Home directory.
// It checks Home.ConfigPath() first, then SystemConfigPath(), then defaults.
// A home config that is a symbolic link with a missing target is an error.
func LoadFromHome(h *xhome.Home) (*Config, error) {
	return LoadFromHomeGuarded(h, nil)
}

// LoadFromHomeGuarded loads config as LoadFromHome does, but when the
// home's config.yaml is not found it calls beforeSystemFallback, if
// non-nil, before SystemConfigPath() is consulted, and returns its error
// instead of falling back. A caller that established the home's state
// before the load (an encrypted home checked mounted) uses it to confirm
// that state still holds, so a home locked during the load cannot hand
// its configuration over to the system-wide file.
func LoadFromHomeGuarded(h *xhome.Home, beforeSystemFallback func() error) (*Config, error) {
	return loadHome(newViperInstance(), h, beforeSystemFallback)
}

// LoadFromHomeForEdit loads the config as LoadFromHome does, but without the
// environment, so a caller that saves the result to Home.ConfigPath() does not
// write an XKEY_ value into the file. A relative trust.store_path that comes
// from the system-wide config is returned as an absolute path, because in the
// home's file it would name another directory.
func LoadFromHomeForEdit(h *xhome.Home) (*Config, error) {
	v := newFileViperInstance()
	cfg, err := loadHome(v, h, nil)
	if err != nil {
		return nil, err
	}
	store := cfg.Trust.StorePath
	if v.ConfigFileUsed() != h.ConfigPath() && store != "" && !filepath.IsAbs(store) {
		cfg.Trust.StorePath = filepath.Join(filepath.Dir(v.ConfigFileUsed()), store)
	}
	return cfg, nil
}

// loadHome reads the home's config, else the system-wide config, into v and
// returns the validated result. LoadFromHomeGuarded describes
// beforeSystemFallback.
func loadHome(v *viper.Viper, h *xhome.Home, beforeSystemFallback func() error) (*Config, error) {
	data, readErr := readConfigFile(v, h.ConfigPath())
	if readErr != nil {
		if !isConfigFileAbsent(h.ConfigPath(), readErr) {
			return nil, configReadError(h.ConfigPath(), readErr)
		}
		if beforeSystemFallback != nil {
			if err := beforeSystemFallback(); err != nil {
				return nil, err
			}
		}
		// Home config not found; try system config.
		var sysErr error
		if data, sysErr = readConfigFile(v, SystemConfigPath()); sysErr != nil {
			if !isConfigFileAbsent(SystemConfigPath(), sysErr) {
				return nil, configReadError(SystemConfigPath(), sysErr)
			}
			// Neither file found: the defaults and, where it is bound, the
			// environment still come through viper.
			return unmarshalAndValidate(v)
		}
	}

	return unmarshalFileAndValidate(v, data)
}

// newViperInstance creates a configured viper instance with defaults and
// environment variable binding.
func newViperInstance() *viper.Viper {
	v := newFileViperInstance()

	// Bind environment variables with the XKEY_ prefix.
	// XKEY_LOG_LEVEL maps to log.level, XKEY_BACKEND_DEFAULT maps to
	// backend.default, etc.
	v.SetEnvPrefix(envPrefix)
	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))

	return v
}

// newFileViperInstance creates a viper instance with the defaults and no
// environment variables.
func newFileViperInstance() *viper.Viper {
	v := viper.New()
	v.SetConfigType("yaml")

	// Register every leaf key with its default, so that partial YAML files
	// and, where they are bound, environment variables merge correctly.
	registerConfigKeys(v, DefaultConfig())

	return v
}

// registerConfigKeys walks cfg and registers each leaf key on v with the
// field's value as the key's default.
//
// Registering leaves rather than whole sections is what makes the environment
// reachable. AutomaticEnv only consults the environment for keys viper already
// knows, and a section registered as one opaque struct default teaches viper
// the section's name and nothing below it, so XKEY_XKMSD_ADDRESS was never
// looked up (#140). A leaf default also keeps the merge deterministic: viper
// assembles its settings from a flat key set, and a struct default sitting
// beside a nested key for the same section is resolved in map order.
//
// Every registered key reads XKEY_<KEY>. A map or a list of objects
// (backends.local, backends.remote, backends.defaults, fido2.extensions,
// policy.pairing_allowed_applications)
// cannot be expressed by one variable, so a variable set for one of them
// fails the load with ErrConfigLoadFailed instead of being ignored.
func registerConfigKeys(v *viper.Viper, cfg *Config) {
	walkConfigKeys(reflect.ValueOf(cfg).Elem(), "", func(key string, value reflect.Value) {
		v.SetDefault(key, value.Interface())
	})
}

// walkConfigKeys calls visit for every leaf field under value, with the key
// built from the mapstructure tags joined by dots. Nested structs, embedded
// or named, are descended; a nil pointer to a struct is descended through its
// type with a zero value so its keys are still registered.
func walkConfigKeys(value reflect.Value, prefix string, visit func(key string, value reflect.Value)) {
	valueType := value.Type()
	for i := range valueType.NumField() {
		field := valueType.Field(i)
		if !field.IsExported() {
			continue
		}
		name := configKeyName(field)
		if name == "" {
			continue
		}
		key := name
		if prefix != "" {
			key = prefix + "." + name
		}
		fieldValue := value.Field(i)
		if fieldValue.Kind() == reflect.Pointer && fieldValue.Type().Elem().Kind() == reflect.Struct {
			if fieldValue.IsNil() {
				fieldValue = reflect.New(fieldValue.Type().Elem())
			}
			fieldValue = fieldValue.Elem()
		}
		if fieldValue.Kind() == reflect.Struct {
			walkConfigKeys(fieldValue, key, visit)
			continue
		}
		visit(key, fieldValue)
	}
}

// configKeyName returns the key a struct field is decoded from: its
// mapstructure tag without options, or "" for a field tagged "-".
func configKeyName(field reflect.StructField) string {
	tag, ok := field.Tag.Lookup("mapstructure")
	if !ok {
		return strings.ToLower(field.Name)
	}
	name, _, _ := strings.Cut(tag, ",")
	if name == "-" {
		return ""
	}
	if name == "" {
		return strings.ToLower(field.Name)
	}
	return name
}

// unmarshalAndValidate returns the validated config of a v that read no config
// file: the defaults and, where it is bound, the environment.
func unmarshalAndValidate(v *viper.Viper) (*Config, error) {
	return unmarshalFileAndValidate(v, nil)
}

// unmarshalFileAndValidate decodes the viper state onto a DefaultConfig-initialised
// Config and validates it. data is the config file as v read it, or nil when
// there is no file.
//
// Decoding onto the defaults rather than a zero struct is what gives a partial
// section leaf-key merge semantics. setViperDefaults registers each section as
// one opaque default value, so as soon as a file names a section, that section's
// default is out of the picture and every key the file omits would otherwise
// land on its Go zero value — false for the policy Require* gates, 0 for
// pin_max_attempts (#114). Decoding onto the defaults means an omitted key
// keeps its default while an explicit value, including an explicit false or
// zero, still wins.
func unmarshalFileAndValidate(v *viper.Viper, data []byte) (*Config, error) {
	if err := checkTCPTransportEnabledType(v); err != nil {
		return nil, err
	}
	warnIgnoredSimulatorKeys(v)
	cfg := DefaultConfig()
	allowList := readAllowList(v, data)
	if err := v.Unmarshal(cfg, viper.DecodeHook(mapstructure.ComposeDecodeHookFunc(
		mapstructure.StringToTimeDurationHookFunc(),
		allowList.hook,
		stringToWeakSliceHookFunc(","),
		secretValueDecodeHookFunc,
	))); err != nil {
		return nil, errors.Join(ErrConfigLoadFailed, err)
	}
	cfg.Policy.allowList = allowList.issue(cfg.Policy.PairingAllowedApplications)
	cfg.Trust.setStorePathBase(v.ConfigFileUsed())
	if err := cfg.Validate(); err != nil {
		return nil, errors.Join(ErrConfigInvalid, err)
	}
	return cfg, nil
}

// stringToWeakSliceHookFunc splits a string into a []string on sep for ANY
// slice target type (not just []string -- see mapstructure.StringToSliceHookFunc,
// which only fires when the target is exactly []string, leaving any other
// slice to WeaklyTypedInput's scalar-to-single-element-slice path instead,
// which fails to parse a multi-value string as one element). This is viper's
// own DecodeHook default
// (stringToWeakSliceHookFunc, viper.go) reproduced here because passing
// viper.DecodeHook at all replaces that default outright rather than
// extending it, and it is unexported so it cannot be composed directly.
func stringToWeakSliceHookFunc(sep string) mapstructure.DecodeHookFunc {
	return func(f reflect.Type, t reflect.Type, data any) (any, error) {
		if f.Kind() != reflect.String || t.Kind() != reflect.Slice {
			return data, nil
		}
		raw, _ := data.(string)
		if raw == "" {
			return []string{}, nil
		}
		return strings.Split(raw, sep), nil
	}
}

// secretValueDecodeHookFunc teaches viper's mapstructure-based Unmarshal to
// decode a *xkms.SecretValue (go-qrdb's SecretValue, secret_config.go) from
// the plain reference string it appears as in YAML/JSON -- exactly what
// SecretValue's own yaml.Unmarshaler/json.Unmarshaler do
// (secret_value_codec.go in go-qrdb), which mapstructure never consults: viper
// parses YAML into a generic map/string tree via yaml.v3 first and decodes
// that tree with mapstructure second, so a type's custom UnmarshalYAML is
// never invoked on this path. Without this hook, a Config with ANY
// *SecretValue field fails Unmarshal outright ("expected a map or struct,
// got string") for every load, whether or not that field is ever set,
// because DefaultConfig's empty placeholder (see its doc) already puts the
// type in the tree mapstructure walks.
//
// A source that already decoded to a map (an operator who wrote out the
// struct form) is left alone -- mapstructure's own struct decoding handles
// it -- as is any target type other than SecretValue.
func secretValueDecodeHookFunc(from reflect.Type, to reflect.Type, data any) (any, error) {
	if to != reflect.TypeOf(xkms.SecretValue{}) || from.Kind() != reflect.String {
		return data, nil
	}
	raw, _ := data.(string)
	return xkms.SecretValue{Raw: raw}, nil
}

// allowedApplicationKeys maps every lower-cased key an allow-list entry may
// carry onto the tagged name of its field. The Go field names are the
// spellings an entry was written with before AllowedApplication carried
// mapstructure tags: mapstructure then matched a key against the Go field
// name case-insensitively and ignored package_name and signing_digests, so a
// hand-written xkey.yaml with PackageName and SigningDigests loaded, was
// sealed, and verified.
var allowedApplicationKeys = map[string]string{
	"package_name":    "package_name",
	"packagename":     "package_name",
	"signing_digests": "signing_digests",
	"signingdigests":  "signing_digests",
}

// allowListDecode collects, over one load, the
// policy.pairing_allowed_applications list as the config file wrote it and
// what was wrong with it.
//
// A faulty entry does not fail the load (#45): the CLI loads xkey.yaml
// before it dispatches any command, and an entry that loaded before this
// check must not stop a command that never reads the allow-list. The fault
// is kept on the PolicySection instead, and refused where the allow-list is
// used: PolicyCanonicalJSON, which sealing and every seal verification
// compute, returns it, so the allow-list can be neither sealed nor applied.
//
// The entries are decoded from the file as written, not from viper's copy:
// viper lower-cases every key, inside list entries too, so two spellings of
// one field that differ only in case reach mapstructure as one key holding
// one of the two values, and the conflict could not be seen.
type allowListDecode struct {
	written  bool  // the config file gives the list
	lists    []any // every value the file gives for the key
	raw      any   // the list as written, keys in their original case; nil when not known, which refuses a save
	value    any   // the value viper resolves the key to
	problems []error
}

// allowListKey is the viper key of the pairing allow-list.
const allowListKey = "policy.pairing_allowed_applications"

// allowListEnv is the environment variable viper reads for allowListKey.
const allowListEnv = envPrefix + "_POLICY_PAIRING_ALLOWED_APPLICATIONS"

// allowListKind returns reflect.Slice for a decoded list, reflect.Map for a
// mapping and reflect.Invalid for every other value, a default included.
func allowListKind(value any) reflect.Kind {
	if _, ok := value.([]any); ok {
		return reflect.Slice
	}
	if reflect.ValueOf(value).Kind() == reflect.Map {
		return reflect.Map
	}
	return reflect.Invalid
}

// overridden reports whether the file writes a list, or a mapping in place of
// one, while viper resolves the key to a value that is neither a list nor what
// the file wrote: the text of an environment variable, the value of a key
// written with dots, or the default, when a second policy section that differs
// only in case and has no list takes the place of the first.
func (d *allowListDecode) overridden() bool {
	kind := allowListKind(d.value)
	if !d.written || kind == reflect.Slice {
		return false
	}
	for _, list := range d.lists {
		if allowListKind(list) == kind {
			return false
		}
	}
	return true
}

// readAllowList reads policy.pairing_allowed_applications, with its keys as
// written, from data, the bytes of the config file v loaded. No data is the
// first-run state; any list viper still holds is refused by hook, which finds
// nothing written.
func readAllowList(v *viper.Viper, data []byte) *allowListDecode {
	d := &allowListDecode{value: v.Get(allowListKey)}
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		d.problems = append(d.problems, fmt.Errorf("reading %s: %w", v.ConfigFileUsed(), err))
		return d
	}
	for _, section := range mapValuesFold(doc, "policy") {
		d.lists = append(d.lists, mapValuesFold(section, "pairing_allowed_applications")...)
	}
	switch len(d.lists) {
	case 0:
	case 1:
		d.written, d.raw = true, d.lists[0]
	default:
		d.written = true
		d.problems = append(d.problems, errors.New("the list is written more than once, under keys that differ only in case"))
	}
	return d
}

// mapValuesFold returns the values m, if it is a mapping, holds under every
// key equal to key under case folding, the way viper matches a key.
func mapValuesFold(m any, key string) []any {
	value := reflect.ValueOf(m)
	if !value.IsValid() || value.Kind() != reflect.Map {
		return nil
	}
	var out []any
	for iter := value.MapRange(); iter.Next(); {
		if k, ok := iter.Key().Interface().(string); ok && strings.EqualFold(k, key) {
			out = append(out, iter.Value().Interface())
		}
	}
	return out
}

// hook is the mapstructure decode hook. It replaces the list viper decoded
// with the entries as the file wrote them, each rewritten onto the tagged key
// names. A single mapping in place of the list is checked as a list of that one
// entry. An entry that cannot be rewritten faithfully is recorded, with its
// position, and decodes as an empty placeholder, so one bad entry neither
// fails the load nor is applied; see normalizeAllowedApplication.
//
// It fails the load when another source, such as the environment, replaces the
// list of the file with a value that is not a list; see overridden and
// registerConfigKeys.
//
// It judges d.value and not data: beside a mapping in the file viper registers
// the key and the keys under it, and assembles data from them in map order.
func (d *allowListDecode) hook(from reflect.Type, to reflect.Type, data any) (any, error) {
	if to != reflect.TypeOf([]pairing.AllowedApplication(nil)) {
		return data, nil
	}
	if d.overridden() {
		return nil, fmt.Errorf("%s is written in the config file, but a %T is used in its place: "+
			"the environment variable %s cannot express the list, and a second key in the file, "+
			"which differs only in case or is written with dots, must not replace it",
			allowListKey, d.value, allowListEnv)
	}
	fromViper, isList := d.value.([]any)
	if !d.written && allowListKind(d.value) == reflect.Invalid {
		return data, nil
	}
	written, writtenList := d.raw.([]any)
	switch {
	case len(d.problems) > 0:
		return []any{}, nil
	case !d.written:
		d.problems = append(d.problems, errors.New("the list was not found as written in the config file"))
		return []any{}, nil
	case !writtenList && isList:
		d.problems = append(d.problems, fmt.Errorf("the list is written as %T, want a list", d.raw))
		d.raw = nil // viper took the list from another key
		return []any{}, nil
	case allowListKind(d.raw) == reflect.Map && reflect.ValueOf(d.raw).Len() > 0:
		written = []any{d.raw}
	case !writtenList:
		// A scalar, a null or an empty mapping holds no entry to check; the
		// list decoder handles it.
		return data, nil
	case len(fromViper) != len(written):
		d.problems = append(d.problems, errors.New("the list changed while the config file was loaded"))
		return []any{}, nil
	}
	out := make([]any, len(written))
	for i, raw := range written {
		entry, err := normalizeAllowedApplication(raw)
		if err != nil {
			d.problems = append(d.problems, fmt.Errorf("entry %d: %w", i+1, err))
			entry = map[string]any{}
		}
		out[i] = entry
	}
	return out, nil
}

// issue returns the load's allow-list fault for decoded, or nil.
func (d *allowListDecode) issue(decoded []pairing.AllowedApplication) *allowListIssue {
	if len(d.problems) == 0 {
		return nil
	}
	// A list of no digests stays one in the copy: nil would read as an edit.
	kept := copyApplications(decoded)
	for i := range decoded {
		if decoded[i].SigningDigests != nil && kept[i].SigningDigests == nil {
			kept[i].SigningDigests = []string{}
		}
	}
	return &allowListIssue{
		err: fmt.Errorf("%w: policy.pairing_allowed_applications: %w",
			ErrConfigInvalid, errors.Join(d.problems...)),
		raw:     d.raw,
		decoded: kept,
	}
}

// normalizeAllowedApplication returns entry, as the file wrote it, keyed by
// the tagged field names, or why it cannot: an entry that is not a mapping,
// a key it does not know (mapstructure would ignore it, so a misspelled
// signing_digests would load with no pins, which AllowUnpinnedSignatures, set
// for another entry, would honour for any signer), two spellings of one field
// with different values (neither may silently replace the other), a
// package_name that is not a string, or a signing_digests that is not a list
// of strings (the weak decoder would turn an empty string into an empty,
// unpinned list, and a mapping element would fail the whole load).
func normalizeAllowedApplication(raw any) (map[string]any, error) {
	entry := reflect.ValueOf(raw)
	if !entry.IsValid() || entry.Kind() != reflect.Map {
		return nil, fmt.Errorf("entry is %T, want a mapping", raw)
	}
	values := make(map[string][]any, 2)
	for iter := entry.MapRange(); iter.Next(); {
		key, ok := iter.Key().Interface().(string)
		if !ok {
			return nil, fmt.Errorf("entry has a non-string key %v", iter.Key().Interface())
		}
		field, known := allowedApplicationKeys[strings.ToLower(key)]
		if !known {
			return nil, fmt.Errorf("entry has unknown key %q (want package_name or signing_digests)", key)
		}
		values[field] = append(values[field], iter.Value().Interface())
	}
	out := make(map[string]any, len(values))
	for field, vs := range values {
		for _, v := range vs[1:] {
			if !reflect.DeepEqual(v, vs[0]) {
				return nil, fmt.Errorf("entry gives %s two different values", field)
			}
		}
		out[field] = vs[0]
	}
	if name, set := out["package_name"]; set {
		if _, ok := name.(string); !ok {
			return nil, fmt.Errorf("entry's package_name is %T, want a string", name)
		}
	}
	if digests, set := out["signing_digests"]; set {
		list, ok := digests.([]any)
		if !ok {
			return nil, fmt.Errorf("entry's signing_digests is %T, want a list", digests)
		}
		for i, digest := range list {
			if _, ok := digest.(string); !ok {
				return nil, fmt.Errorf("entry's signing_digests[%d] is %T, want a string", i, digest)
			}
		}
	}
	return out, nil
}

// isConfigNotFoundError returns true when the error indicates the config file
// was not found on disk. This covers both viper.ConfigFileNotFoundError and
// the underlying os.ErrNotExist used by os.Stat / os.Open.
func isConfigNotFoundError(err error) bool {
	var viperNotFound viper.ConfigFileNotFoundError
	if errors.As(err, &viperNotFound) {
		return true
	}
	return os.IsNotExist(err) || errors.Is(err, os.ErrNotExist)
}

// isConfigFileAbsent reports whether err, the error of reading the config
// file at path, means that there is no such file. A symbolic link whose
// target is missing gives the same read error, but an entry is there: the
// loaders report it instead of falling back to other settings.
func isConfigFileAbsent(path string, err error) bool {
	if !isConfigNotFoundError(err) {
		return false
	}
	_, statErr := os.Lstat(path)
	return errors.Is(statErr, os.ErrNotExist)
}

// configReadError returns the error for a config file at path that is there
// but could not be read because of err. For a symbolic link with a missing
// target, err says that the file does not exist; it is then not wrapped,
// because a caller must not take the refusal for a missing config.
func configReadError(path string, err error) error {
	if isConfigNotFoundError(err) {
		return fmt.Errorf("%w: %s exists but cannot be read: %v",
			ErrConfigLoadFailed, path, err)
	}
	return errors.Join(ErrConfigLoadFailed, err)
}
