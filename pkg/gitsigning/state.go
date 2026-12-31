package gitsigning

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"gopkg.in/yaml.v3"
)

const (
	// StateFile is the file in the xkey home that keeps what stood in the git
	// configuration before xkey changed it.
	StateFile = "git-signing.yaml"

	stateVersion = 1
)

// Scope is the git configuration that xkey changes.
type Scope string

const (
	ScopeLocal  Scope = "local"  // the repository of the working directory
	ScopeGlobal Scope = "global" // the configuration of the user
)

// KeyRef names an SSH key and the store that holds it.
type KeyRef struct {
	Scope   string `yaml:"scope"`
	Owner   string `yaml:"owner"`
	Name    string `yaml:"name"`
	Backend string `yaml:"backend,omitempty"`

	// Server is the xkmsd server that holds the key; empty for the store of
	// this machine. TLSCAFile verifies it.
	Server    string `yaml:"server,omitempty"`
	TLSCAFile string `yaml:"tls_ca_file,omitempty"`
}

func (k KeyRef) String() string {
	name := k.Scope + "/" + k.Owner + "/" + k.Name
	if k.Server != "" {
		name += " on " + k.Server
	}
	return name
}

// Value is one name of the git configuration that xkey set.
type Value struct {
	Name string `yaml:"name"`
	Set  string `yaml:"set"`

	// Before is what stood there in the same scope; empty when nothing did.
	Before []string `yaml:"before,omitempty"`
}

// Entry is what xkey set in one scope.
type Entry struct {
	Scope      Scope   `yaml:"scope"`
	Repository string  `yaml:"repository,omitempty"` // the git directory of a local scope
	Key        KeyRef  `yaml:"key"`
	PublicKey  string  `yaml:"public_key"`
	Principal  string  `yaml:"principal"`
	Values     []Value `yaml:"values"`

	// AllowedSignersSum is the SHA-256 of the allowed signers as xkey wrote
	// them, so that Disable deletes no line that somebody added.
	AllowedSignersSum string `yaml:"allowed_signers_sum"`
}

func (e *Entry) value(name string) *Value {
	for i := range e.Values {
		if e.Values[i].Name == name {
			return &e.Values[i]
		}
	}
	return nil
}

func (e *Entry) clone() *Entry {
	c := *e
	c.Values = slices.Clone(e.Values)
	return &c
}

type state struct {
	Version int      `yaml:"version"`
	Entries []*Entry `yaml:"entries"`
}

func loadState(home string) (*state, error) {
	path := filepath.Join(home, StateFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &state{Version: stateVersion}, nil
	}
	if err != nil {
		return nil, &FileError{Op: "read", Path: path, Err: err}
	}
	var st state
	if err := yaml.Unmarshal(data, &st); err != nil {
		return nil, &FileError{Op: "read", Path: path, Err: err}
	}
	if st.Version != stateVersion {
		return nil, &FileError{Op: "read", Path: path, Err: ErrStateVersion}
	}
	if slices.Contains(st.Entries, nil) {
		return nil, &FileError{Op: "read", Path: path, Err: ErrStateVersion}
	}
	return &st, nil
}

// save writes the state, or removes its file when no scope is left.
func (s *state) save(home string) error {
	path := filepath.Join(home, StateFile)
	if len(s.Entries) == 0 {
		return removeFile(path)
	}
	data, err := yaml.Marshal(s)
	if err != nil {
		return &FileError{Op: "write", Path: path, Err: err}
	}
	return writeFile(path, data)
}

func (s *state) entry(scope Scope, repository string) *Entry {
	for _, e := range s.Entries {
		if e.Scope == scope && e.Repository == repository {
			return e
		}
	}
	return nil
}

// with returns the state with e in the place of the entry of the same scope.
func (s *state) with(e *Entry) *state {
	next := s.without(e)
	next.Entries = append(next.Entries, e)
	return next
}

func (s *state) without(e *Entry) *state {
	next := &state{Version: s.Version}
	for _, old := range s.Entries {
		if old.Scope != e.Scope || old.Repository != e.Repository {
			next.Entries = append(next.Entries, old)
		}
	}
	return next
}

// writeFile replaces path in one step, so that a reader sees the old content
// or the new.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return &FileError{Op: "write", Path: path, Err: err}
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	err = errors.Join(err, tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return &FileError{Op: "write", Path: path, Err: errors.Join(err, os.Remove(tmp.Name()))}
	}
	return nil
}

func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return &FileError{Op: "remove", Path: path, Err: err}
	}
	return nil
}
