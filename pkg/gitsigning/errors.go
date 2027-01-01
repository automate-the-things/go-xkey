package gitsigning

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrNotInRepository is returned for the scope of a repository when the
	// working directory is in none.
	ErrNotInRepository = errors.New("git-signing: not in a git repository; use --global to change your own git configuration")

	// ErrNotEnabled is returned by Disable for a scope that xkey did not set.
	ErrNotEnabled = errors.New("git-signing: not enabled by xkey in this scope")

	// ErrNoPrincipal is returned when no principal is given and git has no
	// user.email to take it from.
	ErrNoPrincipal = errors.New("git-signing: no principal: set user.email in git or name one with --principal")

	// ErrInvalidPrincipal is returned for a principal that cannot stand in a
	// file of allowed signers.
	ErrInvalidPrincipal = errors.New("git-signing: a principal must not be empty, start with # or hold a space, a quote or a control character")

	// ErrInvalidPublicKey is returned for a key that is not an OpenSSH public
	// key.
	ErrInvalidPublicKey = errors.New("git-signing: not an OpenSSH public key")

	// ErrNoKeyArgument is returned for a call to sign that names no key file.
	ErrNoKeyArgument = errors.New("git-signing: the call to sign names no key (-f)")

	// ErrNoTerminal is returned when a password or a PIN is needed and there is
	// no terminal to ask for it.
	ErrNoTerminal = errors.New("git-signing: a password or PIN is needed and there is no terminal to ask for it")

	// ErrInterrupted is returned for a signature that was interrupted.
	ErrInterrupted = errors.New("git-signing: interrupted, nothing was signed")

	// ErrKeyReplaced is returned when the store holds another key under the
	// name that signing was enabled with.
	ErrKeyReplaced = errors.New("git-signing: the store now holds another key under this name; run `xkey git-signing enable` again")

	// ErrStateVersion is returned for a state file of another version of xkey.
	ErrStateVersion = errors.New("git-signing: unknown version of the state file")
)

// ToolMissingError reports a program of the system that is not installed.
type ToolMissingError struct {
	Tool string
	Err  error
}

func (e *ToolMissingError) Error() string {
	return fmt.Sprintf("git-signing: %s is not installed or not in PATH: %v", e.Tool, e.Err)
}

func (e *ToolMissingError) Unwrap() error { return e.Err }

// ToolError reports a program of the system that failed.
type ToolError struct {
	Tool   string
	Args   []string
	Output string // what it wrote to standard error, when that was read
	Err    error
}

func (e *ToolError) Error() string {
	msg := fmt.Sprintf("git-signing: %s %s: %v", e.Tool, strings.Join(e.Args, " "), e.Err)
	if e.Output != "" {
		msg += ": " + e.Output
	}
	return msg
}

func (e *ToolError) Unwrap() error { return e.Err }

// UnknownKeyError reports a signing key that xkey did not set.
type UnknownKeyError struct {
	File string // the key file that git named
	Err  error  // why the file could not be read, if that is the cause
}

func (e *UnknownKeyError) Error() string {
	msg := fmt.Sprintf("git-signing: %s is not a key that signing was enabled with; run `xkey git-signing enable --key NAME`", e.File)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *UnknownKeyError) Unwrap() error { return e.Err }

// KeyOpenError reports a key that the store did not give for a signature.
type KeyOpenError struct {
	Key KeyRef
	Err error
}

func (e *KeyOpenError) Error() string {
	return fmt.Sprintf("git-signing: not signed: cannot open the key %s: %v", e.Key, e.Err)
}

func (e *KeyOpenError) Unwrap() error { return e.Err }

// FileError reports a file of xkey's own that could not be read or written.
type FileError struct {
	Op   string
	Path string
	Err  error
}

func (e *FileError) Error() string {
	return fmt.Sprintf("git-signing: %s %s: %v", e.Op, e.Path, e.Err)
}

func (e *FileError) Unwrap() error { return e.Err }
