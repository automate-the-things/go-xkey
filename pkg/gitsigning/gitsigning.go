// Package gitsigning sets git to sign commits and tags with an SSH key that
// xkey holds, and answers git when it asks for a signature.
//
// git runs the program that gpg.ssh.program names with the arguments of
// ssh-keygen. Enable names a link to xkey there. Under that name xkey answers
// one call (Sign, or Passthrough for a call that needs no key) and ends, so no
// agent keeps running.
package gitsigning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	gossh "golang.org/x/crypto/ssh"
)

// The names of the git configuration that xkey sets.
const (
	nameFormat         = "gpg.format"
	nameProgram        = "gpg.ssh.program"
	nameAllowedSigners = "gpg.ssh.allowedSignersFile"
	nameSigningKey     = "user.signingkey"
	nameSignCommits    = "commit.gpgsign"
	nameSignTags       = "tag.gpgsign"
)

// filesDir is the directory in the xkey home for the files that git reads.
const filesDir = "git-signing"

// Options selects the scope of a call.
type Options struct {
	Home string // the xkey home
	Dir  string // the working directory; empty for that of the process

	// Scope is empty for the default: the repository of Dir.
	Scope Scope
}

// EnableOptions is what Enable sets.
type EnableOptions struct {
	Options

	Program   string // the xkey program that the link names
	Key       KeyRef
	PublicKey string // an authorized_keys line

	Principal  string // empty for the user.email of git
	NoAutoSign bool   // leave commit.gpgsign and tag.gpgsign alone
	DryRun     bool
}

// Change is one name of the git configuration before and after a call.
type Change struct {
	Name   string
	Before []string
	After  []string
}

// Result is what Enable did, or would do in a dry run.
type Result struct {
	Scope      Scope
	Repository string
	Principal  string
	Changes    []Change
}

// Enable sets git in one scope to sign with a key of xkey. What stood there is
// in the state file before the first change; a failure puts everything back.
func Enable(ctx context.Context, opts EnableOptions) (*Result, error) {
	git, err := newGit(ctx, opts.Options)
	if err != nil {
		return nil, err
	}
	if _, err := lookTool("ssh-keygen"); err != nil {
		return nil, err
	}
	publicKey, err := formatPublicKey(opts.PublicKey)
	if err != nil {
		return nil, err
	}
	principal := opts.Principal
	if principal == "" {
		if principal, err = git.effective(ctx, "user.email"); err != nil {
			return nil, err
		}
		if principal == "" {
			return nil, ErrNoPrincipal
		}
	}
	if err := checkPrincipal(principal); err != nil {
		return nil, err
	}
	st, err := loadState(opts.Home)
	if err != nil {
		return nil, err
	}
	current, err := git.values(ctx)
	if err != nil {
		return nil, err
	}

	files := newScopeFiles(opts.Home, git)
	old := st.entry(git.scope, git.repository)
	entry := &Entry{Scope: git.scope, Repository: git.repository}
	if old != nil {
		entry = old.clone()
	}
	entry.Key, entry.PublicKey, entry.Principal = opts.Key, publicKey, principal

	plan := []Value{
		{Name: nameFormat, Set: "ssh"},
		{Name: nameProgram, Set: files.program},
		{Name: nameAllowedSigners, Set: files.allowedSigners},
		{Name: nameSigningKey, Set: files.publicKey},
	}
	if !opts.NoAutoSign {
		// Last: git signs only after it knows with what.
		plan = append(plan, Value{Name: nameSignCommits, Set: "true"}, Value{Name: nameSignTags, Set: "true"})
	}
	result := &Result{Scope: git.scope, Repository: git.repository, Principal: principal}
	for _, v := range plan {
		now := current[strings.ToLower(v.Name)]
		result.Changes = append(result.Changes, Change{Name: v.Name, Before: now, After: []string{v.Set}})
		known := entry.value(v.Name)
		switch {
		case known == nil:
			v.Before = now
			entry.Values = append(entry.Values, v)
		case !slices.Equal(now, []string{known.Set}):
			// The user changed it since: that is what stands now.
			known.Before, known.Set = now, v.Set
		default:
			known.Set = v.Set
		}
	}

	signers, err := readAllowedSigners(ctx, git, files)
	if err != nil {
		return nil, err
	}
	allowed := signers.with(principal + ` namespaces="git" ` + publicKey)
	entry.AllowedSignersSum = sum(allowed)
	if signers.own != nil && (old == nil || sum(signers.own) != old.AllowedSignersSum) {
		entry.AllowedSignersSum = "" // it holds lines of the user: Disable keeps it
	}
	if opts.DryRun {
		return result, nil
	}

	if err := os.MkdirAll(files.dir, 0o700); err != nil {
		return nil, &FileError{Op: "create", Path: files.dir, Err: err}
	}
	if err := st.with(entry).save(opts.Home); err != nil {
		return nil, err
	}
	err = errors.Join(
		linkProgram(opts.Program, files.program),
		writeFile(files.publicKey, []byte(publicKey+"\n")),
		writeFile(files.allowedSigners, allowed),
	)
	var done []Change
	for _, c := range result.Changes {
		if err != nil {
			break
		}
		done = append(done, c)
		err = git.set(ctx, c.Name, c.After)
	}
	if err != nil {
		// The caller may have been interrupted: put back all the same.
		return nil, errors.Join(err, undo(context.WithoutCancel(ctx), git, st, old, files, signers.own, done))
	}
	return result, nil
}

// undo puts back the configuration, the files and the state that stood before
// a call to Enable that failed.
func undo(ctx context.Context, git *git, st *state, old *Entry, files scopeFiles, signers []byte, done []Change) error {
	var errs []error
	for _, c := range slices.Backward(done) {
		errs = append(errs, git.set(ctx, c.Name, c.Before))
	}
	if err := errors.Join(errs...); err != nil {
		return err // the state file stays, so that Disable can restore
	}
	errs = append(errs, st.save(git.home))
	if signers != nil {
		errs = append(errs, writeFile(files.allowedSigners, signers))
	}
	if old != nil {
		errs = append(errs, writeFile(files.publicKey, []byte(old.PublicKey+"\n")))
	} else {
		errs = append(errs, files.remove(len(st.Entries) == 0, signers == nil))
	}
	return errors.Join(errs...)
}

// Kept is something that Disable left as it is, because the user changed it
// after xkey set it.
type Kept struct {
	Name    string
	Set     string   // what xkey had set
	Current []string // what stands there now
}

// DisableResult is what Disable did.
type DisableResult struct {
	Scope      Scope
	Repository string
	Restored   []Change
	Kept       []Kept

	// KeptFile is the file of allowed signers, when it holds lines that xkey
	// did not write.
	KeptFile string
}

// Disable puts back each value that still is what xkey set.
func Disable(ctx context.Context, opts Options) (*DisableResult, error) {
	git, err := newGit(ctx, opts)
	if err != nil {
		return nil, err
	}
	st, err := loadState(opts.Home)
	if err != nil {
		return nil, err
	}
	entry := st.entry(git.scope, git.repository)
	if entry == nil {
		return nil, ErrNotEnabled
	}
	current, err := git.values(ctx)
	if err != nil {
		return nil, err
	}

	result := &DisableResult{Scope: git.scope, Repository: git.repository}
	for _, v := range slices.Backward(entry.Values) {
		now := current[strings.ToLower(v.Name)]
		switch {
		case slices.Equal(now, []string{v.Set}):
			if err := git.set(ctx, v.Name, v.Before); err != nil {
				return nil, err
			}
			result.Restored = append(result.Restored, Change{Name: v.Name, Before: now, After: v.Before})
		case !slices.Equal(now, v.Before):
			result.Kept = append(result.Kept, Kept{Name: v.Name, Set: v.Set, Current: now})
		}
	}

	files := newScopeFiles(opts.Home, git)
	ownSigners := true
	if data, err := os.ReadFile(files.allowedSigners); err == nil && sum(data) != entry.AllowedSignersSum {
		ownSigners, result.KeptFile = false, files.allowedSigners
	}
	next := st.without(entry)
	return result, errors.Join(files.remove(len(next.Entries) == 0, ownSigners), next.save(opts.Home))
}

// ValueStatus is one value that xkey set and what stands there now.
type ValueStatus struct {
	Name    string
	Set     string
	Current []string
}

// Changed reports whether the value is no longer what xkey set.
func (v ValueStatus) Changed() bool { return !slices.Equal(v.Current, []string{v.Set}) }

// ScopeStatus is the state of one scope that xkey set.
type ScopeStatus struct {
	Scope      Scope
	Repository string
	Key        KeyRef
	PublicKey  string
	Principal  string
	Values     []ValueStatus

	// ProgramErr says why git cannot run the link to xkey; nil when it can.
	ProgramErr error
}

// Status returns the scopes that xkey set: that of the repository of the
// working directory, if there is one, and that of the user. A scope in opts
// limits it to that one.
func Status(ctx context.Context, opts Options) ([]ScopeStatus, error) {
	st, err := loadState(opts.Home)
	if err != nil {
		return nil, err
	}
	scopes := []Scope{opts.Scope}
	if opts.Scope == "" {
		scopes = []Scope{ScopeLocal, ScopeGlobal}
	}
	var found []ScopeStatus
	for _, scope := range scopes {
		opts := Options{Home: opts.Home, Dir: opts.Dir, Scope: scope}
		git, err := newGit(ctx, opts)
		if errors.Is(err, ErrNotInRepository) && len(scopes) > 1 {
			continue
		}
		if err != nil {
			return nil, err
		}
		entry := st.entry(git.scope, git.repository)
		if entry == nil {
			continue
		}
		current, err := git.values(ctx)
		if err != nil {
			return nil, err
		}
		s := ScopeStatus{Scope: entry.Scope, Repository: entry.Repository, Key: entry.Key, PublicKey: entry.PublicKey, Principal: entry.Principal}
		for _, v := range entry.Values {
			s.Values = append(s.Values, ValueStatus{Name: v.Name, Set: v.Set, Current: current[strings.ToLower(v.Name)]})
		}
		_, s.ProgramErr = exec.LookPath(newScopeFiles(opts.Home, git).program)
		found = append(found, s)
	}
	return found, nil
}

// SamePublicKey reports whether two authorized_keys lines hold the same key.
func SamePublicKey(a, b string) bool {
	x, errX := formatPublicKey(a)
	y, errY := formatPublicKey(b)
	return errX == nil && errY == nil && x == y
}

// formatPublicKey returns the type and the key of an authorized_keys line,
// without its options and its comment.
func formatPublicKey(line string) (string, error) {
	key, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", errors.Join(ErrInvalidPublicKey, err)
	}
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key))), nil
}

// checkPrincipal refuses what would end the first field of a line of the file
// of allowed signers.
func checkPrincipal(principal string) error {
	bad := func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '"' || r == '\'' }
	if principal == "" || strings.HasPrefix(principal, "#") || strings.ContainsFunc(principal, bad) {
		return ErrInvalidPrincipal
	}
	return nil
}

// signersFiles are the files of allowed signers that stand before Enable.
type signersFiles struct {
	own  []byte // xkey's own of this scope; nil when there is none
	user []byte // the one that git reads now
}

func readAllowedSigners(ctx context.Context, git *git, files scopeFiles) (signersFiles, error) {
	var signers signersFiles
	path, err := git.effectivePath(ctx, nameAllowedSigners)
	if err != nil {
		return signers, err
	}
	if signers.own, err = readOptional(files.allowedSigners); err != nil {
		return signers, err
	}
	if path != "" && path != files.allowedSigners {
		signers.user, err = readOptional(path)
	}
	return signers, err
}

// with returns every line of both files, and line.
func (s signersFiles) with(line string) []byte {
	var lines []string
	for _, data := range [][]byte{s.own, s.user, []byte(line)} {
		for l := range strings.Lines(string(data)) {
			l = strings.TrimRight(l, "\r\n")
			if l == "" || !slices.Contains(lines, l) {
				lines = append(lines, l)
			}
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// readOptional returns nil for a file that does not exist.
func readOptional(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, &FileError{Op: "read", Path: path, Err: err}
	}
	return data, nil
}

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// scopeFiles are the files of one scope in the xkey home.
type scopeFiles struct {
	dir            string
	program        string // shared by all scopes
	publicKey      string
	allowedSigners string
}

func newScopeFiles(home string, git *git) scopeFiles {
	id := string(git.scope)
	if git.repository != "" {
		id += "-" + sum([]byte(git.repository))[:16]
	}
	dir := filepath.Join(home, filesDir)
	return scopeFiles{
		dir:            dir,
		program:        filepath.Join(home, ProgramName),
		publicKey:      filepath.Join(dir, id+".pub"),
		allowedSigners: filepath.Join(dir, id+".allowed_signers"),
	}
}

// remove deletes the files of the scope, and the link when no scope is left.
func (f scopeFiles) remove(last, signers bool) error {
	errs := []error{removeFile(f.publicKey)}
	if signers {
		errs = append(errs, removeFile(f.allowedSigners))
	}
	if last {
		errs = append(errs, removeFile(f.program))
		if left, err := os.ReadDir(f.dir); err == nil && len(left) == 0 {
			errs = append(errs, removeFile(f.dir))
		}
	}
	return errors.Join(errs...)
}

// linkProgram makes link a link to program, in one step.
func linkProgram(program, link string) error {
	if now, err := os.Readlink(link); err == nil && now == program {
		return nil
	}
	tmp := link + ".new"
	if err := removeFile(tmp); err != nil {
		return err
	}
	if err := os.Symlink(program, tmp); err != nil {
		return &FileError{Op: "link", Path: link, Err: err}
	}
	if err := os.Rename(tmp, link); err != nil {
		return &FileError{Op: "link", Path: link, Err: errors.Join(err, os.Remove(tmp))}
	}
	return nil
}

// git runs the git program for one scope.
type git struct {
	path       string
	home       string
	dir        string
	scope      Scope
	repository string // the git directory that the worktrees share; empty for the user
}

func newGit(ctx context.Context, opts Options) (*git, error) {
	path, err := lookTool("git")
	if err != nil {
		return nil, err
	}
	g := &git{path: path, home: opts.Home, dir: opts.Dir, scope: opts.Scope}
	if g.scope == "" {
		g.scope = ScopeLocal
	}
	if g.scope == ScopeGlobal {
		return g, nil
	}
	out, _, err := g.run(ctx, "rev-parse", "--git-common-dir")
	if err != nil {
		return nil, errors.Join(ErrNotInRepository, err)
	}
	if g.repository, err = g.abs(strings.TrimSuffix(out, "\n")); err != nil {
		return nil, err
	}
	return g, nil
}

// abs returns a path that git gave relative to the working directory.
func (g *git) abs(path string) (string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(g.dir, path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", &FileError{Op: "find", Path: path, Err: err}
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	}
	return abs, nil
}

// run returns the standard output of git and its exit code.
func (g *git) run(ctx context.Context, args ...string) (string, int, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, g.path, args...)
	cmd.Dir = g.dir
	cmd.Env = toolEnv()
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", cmd.ProcessState.ExitCode(), &ToolError{Tool: "git", Args: args, Output: strings.TrimSpace(stderr.String()), Err: err}
	}
	return stdout.String(), 0, nil
}

// values returns what the configuration of the scope holds under the names
// that xkey sets, by the name in lower case.
func (g *git) values(ctx context.Context) (map[string][]string, error) {
	out, code, err := g.run(ctx, "config", "--"+string(g.scope), "--null", "--get-regexp", `^(gpg|user|commit|tag)\.`)
	if err != nil && code != 1 { // 1: nothing matches
		return nil, err
	}
	values := map[string][]string{}
	for item := range strings.SplitSeq(strings.TrimSuffix(out, "\x00"), "\x00") {
		name, value, ok := strings.Cut(item, "\n")
		if !ok {
			value = "true" // a name without a value is true for git
		}
		name = strings.ToLower(name)
		values[name] = append(values[name], value)
	}
	return values, nil
}

// set makes values all that the scope holds under name.
func (g *git) set(ctx context.Context, name string, values []string) error {
	scope := "--" + string(g.scope)
	if len(values) == 0 {
		_, code, err := g.run(ctx, "config", scope, "--unset-all", name)
		if code == 5 { // it was not set
			return nil
		}
		return err
	}
	for i, value := range values {
		how := "--add"
		if i == 0 {
			how = "--replace-all"
		}
		if _, _, err := g.run(ctx, "config", scope, how, name, value); err != nil {
			return err
		}
	}
	return nil
}

// effective returns the value that git uses for name in this scope, which may
// stand in a wider one. It is empty when there is none.
func (g *git) effective(ctx context.Context, name string, options ...string) (string, error) {
	var args []string
	if g.scope == ScopeGlobal {
		// Without a repository: the working directory may be in one.
		args = append(args, "--git-dir="+filepath.Join(g.home, filesDir, "no-repository"))
	}
	args = append(append(args, "config"), options...)
	out, code, err := g.run(ctx, append(args, "--get", name)...)
	if code == 1 {
		return "", nil
	}
	return strings.TrimSuffix(out, "\n"), err
}

func (g *git) effectivePath(ctx context.Context, name string) (string, error) {
	path, err := g.effective(ctx, name, "--type=path")
	if err != nil || path == "" || filepath.IsAbs(path) {
		return path, err
	}
	// git runs ssh-keygen at the top of the worktree.
	top := g.dir
	if g.scope == ScopeLocal {
		if out, _, err := g.run(ctx, "rev-parse", "--show-toplevel"); err == nil {
			top = strings.TrimSuffix(out, "\n")
		}
	}
	return filepath.Abs(filepath.Join(top, path))
}
