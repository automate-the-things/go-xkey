package cmd

import (
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	// helpFlagPattern matches a long flag named in help text.
	helpFlagPattern = regexp.MustCompile(`--[a-z][a-z0-9-]*`)

	// helpInvocationPattern matches a call of xkey in help text, up to the
	// end of the line, a shell operator or the quote that ends the call. A
	// quote that starts an argument is part of the call, with all it holds.
	helpInvocationPattern = regexp.MustCompile(
		`\bxkey (?:"[^"\n]*"|'[^'\n]*')?(?:[ =](?:"[^"\n]*"|'[^'\n]*')|[^\n"'|;&])*`)
)

// barrierPasswordFlags are the flags that give a barrier password.
var barrierPasswordFlags = []string{"--barrier-password-stdin", "--barrier-password-file"}

// helpFlagRef is one long flag named in help text, with the command that must
// have it.
type helpFlagRef struct {
	cmd  *cobra.Command
	flag string
}

// helpFlagRefs collects every long flag that the short and long help, the
// examples and the flag descriptions of cmd name. A flag inside a call of
// another xkey command belongs to that command; any other flag belongs to cmd.
func helpFlagRefs(t *testing.T, cmd *cobra.Command) []helpFlagRef {
	t.Helper()

	texts := []string{cmd.Short, cmd.Long, cmd.Example}
	cmd.Flags().VisitAll(func(f *pflag.Flag) { texts = append(texts, f.Usage) })
	return textFlagRefs(t, cmd, texts...)
}

// textFlagRefs collects every long flag that texts name, with the command it
// belongs to: the command of the xkey call it is in, or else cmd.
func textFlagRefs(t *testing.T, cmd *cobra.Command, texts ...string) []helpFlagRef {
	t.Helper()

	text := strings.ReplaceAll(strings.Join(texts, "\n"), "\\\n", " ")

	var refs []helpFlagRef
	prose := helpInvocationPattern.ReplaceAllStringFunc(text, func(call string) string {
		flags := helpFlagPattern.FindAllString(call, -1)
		if len(flags) == 0 {
			return ""
		}
		var path []string
		for _, word := range strings.Fields(call)[1:] {
			if strings.HasPrefix(word, "-") {
				break
			}
			path = append(path, strings.Trim(word, `"'`))
		}
		target, _, err := RootCmd.Find(path)
		require.NoError(t, err, "a text of %q calls %q", cmd.CommandPath(), call)
		for _, flag := range flags {
			refs = append(refs, helpFlagRef{cmd: target, flag: flag})
		}
		return ""
	})
	for _, flag := range helpFlagPattern.FindAllString(prose, -1) {
		refs = append(refs, helpFlagRef{cmd: cmd, flag: flag})
	}
	return refs
}

// A quoted argument does not end a call, so the flag after it belongs to the
// command that is called; the quotes around a call do.
func TestTextFlagRefs_QuotedArgument(t *testing.T) {
	chrome, _, err := RootCmd.Find([]string{"extension", "install", "chrome"})
	require.NoError(t, err)
	valid := helpFlagRef{cmd: chrome, flag: "--profile-dir"}
	refused := helpFlagRef{cmd: chrome, flag: "--chrome-profile-dir"}
	assert.NotNil(t, chrome.Flag("profile-dir"))
	assert.Nil(t, chrome.Flag("chrome-profile-dir"))

	for text, want := range map[string][]helpFlagRef{
		`xkey extension install "chrome" --profile-dir "$DIR"`:               {valid},
		`xkey extension install "chrome" --chrome-profile-dir "$DIR"`:        {refused},
		`xkey extension install 'chrome' --profile-dir='a dir'`:              {valid},
		`run "xkey extension install chrome --profile-dir DIR" or "--agent"`: {valid, {cmd: provisionCmd, flag: "--agent"}},
	} {
		assert.Equal(t, want, textFlagRefs(t, provisionCmd, text), "%s", text)
	}
}

// TestProvisionHelp_NamesOnlyFlagsThatExist proves every flag named in the
// help and examples of the provision command, and of any subcommand it gets,
// is a flag of the command it is given to, so a copied example runs.
func TestProvisionHelp_NamesOnlyFlagsThatExist(t *testing.T) {
	refs := helpFlagRefs(t, provisionCmd)
	for _, sub := range provisionCmd.Commands() {
		refs = append(refs, helpFlagRefs(t, sub)...)
	}

	for _, ref := range refs {
		assert.NotNil(t, ref.cmd.Flag(strings.TrimPrefix(ref.flag, "--")),
			"the provision help names %s, which %q does not have", ref.flag, ref.cmd.CommandPath())
	}

	// The collector must see all three places a flag is named: the text, an
	// example, and a call of another command in a flag description.
	chrome, _, err := RootCmd.Find([]string{"extension", "install", "chrome"})
	require.NoError(t, err)
	for _, flag := range barrierPasswordFlags {
		assert.Contains(t, refs, helpFlagRef{cmd: provisionCmd, flag: flag})
	}
	assert.Contains(t, provisionCmd.Long, barrierPasswordSource.envVar)
	assert.Contains(t, refs, helpFlagRef{cmd: provisionCmd, flag: "--agent"})
	assert.Contains(t, refs, helpFlagRef{cmd: chrome, flag: "--profile-dir"})
}

// TestProvisionErrors_NameOnlyFlagsThatExist proves every flag that an error
// of the provision command tells the user to give is a flag it has, and that
// each error for a missing input names at least one.
func TestProvisionErrors_NameOnlyFlagsThatExist(t *testing.T) {
	for _, sentinel := range []error{
		ErrProvisionAgentNameRequired,
		ErrProvisionHomeRequired,
		ErrProvisionAlreadyInitialized,
		ErrProvisionUserPINRequired,
		ErrProvisionSOPINRequired,
		ErrProvisionBarrierPasswordRequired,
	} {
		refs := textFlagRefs(t, provisionCmd, sentinel.Error())
		assert.NotEmpty(t, refs, "%q names no flag", sentinel)
		for _, ref := range refs {
			assert.NotNil(t, ref.cmd.Flag(strings.TrimPrefix(ref.flag, "--")),
				"%q names %s, which %q does not have", sentinel, ref.flag, ref.cmd.CommandPath())
		}
	}
}
