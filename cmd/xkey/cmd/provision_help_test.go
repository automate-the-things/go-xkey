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
	// end of the line, a quote or a shell operator.
	helpInvocationPattern = regexp.MustCompile(`\bxkey [^\n"'|;&]*`)
)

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
			path = append(path, word)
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
	assert.Contains(t, refs, helpFlagRef{cmd: provisionCmd, flag: "--barrier-password-stdin"})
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
