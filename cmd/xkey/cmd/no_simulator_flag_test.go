// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package cmd

import (
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestNoCommandHasASimulatorFlag proves no xkey command, hidden ones
// included, has a flag that selects the in-memory TPM simulator: the
// simulator is for tests only, which reach it through useTPMSimulator.
func TestNoCommandHasASimulatorFlag(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		seen := map[string]bool{}
		check := func(f *pflag.Flag) {
			if seen[f.Name] {
				return
			}
			seen[f.Name] = true
			if strings.Contains(strings.ToLower(f.Name), "simulator") {
				t.Errorf("%q has the flag --%s: no xkey flag may select the TPM simulator", c.CommandPath(), f.Name)
			}
		}
		// Flags, not LocalFlags: LocalFlags merges the parents' persistent
		// flags into the command, which changes it for later tests.
		c.Flags().VisitAll(check)
		c.PersistentFlags().VisitAll(check)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(RootCmd)
}

// TestOldSimulatorFlagsAreRefused proves an old command line that still
// names a simulator flag fails as an unknown flag, not silently.
func TestOldSimulatorFlagsAreRefused(t *testing.T) {
	t.Cleanup(func() {
		RootCmd.SetArgs(nil)
		RootCmd.SetOut(nil)
		RootCmd.SetErr(nil)
	})
	for _, args := range [][]string{
		{"tpm", "status", "--simulator"},
		{"barrier", "status", "--tpm-simulator"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			RootCmd.SetOut(io.Discard)
			RootCmd.SetErr(io.Discard)
			RootCmd.SetArgs(args)
			err := RootCmd.Execute()
			if err == nil || !strings.Contains(err.Error(), "unknown flag") {
				t.Fatalf("xkey %s: error = %v, want an unknown flag error", strings.Join(args, " "), err)
			}
		})
	}
}
