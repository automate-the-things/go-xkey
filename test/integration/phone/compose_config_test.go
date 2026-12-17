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

//go:build integration

package phone

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// composeFile is the subset of docker-compose.yml this test reads.
type composeFile struct {
	Services map[string]struct {
		Command     string            `yaml:"command"`
		Environment map[string]string `yaml:"environment"`
		Healthcheck *struct {
			Test []string `yaml:"test"`
		} `yaml:"healthcheck"`
		DependsOn map[string]struct {
			Condition string `yaml:"condition"`
		} `yaml:"depends_on"`
	} `yaml:"services"`
}

// SPEC row phone-tcp-opt-in: the Android E2E stack's relay opts in to TCP,
// and the runner waits until the relay is actually listening -- a relay
// that refused (or is still building) never counts as started.
func TestDockerCompose_RelayOptsInAndRunnerWaitsForIt(t *testing.T) {
	raw, err := os.ReadFile("docker-compose.yml")
	require.NoError(t, err)
	var compose composeFile
	require.NoError(t, yaml.Unmarshal(raw, &compose))

	relay, ok := compose.Services["xkey-desktop"]
	require.True(t, ok, "the relay service")
	assert.Contains(t, relay.Command, "device relay")
	assert.Contains(t, relay.Command, "--enable-tcp", "without the opt-in the relay refuses and exits")

	require.NotNil(t, relay.Healthcheck, "the relay needs a healthcheck the runner can wait on")
	assert.Contains(t, strings.Join(relay.Healthcheck.Test, " "), "8444", "the healthcheck probes the relay port")

	// Round 2 finding: the relay refuses with no paired device, so the
	// command seeds one in its XKEY_HOME before it starts the relay, and
	// binds an address the runner's container can reach.
	home := relay.Environment["XKEY_HOME"]
	require.NotEmpty(t, home, "the relay runs in an isolated xkey home")
	seed := strings.Index(relay.Command, "> $$XKEY_HOME/devices.yaml")
	start := strings.Index(relay.Command, "device relay")
	require.GreaterOrEqual(t, seed, 0, "the command writes a paired-device record")
	assert.Less(t, seed, start, "the record exists before the relay starts")
	for _, field := range []string{"noise_public_key:", "local_noise_private_key:"} {
		assert.Contains(t, relay.Command, field)
	}
	assert.Contains(t, relay.Command, "--listen 0.0.0.0:8444", "a bare :8444 binds loopback only")

	runner, ok := compose.Services["test-runner"]
	require.True(t, ok, "the runner service")
	dep, ok := runner.DependsOn["xkey-desktop"]
	require.True(t, ok)
	assert.Equal(t, "service_healthy", dep.Condition)
}
