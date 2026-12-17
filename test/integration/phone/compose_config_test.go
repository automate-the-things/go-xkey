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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// composeFile is the subset of docker-compose.yml this test reads.
type composeFile struct {
	Services map[string]struct {
		Command string `yaml:"command"`
	} `yaml:"services"`
}

// SPEC row phone-tcp-opt-in: the Android E2E stack's relay opts in to TCP
// and binds an address the runner's container can reach. It seeds no
// paired device: the stack is main's, plus the opt-in and the address.
func TestDockerCompose_RelayOptsInOnAReachableAddress(t *testing.T) {
	raw, err := os.ReadFile("docker-compose.yml")
	require.NoError(t, err)
	var compose composeFile
	require.NoError(t, yaml.Unmarshal(raw, &compose))

	relay, ok := compose.Services["xkey-desktop"]
	require.True(t, ok, "the relay service")
	assert.Contains(t, relay.Command, "device relay")
	assert.Contains(t, relay.Command, "--enable-tcp", "without the opt-in the relay refuses and exits")
	assert.Contains(t, relay.Command, "--listen 0.0.0.0:8444",
		"the default 127.0.0.1:8444 is loopback only; the container address is explicit")
	assert.NotContains(t, relay.Command, "devices.yaml", "no fake paired device")
}
