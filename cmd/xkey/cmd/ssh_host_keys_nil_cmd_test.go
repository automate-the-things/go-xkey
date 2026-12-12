// ssh_host_keys_nil_cmd_test.go — sshClientWithHostKeys is called with a nil
// command (tests, helpers with no cobra context); with a configured server it
// must build the remote client over a background context, not dereference
// the nil command.

package cmd

import (
	"testing"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
)

func TestSSHClientWithHostKeys_NilCommandWithConfiguredServer(t *testing.T) {
	withCLIHome(t)
	t.Setenv("XKMSD_URL", "http://127.0.0.1:1")
	t.Setenv("XKMSD_TOKEN", "test-token")
	loadedConfig = xkeyconfig.DefaultConfig()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("sshClientWithHostKeys(nil) panicked with a configured server: %v", r)
		}
	}()
	client, hostKeys, closer, err := sshClientWithHostKeys(nil)
	if err != nil {
		t.Fatalf("sshClientWithHostKeys(nil): %v", err)
	}
	defer closer.all()
	if client == nil || hostKeys == nil {
		t.Fatalf("client = %v, host keys = %v; want both", client, hostKeys)
	}
}
