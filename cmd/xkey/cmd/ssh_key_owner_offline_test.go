package cmd

import "testing"

// A profile created while no server is configured keeps an omitted owner
// omitted, so a later connect or console against a server lets the server
// resolve the authenticated caller instead of sending "local".
func TestRunSSHProfileAdd_OfflineProfileOmitsOwnerOnServerConnect(t *testing.T) {
	withCLIHome(t)
	isolateXKMSdEndpoint(t)

	add := sshProfileAddTestCmd()
	for k, v := range map[string]string{"name": "p", "host": "h.example.com", "key": "laptop"} {
		if err := add.Flags().Set(k, v); err != nil {
			t.Fatalf("set %s: %v", k, err)
		}
	}
	if err := runSSHProfileAdd(add, nil); err != nil {
		t.Fatalf("runSSHProfileAdd: %v", err)
	}
	p, ok, err := lookupSSHProfile(nil, "p")
	if err != nil || !ok {
		t.Fatal("profile not saved")
	}
	if p.KeyOwner != "" {
		t.Fatalf("stored KeyOwner = %q, want it omitted", p.KeyOwner)
	}

	withSSHServer(t)
	r, err := resolveSSHConnect(newSSHConnectCmd(t), []string{"p"})
	if err != nil {
		t.Fatalf("resolveSSHConnect: %v", err)
	}
	if r.KeyOwner != "" {
		t.Fatalf("connect KeyOwner = %q, want omitted", r.KeyOwner)
	}
	if c := mustResolveSSHConsole(t, sshConsoleTestCmd(), "p"); c.keyOwner != "" {
		t.Fatalf("console keyOwner = %q, want omitted", c.keyOwner)
	}
}
