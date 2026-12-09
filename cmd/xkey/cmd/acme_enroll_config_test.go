package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// TestACMEEnrollTPMConfig_UsesSelectedConfigProvisioning proves enrollment
// reads the device's TPM settings from the config file the root command
// selected (--config), not the XDG default, and keeps its nondefault key
// handles instead of the CLI's RSA defaults.
func TestACMEEnrollTPMConfig_UsesSelectedConfigProvisioning(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	path := filepath.Join(t.TempDir(), "portable.yaml")
	yaml := "tpm:\n" +
		"  iak:\n" +
		"    handle: 2164326466\n" + // 0x81010042
		"  idevid:\n" +
		"    handle: 2164392002\n" + // 0x81020042
		"    model: portable-model\n" +
		"    serial: \"77\"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := cfgFile
	cfgFile = path
	t.Cleanup(func() { cfgFile = saved })

	config, err := acmeEnrollTPMConfig("", true)
	if err != nil {
		t.Fatalf("acmeEnrollTPMConfig: %v", err)
	}
	if config.IDevID == nil || config.IDevID.Model != "portable-model" || config.IDevID.Serial != "77" {
		t.Fatalf("IDevID identity = %+v, want the --config file's model and serial", config.IDevID)
	}
	if config.IAK == nil || config.IAK.Handle != 0x81010042 {
		t.Fatalf("IAK = %+v, want the configured handle 0x81010042", config.IAK)
	}
	if config.IDevID.Handle != 0x81020042 {
		t.Fatalf("IDevID handle = %#x, want the configured 0x81020042", config.IDevID.Handle)
	}
	if !config.UseSimulator {
		t.Fatal("the CLI's --tpm-simulator choice was not applied")
	}
}
