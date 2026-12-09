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
	"errors"
	"fmt"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// ekAttributesTPM is a TPM whose EKAttributes fails with err.
type ekAttributesTPM struct {
	xkms.TrustedPlatformModule
	err error
}

func (t ekAttributesTPM) EKAttributes() (*xkms.KeyAttributes, error) {
	return nil, t.err
}

// TestLoadACMEEKAttributes: an unprovisioned TPM or one without an EK
// still serves the ACME client, but any other failure to read the EK
// attributes is returned, not dropped.
func TestLoadACMEEKAttributes(t *testing.T) {
	for _, err := range []error{nil, xkms.ErrTPMNotInitialized, xkms.ErrTPMEKNotInitialized,
		fmt.Errorf("load: %w", xkms.ErrTPMEKNotInitialized)} {
		if got := loadACMEEKAttributes(ekAttributesTPM{err: err}); got != nil {
			t.Fatalf("EKAttributes error %v: got %v, want nil", err, got)
		}
	}
	broken := errors.New("tpm: read public area: transport closed")
	if got := loadACMEEKAttributes(ekAttributesTPM{err: broken}); !errors.Is(got, broken) {
		t.Fatalf("got %v, want the EKAttributes failure", got)
	}
}
