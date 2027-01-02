// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package oathcause

import (
	"errors"
	"fmt"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/oath"
)

func TestOf(t *testing.T) {
	quoting := func(err error) error { return fmt.Errorf("test: account alice: %w", err) }
	for _, cause := range known {
		if got := Of(quoting(cause)); got != cause { //nolint:errorlint // the fixed error itself, not one that wraps it
			t.Errorf("Of(wrapped %v) = %v", cause, got)
		}
	}
	if got := Of(quoting(oath.ErrDuplicateCredential)); got != oath.ErrCredentialExists { //nolint:errorlint // as above
		t.Errorf("Of(duplicate) = %v, want %v", got, oath.ErrCredentialExists)
	}
	if got := Of(errors.New("test: account alice")); got != nil {
		t.Errorf("Of(unknown) = %v, want nil", got)
	}
}
