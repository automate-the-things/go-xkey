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

package pairing

import (
	"github.com/automate-the-things/go-xkey/pkg/backup"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// secretText returns the credential's secret as a string for assertions, or ""
// when none is set. It panics on a protected-memory failure.
func secretText(cred *oath.Credential) string {
	b, err := cred.Secret()
	if err != nil {
		panic(err)
	}
	defer secure.Wipe(b)
	return string(b)
}

// passwordText returns the entry's password as a string for assertions, or ""
// when none is set. It panics on a protected-memory failure.
func passwordText(info *backup.PasswordInfo) string {
	b, err := info.Password()
	if err != nil {
		panic(err)
	}
	defer secure.Wipe(b)
	return string(b)
}

// mustSecretText holds text in protected memory for a wire record under test.
// It panics on a protected-memory failure, which in a test is a legitimate
// abort.
func mustSecretText(text string) xkms.SecretText {
	s, err := xkms.NewSecretText([]byte(text))
	if err != nil {
		panic(err)
	}
	return s
}

// mustCloneOATH returns an independent copy of info, as an accessor must hand
// out: the sync service destroys the records it is given. It panics on a
// protected-memory failure.
func mustCloneOATH(info *backup.OATHCredentialInfo) *backup.OATHCredentialInfo {
	clone, err := info.Clone()
	if err != nil {
		panic(err)
	}
	return clone
}

// mustClonePassword is mustCloneOATH for a password record.
func mustClonePassword(info *backup.PasswordInfo) *backup.PasswordInfo {
	clone, err := info.Clone()
	if err != nil {
		panic(err)
	}
	return clone
}
