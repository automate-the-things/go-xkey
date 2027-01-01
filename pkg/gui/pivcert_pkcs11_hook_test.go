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

//go:build pkcs11 && !nogui

package gui

import (
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// TestApp_PKCS11ConnectHook_BindsCertificatesToTheConnection connects a token
// again and again: a certificate store goes only with the keys that the same
// connection opened. The PKCS#11 context is never called.
func TestApp_PKCS11ConnectHook_BindsCertificatesToTheConnection(t *testing.T) {
	withCertificates := &xkmssdk.PKCS11Connection{ModuleID: hookModuleID, SlotID: hookSlotID, P11Ctx: &pkcs11.Ctx{}, SessionHandle: 1}
	manager := &hookManager{conn: withCertificates}
	app := newHookApp(t, manager)
	software, err := xkmssdk.GetBackend("software")
	require.NoError(t, err)
	provider := &loginKeyProvider{KeyProvider: software.KeyProvider()}
	usePKCS11Factory(t, provider, nil)
	connect := func(soPIN string) xkmssdk.ServiceBackend {
		t.Helper()
		require.NoError(t, app.pkcs11Service.Connect(hookModuleID, hookSlotID, "123456", soPIN))
		keys, err := xkmssdk.GetBackend("pkcs11")
		if err != nil {
			return nil
		}
		return keys
	}

	first := connect("")
	require.NotNil(t, first)
	firstStore := app.tokenCerts.of(first)
	require.NotNil(t, firstStore)

	second := connect("")
	require.NotNil(t, second)
	require.NotSame(t, first, second)
	assert.Nil(t, app.tokenCerts.of(first))
	assert.NotNil(t, app.tokenCerts.of(second))
	assert.NotSame(t, firstStore, app.tokenCerts.of(second))

	// The keys open and the certificate store does not.
	manager.conn = &xkmssdk.PKCS11Connection{ModuleID: hookModuleID, SlotID: hookSlotID}
	third := connect("")
	require.NotNil(t, third)
	assert.Nil(t, app.tokenCerts.of(second))
	assert.Nil(t, app.tokenCerts.of(third))

	// The certificate store opens and the keys do not.
	manager.conn = withCertificates
	provider.loginErr = errLoginRefused
	assert.Nil(t, connect(""))
	assert.Nil(t, app.tokenCerts.of(third))
	assert.Nil(t, app.tokenCerts.of(nil))
}
