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

package audit

import (
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// go-xkms refuses every key use of a service without an audit sink, so a
// service must sign with a SharedKeyUseSink and must not sign without it.
func TestSharedKeyUseSink_LetsAServiceUseItsKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		sink    xkms.QRDBNodeAuditLogger
		wantErr error
	}{
		"with the sink":  {sink: NewSharedKeyUseSink(newSinkBackend(t), t.TempDir(), nil)},
		"without a sink": {wantErr: xkms.ErrKeyUseAuditNotConfigured},
	} {
		t.Run(name, func(t *testing.T) {
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			require.NoError(t, xkms.AutoInitialize(&xkms.AutoConfig{KeyUseAudit: tc.sink}))
			service, err := xkms.Get()
			require.NoError(t, err)
			_, err = service.GenerateKey(t.Context(), &transport.GenerateKeyRequest{
				Backend: "software", KeyID: "audited", Algorithm: "ecdsa", Curve: "P-256",
			})
			require.NoError(t, err)

			_, err = service.Sign(t.Context(), &transport.SignRequest{
				Backend: "software", KeyID: "audited", Data: []byte("data"),
			})

			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}
