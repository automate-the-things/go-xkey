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

package config

import (
	"fmt"
	"strconv"

	"github.com/spf13/viper"

	"github.com/automate-the-things/go-xkey/internal/tcpoptin"
)

// checkTCPTransportEnabledType refuses a phone.tcp_transport_enabled that is
// not a boolean. It runs on the raw value, before the weakly typed decoder
// turns a nonzero number into true: by the time Config.Validate runs the
// original type is gone, so `tcp_transport_enabled: 8444` would enable the
// TCP transport. A string is accepted only when it parses as a boolean,
// which is how XKEY_PHONE_TCP_TRANSPORT_ENABLED arrives.
func checkTCPTransportEnabledType(v *viper.Viper) error {
	switch raw := v.Get(tcpoptin.ConfigKey).(type) {
	case nil, bool:
		return nil
	case string:
		if _, err := strconv.ParseBool(raw); err == nil {
			return nil
		}
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": %s must be true or false, not %q", tcpoptin.ConfigKey, raw)}
	default:
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": %s must be true or false, not the %T %v", tcpoptin.ConfigKey, raw, raw)}
	}
}
