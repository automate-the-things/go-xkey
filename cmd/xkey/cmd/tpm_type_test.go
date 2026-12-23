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
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func TestClassifyTPMType(t *testing.T) {
	tests := []struct {
		name  string
		props *xkms.PropertiesFixed
		want  string
	}{
		{
			name:  "swtpm (libtpms)",
			props: &xkms.PropertiesFixed{Manufacturer: "IBM", ManufacturerCode: "id:49424D00", VendorID: "SW   TPM"},
			want:  tpmTypeSoftware,
		},
		{
			name:  "Microsoft reference simulator",
			props: &xkms.PropertiesFixed{Manufacturer: "Microsoft", ManufacturerCode: "id:4D534654", VendorID: "xCG fTPM"},
			want:  tpmTypeSoftware,
		},
		{
			name:  "software vendor string with a hardware vendor's code",
			props: &xkms.PropertiesFixed{Manufacturer: "Infineon", ManufacturerCode: "id:49465800", VendorID: "SW   TPM"},
			want:  tpmTypeSoftware,
		},
		{
			name:  "Infineon",
			props: &xkms.PropertiesFixed{Manufacturer: "Infineon", ManufacturerCode: "id:49465800", VendorID: "SLB9670"},
			want:  tpmTypeHardware,
		},
		{
			name:  "STMicroelectronics, lower-case code",
			props: &xkms.PropertiesFixed{Manufacturer: "STMicroelectronics", ManufacturerCode: "id:53544d20", VendorID: "ST33HTPH"},
			want:  tpmTypeHardware,
		},
		{
			name:  "Nuvoton",
			props: &xkms.PropertiesFixed{Manufacturer: "Nuvoton", ManufacturerCode: "id:4E544300", VendorID: "NPCT75x"},
			want:  tpmTypeHardware,
		},
		{
			name:  "Microsoft without the reference vendor string",
			props: &xkms.PropertiesFixed{Manufacturer: "Microsoft", ManufacturerCode: "id:4D534654", VendorID: ""},
			want:  tpmTypeUnknown,
		},
		{
			name:  "IBM without the software vendor string",
			props: &xkms.PropertiesFixed{Manufacturer: "IBM", ManufacturerCode: "id:49424D00", VendorID: "vTPM"},
			want:  tpmTypeUnknown,
		},
		{
			name:  "unrecognised manufacturer",
			props: &xkms.PropertiesFixed{Manufacturer: "Unknown (0x12345678)", ManufacturerCode: "id:12345678", VendorID: "ACME"},
			want:  tpmTypeUnknown,
		},
		{
			name:  "hardware vendor's friendly name without a code",
			props: &xkms.PropertiesFixed{Manufacturer: "Infineon", VendorID: "SLB9670"},
			want:  tpmTypeUnknown,
		},
		{
			name:  "malformed code",
			props: &xkms.PropertiesFixed{ManufacturerCode: "49465800"},
			want:  tpmTypeUnknown,
		},
		{
			name:  "no properties",
			props: &xkms.PropertiesFixed{},
			want:  tpmTypeUnknown,
		},
		{
			name:  "nil properties",
			props: nil,
			want:  tpmTypeUnknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyTPMType(tt.props); got != tt.want {
				t.Errorf("classifyTPMType(%+v) = %q, want %q", tt.props, got, tt.want)
			}
		})
	}
}

func TestTPMTypeText(t *testing.T) {
	tests := []struct {
		typ  string
		want string
	}{
		{tpmTypeSoftware, "Software (as the TPM reports itself, not verified)"},
		{tpmTypeHardware, "Hardware (as the TPM reports itself, not verified)"},
		{tpmTypeUnknown, "Unknown (the TPM's reported properties do not identify it)"},
		{"", "Unknown (the TPM's reported properties do not identify it)"},
	}
	for _, tt := range tests {
		if got := tpmTypeText(tt.typ); got != tt.want {
			t.Errorf("tpmTypeText(%q) = %q, want %q", tt.typ, got, tt.want)
		}
	}
}
