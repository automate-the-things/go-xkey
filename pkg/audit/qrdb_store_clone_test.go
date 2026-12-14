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

package audit

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cloneDetail must deep-copy a Detail value of any container type, not only
// the map[string]any and []any shapes JSON decoding produces, so a caller
// mutating the value it logged cannot rewrite the stored entry.

func TestCloneDetail_TypedMapIsCopied(t *testing.T) {
	in := map[string]string{"k": "v"}
	out, ok := cloneDetail(in).(map[string]string)
	require.True(t, ok)
	assert.Equal(t, in, out)

	in["k"] = "changed"
	assert.Equal(t, "v", out["k"])
}

func TestCloneDetail_TypedSliceOfSlicesIsCopied(t *testing.T) {
	in := [][]int{{1, 2}, {3}}
	out, ok := cloneDetail(in).([][]int)
	require.True(t, ok)
	assert.Equal(t, [][]int{{1, 2}, {3}}, out)

	in[0][0] = 99
	assert.Equal(t, 1, out[0][0], "inner slices are copied too")
}

func TestCloneDetail_InterfaceElementsAreCopied(t *testing.T) {
	inner := []string{"a", "b"}
	in := map[int]any{1: nil, 2: inner, 3: "s"}
	out, ok := cloneDetail(in).(map[int]any)
	require.True(t, ok)
	require.Len(t, out, 3)

	v, present := out[1]
	assert.True(t, present)
	assert.Nil(t, v, "a nil interface element stays nil")
	assert.Equal(t, "s", out[3])

	inner[0] = "changed"
	assert.Equal(t, []string{"a", "b"}, out[2])
}

func TestCloneDetail_SliceOfInterfaceElements(t *testing.T) {
	in := []fmtStringer{nil, nameStringer("x")}
	out, ok := cloneDetail(in).([]fmtStringer)
	require.True(t, ok)
	require.Len(t, out, 2)
	assert.Nil(t, out[0])
	assert.Equal(t, nameStringer("x"), out[1])
}

func TestCloneDetail_NilContainersAndScalars(t *testing.T) {
	var nilMap map[string]int
	gotMap, ok := cloneDetail(nilMap).(map[string]int)
	require.True(t, ok)
	assert.Nil(t, gotMap)

	var nilSlice []byte
	gotSlice, ok := cloneDetail(nilSlice).([]byte)
	require.True(t, ok)
	assert.Nil(t, gotSlice)

	assert.Nil(t, cloneDetail(nil))
	assert.Equal(t, 42, cloneDetail(42))
	assert.Equal(t, "s", cloneDetail("s"))
}

type fmtStringer interface{ String() string }

type nameStringer string

func (n nameStringer) String() string { return string(n) }
